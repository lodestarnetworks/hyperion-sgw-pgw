// Package controlstate provides the durable, single-writer transition journal
// shared by the SGW-C and PGW-C session stores.
package controlstate

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	journalFormatVersion = 1
	// recordFormatVersion is the format of every startup record and compaction
	// snapshot, and the only data format a reader without MaxDataVersion knows.
	recordFormatVersion = 1
	recordTypeBoot      = 1
	recordTypeData      = 2
	headerBytes         = 48
	recordHeaderBytes   = 8
	DefaultMaxBytes     = int64(1 << 30)
	DefaultMaxRecord    = 1 << 20
)

var (
	ErrCorrupt  = errors.New("control-state journal is corrupt")
	ErrLocked   = errors.New("control-state journal is locked by another process")
	ErrCapacity = errors.New("control-state journal capacity reached")
	// ErrIdentityMismatch means the journal header passed its checksum and
	// format checks but contains a different configuration digest. Record
	// integrity is checked separately during replay.
	ErrIdentityMismatch = errors.New("control-state journal was written under a different configuration identity")
	crcTable            = crc32.MakeTable(crc32.Castagnoli)
)

type Config struct {
	// ExistingOnly refuses to initialize missing or empty journals.
	ExistingOnly   bool
	StrictTail     bool // refuse to repair an incomplete frame during offline export
	Path           string
	Magic          string
	Identity       []byte
	MaxBytes       int64
	MaxRecordBytes int
	RecoverySeed   uint8
	// MaxDataVersion is the newest data record format this owner replays and
	// may append; zero means 1. Startup records and compaction snapshots are
	// always format 1, so a newer format exists only between AppendVersion
	// and the next Compact. A reader that predates a format stops at its first
	// record with "unsupported record version" and changes nothing.
	MaxDataVersion uint8
}

type Stats struct {
	Bytes           int64
	Records         uint64
	DataRecords     uint64
	Starts          uint64
	Compactions     uint64
	RecoveryCounter uint8
	// FreshStart is true when the journal held no earlier boot, so this
	// process starts without any state carried over from a previous one.
	FreshStart    bool
	RecoveredTail bool
	// ExtendedRecords counts the data records in the current file whose
	// format is newer than 1. While it is zero, every reader of format 1 can
	// replay the journal.
	ExtendedRecords uint64
}

// Journal is a checksummed fsync-before-acknowledgement log. A stable lock file
// plus the current journal inode fence ownership across atomic compaction, so
// only one control-plane owner can use an identity at a time.
//
// Appends share fsyncs: Write appends a record under mu, and Sync then waits
// for an fsync that started after it. One fsync runs at a time (syncMu) and
// covers every record written before it began, so owners that write under
// their own lock and Sync after releasing it acknowledge concurrent
// transitions together.
type Journal struct {
	mu        sync.Mutex
	directory *os.File
	lock      *os.File
	file      *os.File
	path      string
	base      string
	header    []byte
	maxBytes  int64
	maxRecord int
	// maxDataVersion is the newest data record format replayed and appended.
	maxDataVersion    uint8
	strictlyRecovered bool
	stats             Stats
	failed            error
	started           bool
	closed            bool

	syncMu sync.Mutex
	// epoch counts compactions, each of which installs a durable file
	// holding every transition written before it; synced is the durable
	// length of the current file.
	epoch  uint64
	synced int64
}

// Written identifies a record appended by Write. The record is durable, and
// may be acknowledged, only once Sync(Written) returns nil.
type Written struct {
	epoch uint64
	end   int64
}

// syncJournalFile is replaced by tests that count or slow down fsyncs.
var syncJournalFile = func(file *os.File) error { return file.Sync() }

// Open returns every data record. It cannot report record formats, so it only
// accepts journals restricted to format 1.
func Open(raw Config) (*Journal, [][]byte, error) {
	if raw.MaxDataVersion > recordFormatVersion {
		return nil, nil, errors.New("control-state Open cannot report record formats; use OpenReplayVersions")
	}
	return open(raw, nil)
}

// OpenReplay verifies and streams each data record to consume while retaining
// the same lock and two-phase Start contract as Open. The record slice is only
// valid for the duration of consume and must not be retained by the callback.
func OpenReplay(raw Config, consume func(index uint64, record []byte) error) (*Journal, error) {
	if consume == nil {
		return nil, errors.New("control-state replay callback is required")
	}
	return OpenReplayVersions(raw, func(index uint64, version uint8, record []byte) error {
		if version != recordFormatVersion {
			return fmt.Errorf("%w: record format %d needs a reader that sees formats", ErrCorrupt, version)
		}
		return consume(index, record)
	})
}

// OpenReplayVersions is OpenReplay for owners with MaxDataVersion above 1: it
// also passes each data record's format to consume.
func OpenReplayVersions(raw Config, consume func(index uint64, version uint8, record []byte) error) (*Journal, error) {
	if consume == nil {
		return nil, errors.New("control-state replay callback is required")
	}
	journal, _, err := open(raw, consume)
	return journal, err
}

func open(raw Config, consume func(index uint64, version uint8, record []byte) error) (*Journal, [][]byte, error) {
	config, err := normalizeConfig(raw)
	if err != nil {
		return nil, nil, err
	}
	parentPath := filepath.Dir(config.Path)
	parentFD, err := unix.Open(parentPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open control-state directory %q: %w", parentPath, err)
	}
	directory := os.NewFile(uintptr(parentFD), parentPath)
	if directory == nil {
		_ = unix.Close(parentFD)
		return nil, nil, fmt.Errorf("open control-state directory %q: invalid file descriptor", parentPath)
	}
	closeDirectory := func(cause error) (*Journal, [][]byte, error) {
		return nil, nil, errors.Join(cause, directory.Close())
	}
	var parent unix.Stat_t
	if err := unix.Fstat(parentFD, &parent); err != nil {
		return closeDirectory(fmt.Errorf("inspect control-state directory %q: %w", parentPath, err))
	}
	if parent.Mode&unix.S_IFMT != unix.S_IFDIR || parent.Uid != uint32(os.Geteuid()) || parent.Mode&0o022 != 0 {
		return closeDirectory(fmt.Errorf("control-state directory %q must be owned by uid %d and not writable by group or others", parentPath, os.Geteuid()))
	}

	base := filepath.Base(config.Path)
	lockFile, lockCreated, err := openOwnedRegularAt(parentFD, base+".lock", false)
	if err != nil {
		return closeDirectory(fmt.Errorf("open control-state lock %q: %w", config.Path+".lock", err))
	}
	closeLock := func(cause error) (*Journal, [][]byte, error) {
		return nil, nil, errors.Join(cause, lockFile.Close(), directory.Close())
	}
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return closeLock(fmt.Errorf("%w: %s", ErrLocked, config.Path))
		}
		return closeLock(fmt.Errorf("lock control-state owner fence %q: %w", config.Path+".lock", err))
	}
	// Strict stopped readers inspect the source as retained by its owner.
	// A normal writable startup performs any outstanding temporary cleanup.
	var staleCompactionsRemoved bool
	if !config.ExistingOnly || !config.StrictTail {
		staleCompactionsRemoved, err = cleanupStaleCompactions(parentFD, base)
	}
	if err != nil {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		return closeLock(fmt.Errorf("clean stale control-state compaction files: %w", err))
	}

	file, fileCreated, err := openOwnedRegularAt(parentFD, base, config.ExistingOnly)
	if err != nil {
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		return closeLock(fmt.Errorf("open control-state journal %q: %w", config.Path, err))
	}
	closeOnError := func(cause error) (*Journal, [][]byte, error) {
		_ = unix.Flock(int(file.Fd()), unix.LOCK_UN)
		_ = file.Close()
		_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
		return nil, nil, errors.Join(cause, lockFile.Close(), directory.Close())
	}
	if err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN) {
			return closeOnError(fmt.Errorf("%w: %s", ErrLocked, config.Path))
		}
		return closeOnError(fmt.Errorf("lock control-state journal %q: %w", config.Path, err))
	}

	state, err := file.Stat()
	if err != nil {
		return closeOnError(fmt.Errorf("inspect control-state journal %q: %w", config.Path, err))
	}
	expectedHeader := makeHeader(config.Magic, config.Identity)
	journal := &Journal{
		directory: directory, lock: lockFile, file: file, path: config.Path, base: base,
		header: expectedHeader, maxBytes: config.MaxBytes, maxRecord: config.MaxRecordBytes,
		maxDataVersion: config.MaxDataVersion, strictlyRecovered: config.StrictTail && config.ExistingOnly,
	}
	records, lastCounter, haveCounter, err := journal.replay(state.Size(), config, consume)
	if err != nil {
		return closeOnError(err)
	}
	counter := config.RecoverySeed
	if haveCounter {
		counter = lastCounter + 1
	}
	journal.stats.RecoveryCounter = counter
	journal.stats.FreshStart = !haveCounter
	if lockCreated || fileCreated || staleCompactionsRemoved {
		if err := unix.Fsync(parentFD); err != nil {
			return closeOnError(fmt.Errorf("sync control-state directory %q: %w", parentPath, err))
		}
	}
	return journal, records, nil
}

func cleanupStaleCompactions(parentFD int, base string) (bool, error) {
	directoryFD, err := unix.Openat(parentFD, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, err
	}
	directory := os.NewFile(uintptr(directoryFD), ".")
	if directory == nil {
		_ = unix.Close(directoryFD)
		return false, errors.New("invalid directory file descriptor")
	}
	entries, readErr := directory.ReadDir(-1)
	closeErr := directory.Close()
	if readErr != nil || closeErr != nil {
		return false, errors.Join(readErr, closeErr)
	}
	prefix := "." + base + ".compact-"
	removed := false
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		suffix := strings.TrimPrefix(name, prefix)
		if len(suffix) != 24 {
			continue
		}
		if _, err := hex.DecodeString(suffix); err != nil {
			continue
		}
		var state unix.Stat_t
		if err := unix.Fstatat(parentFD, name, &state, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return removed, err
		}
		if state.Mode&unix.S_IFMT != unix.S_IFREG || state.Nlink != 1 || state.Uid != uint32(os.Geteuid()) || state.Mode&0o077 != 0 {
			return removed, fmt.Errorf("unsafe stale compaction file %q", name)
		}
		if err := unix.Unlinkat(parentFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return removed, err
		}
		removed = true
	}
	return removed, nil
}

func openOwnedRegularAt(parentFD int, name string, existingOnly bool) (*os.File, bool, error) {
	openFlags := unix.O_RDWR | unix.O_APPEND | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Openat(parentFD, name, openFlags, 0)
	created := false
	if !existingOnly && errors.Is(err, unix.ENOENT) {
		fd, err = unix.Openat(parentFD, name, openFlags|unix.O_CREAT|unix.O_EXCL, 0o600)
		created = err == nil
		if errors.Is(err, unix.EEXIST) {
			fd, err = unix.Openat(parentFD, name, openFlags, 0)
			created = false
		}
	}
	if err != nil {
		return nil, false, err
	}
	file := os.NewFile(uintptr(fd), name)
	if file == nil {
		_ = unix.Close(fd)
		return nil, false, errors.New("invalid file descriptor")
	}
	var state unix.Stat_t
	if err := unix.Fstat(fd, &state); err != nil {
		_ = file.Close()
		return nil, false, err
	}
	if state.Mode&unix.S_IFMT != unix.S_IFREG || state.Nlink != 1 || state.Uid != uint32(os.Geteuid()) || state.Mode&0o077 != 0 {
		_ = file.Close()
		return nil, false, fmt.Errorf("must be a single-link regular file owned by uid %d with mode 0600 or stricter", os.Geteuid())
	}
	return file, created, nil
}

func normalizeConfig(config Config) (Config, error) {
	config.Path = filepath.Clean(config.Path)
	if config.Path == "." || config.Path == string(filepath.Separator) || !filepath.IsAbs(config.Path) {
		return Config{}, errors.New("control-state journal path must be an absolute non-root file path")
	}
	if len(config.Magic) != 8 {
		return Config{}, errors.New("control-state journal magic must contain exactly 8 bytes")
	}
	if len(config.Identity) == 0 {
		return Config{}, errors.New("control-state journal identity is required")
	}
	if config.MaxBytes == 0 {
		config.MaxBytes = DefaultMaxBytes
	}
	if config.MaxRecordBytes == 0 {
		config.MaxRecordBytes = DefaultMaxRecord
	}
	if config.MaxDataVersion == 0 {
		config.MaxDataVersion = recordFormatVersion
	}
	if config.MaxRecordBytes < 64 || config.MaxRecordBytes > 64<<20 {
		return Config{}, errors.New("control-state maximum record size must be between 64 bytes and 64 MiB")
	}
	if config.MaxBytes < headerBytes+recordHeaderBytes+3 {
		return Config{}, errors.New("control-state maximum journal size is too small")
	}
	return config, nil
}

func (j *Journal) Append(data []byte) error {
	return j.AppendVersion(recordFormatVersion, data)
}

// AppendVersion durably appends one data record in format version, which
// must lie between 1 and the journal's MaxDataVersion.
func (j *Journal) AppendVersion(version uint8, data []byte) error {
	if j == nil {
		return nil
	}
	written, err := j.WriteVersion(version, data)
	if err != nil {
		return err
	}
	return j.Sync(written)
}

// Write appends one format 1 data record without waiting for it to become
// durable. See WriteVersion.
func (j *Journal) Write(data []byte) (Written, error) {
	return j.WriteVersion(recordFormatVersion, data)
}

// WriteVersion appends one data record in format version without waiting for
// an fsync. The caller must acknowledge nothing that depends on the record
// until Sync returns nil for it. An owner can therefore write under its own
// lock, keeping its records in the order of its in-memory transitions, and
// Sync after releasing it, sharing the fsync with concurrent transitions.
func (j *Journal) WriteVersion(version uint8, data []byte) (Written, error) {
	if j == nil {
		return Written{}, nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return Written{}, errors.New("control-state journal is closed")
	}
	if j.failed != nil {
		return Written{}, fmt.Errorf("control-state journal previously failed: %w", j.failed)
	}
	if !j.started {
		return Written{}, errors.New("control-state journal startup has not been committed")
	}
	if version < recordFormatVersion || version > j.maxDataVersion {
		return Written{}, fmt.Errorf("control-state data record format %d is outside 1-%d", version, j.maxDataVersion)
	}
	if len(data) == 0 || len(data) > j.maxRecord {
		return Written{}, fmt.Errorf("control-state record length %d is outside 1-%d", len(data), j.maxRecord)
	}
	payload := make([]byte, 2+len(data))
	payload[0] = recordTypeData
	payload[1] = version
	copy(payload[2:], data)
	if err := j.appendFrame(payload, false); err != nil {
		j.failed = err
		return Written{}, err
	}
	j.stats.DataRecords++
	if version > recordFormatVersion {
		j.stats.ExtendedRecords++
	}
	return Written{epoch: j.epoch, end: j.stats.Bytes}, nil
}

// Sync returns once the record identified by written is durable: the
// current file has been fsynced through it, or a compaction has installed a
// durable file holding it. The fsync Sync may run covers every record written
// before it started, including other owners' pending records. A failed fsync
// fails the journal and every record waiting on it.
func (j *Journal) Sync(written Written) error {
	if j == nil {
		return nil
	}
	j.syncMu.Lock()
	defer j.syncMu.Unlock()
	j.mu.Lock()
	if j.failed != nil {
		j.mu.Unlock()
		return fmt.Errorf("control-state journal previously failed: %w", j.failed)
	}
	if j.epoch != written.epoch || j.synced >= written.end {
		j.mu.Unlock()
		return nil
	}
	if j.closed {
		j.mu.Unlock()
		return errors.New("control-state journal is closed")
	}
	file, target := j.file, j.stats.Bytes
	j.mu.Unlock()
	err := syncJournalFile(file)
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed != nil {
		return fmt.Errorf("control-state journal previously failed: %w", j.failed)
	}
	if j.epoch != written.epoch {
		return nil
	}
	if err != nil {
		j.failed = fmt.Errorf("sync control-state journal: %w", err)
		return j.failed
	}
	j.synced = max(j.synced, target)
	return nil
}

// Writable reports whether Append and Compact can succeed: startup has been
// committed and the journal has neither failed nor been closed.
func (j *Journal) Writable() bool {
	if j == nil {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.started && j.failed == nil && !j.closed
}

// Start durably records that the component accepted the fully decoded journal
// and is beginning a new ownership epoch. Callers must validate every replayed
// data record before invoking Start.
func (j *Journal) Start() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("control-state journal is closed")
	}
	if j.failed != nil {
		return fmt.Errorf("control-state journal previously failed: %w", j.failed)
	}
	if j.started {
		return nil
	}
	if err := j.appendFrame([]byte{recordTypeBoot, recordFormatVersion, j.stats.RecoveryCounter}, true); err != nil {
		j.failed = err
		return fmt.Errorf("record control-plane startup: %w", err)
	}
	j.stats.Starts++
	j.started = true
	return nil
}

// DataFrameBytes returns the on-disk bytes required by one data record.
func DataFrameBytes(dataLength int) int64 {
	if dataLength < 0 {
		return 0
	}
	return int64(recordHeaderBytes + 2 + dataLength)
}

// NeedsCompaction reports whether replacing obsolete transitions with the
// caller's live snapshot is warranted before appending the next record.
// snapshotFrameBytes is the sum of DataFrameBytes for that snapshot.
func (j *Journal) NeedsCompaction(snapshotFrameBytes int64, nextDataLength int) bool {
	if j == nil {
		return false
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed || j.failed != nil || !j.started || snapshotFrameBytes < 0 || nextDataLength < 1 {
		return false
	}
	compactBytes := int64(headerBytes) + int64(recordHeaderBytes+3) + snapshotFrameBytes
	projected := j.stats.Bytes + DataFrameBytes(nextDataLength)
	if projected > j.maxBytes {
		return compactBytes+DataFrameBytes(nextDataLength) <= j.maxBytes
	}
	return j.stats.Bytes >= j.maxBytes/2 && j.stats.Bytes-compactBytes >= j.maxBytes/4
}

// Compact atomically replaces obsolete transitions with a caller-validated
// snapshot. A separate, stable lock file remains held across the rename, and
// both the old and replacement journal inodes are locked to fence older
// binaries that only understand the journal-file lock.
func (j *Journal) Compact(records [][]byte) error {
	return j.compact(records, false)
}

// CompactRecovered rewrites an existing, fully replayed journal before Start,
// preserving the last committed Recovery Counter. A maintenance conversion
// must not announce another service restart to GTP peers.
func (j *Journal) CompactRecovered(records [][]byte) error {
	return j.compact(records, true)
}

func (j *Journal) compact(records [][]byte, offline bool) error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return errors.New("control-state journal is closed")
	}
	if j.failed != nil {
		return fmt.Errorf("control-state journal previously failed: %w", j.failed)
	}
	counter := j.stats.RecoveryCounter
	if offline {
		if j.started || j.stats.Starts == 0 {
			return errors.New("offline compaction requires a recovered, stopped journal")
		}
		counter-- // Open prepares the next ownership epoch.
	} else if !j.started {
		return errors.New("control-state journal startup has not been committed")
	}
	totalBytes := int64(headerBytes + recordHeaderBytes + 3)
	for index, record := range records {
		if len(record) == 0 || len(record) > j.maxRecord {
			return fmt.Errorf("control-state snapshot record %d length %d is outside 1-%d", index, len(record), j.maxRecord)
		}
		totalBytes += DataFrameBytes(len(record))
		if totalBytes > j.maxBytes {
			return ErrCapacity
		}
	}

	random := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return fmt.Errorf("generate control-state compaction name: %w", err)
	}
	temporaryBase := "." + j.base + ".compact-" + hex.EncodeToString(random)
	fd, err := unix.Openat(int(j.directory.Fd()), temporaryBase,
		unix.O_RDWR|unix.O_APPEND|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_CREAT|unix.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create compacted control-state journal: %w", err)
	}
	replacement := os.NewFile(uintptr(fd), temporaryBase)
	if replacement == nil {
		_ = unix.Close(fd)
		_ = unix.Unlinkat(int(j.directory.Fd()), temporaryBase, 0)
		return errors.New("create compacted control-state journal: invalid file descriptor")
	}
	renamed := false
	cleanupReplacement := func() {
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = replacement.Close()
		if !renamed {
			_ = unix.Unlinkat(int(j.directory.Fd()), temporaryBase, 0)
		}
	}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		cleanupReplacement()
		return fmt.Errorf("lock compacted control-state journal: %w", err)
	}
	if err := writeFull(replacement, j.header); err != nil {
		cleanupReplacement()
		return fmt.Errorf("write compacted control-state header: %w", err)
	}
	bootFrame := makeFrame([]byte{recordTypeBoot, recordFormatVersion, counter})
	if err := writeFull(replacement, bootFrame); err != nil {
		cleanupReplacement()
		return fmt.Errorf("write compacted control-state startup: %w", err)
	}
	for index, record := range records {
		payload := make([]byte, 2+len(record))
		payload[0] = recordTypeData
		payload[1] = recordFormatVersion
		copy(payload[2:], record)
		if err := writeFull(replacement, makeFrame(payload)); err != nil {
			cleanupReplacement()
			return fmt.Errorf("write compacted control-state record %d: %w", index, err)
		}
	}
	if err := replacement.Sync(); err != nil {
		cleanupReplacement()
		return fmt.Errorf("sync compacted control-state journal: %w", err)
	}
	var currentPath, currentFile unix.Stat_t
	if err := unix.Fstatat(int(j.directory.Fd()), j.base, &currentPath, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		cleanupReplacement()
		return fmt.Errorf("inspect current control-state path before compaction: %w", err)
	}
	if err := unix.Fstat(int(j.file.Fd()), &currentFile); err != nil {
		cleanupReplacement()
		return fmt.Errorf("inspect current control-state file before compaction: %w", err)
	}
	if currentPath.Mode&unix.S_IFMT != unix.S_IFREG || currentPath.Dev != currentFile.Dev || currentPath.Ino != currentFile.Ino {
		cleanupReplacement()
		return errors.New("control-state journal path changed during compaction")
	}
	if err := unix.Renameat(int(j.directory.Fd()), temporaryBase, int(j.directory.Fd()), j.base); err != nil {
		cleanupReplacement()
		return fmt.Errorf("install compacted control-state journal: %w", err)
	}
	renamed = true

	old := j.file
	j.file = replacement
	j.stats.Bytes = totalBytes
	j.stats.Records += uint64(len(records) + 1)
	j.stats.DataRecords += uint64(len(records))
	j.stats.Compactions++
	// Snapshots are written in format 1 only.
	j.stats.ExtendedRecords = 0
	unlockOldErr := unix.Flock(int(old.Fd()), unix.LOCK_UN)
	closeOldErr := old.Close()
	if err := unix.Fsync(int(j.directory.Fd())); err != nil {
		j.failed = fmt.Errorf("sync compacted control-state directory: %w", err)
		return errors.Join(j.failed, unlockOldErr, closeOldErr)
	}
	if err := errors.Join(unlockOldErr, closeOldErr); err != nil {
		j.failed = fmt.Errorf("release obsolete control-state journal: %w", err)
		return j.failed
	}
	// The durable replacement holds every transition written so far, so
	// records still waiting in Sync for the old file are durable too.
	j.epoch++
	j.synced = j.stats.Bytes
	return nil
}

func (j *Journal) RecoveryCounter() uint8 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats.RecoveryCounter
}

// FreshStart reports whether the journal held no earlier boot when opened.
func (j *Journal) FreshStart() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats.FreshStart
}

func (j *Journal) Stats() Stats {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats
}

func (j *Journal) Close() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	fileUnlockErr := unix.Flock(int(j.file.Fd()), unix.LOCK_UN)
	fileCloseErr := j.file.Close()
	lockUnlockErr := unix.Flock(int(j.lock.Fd()), unix.LOCK_UN)
	return errors.Join(fileUnlockErr, fileCloseErr, lockUnlockErr, j.lock.Close(), j.directory.Close())
}

func (j *Journal) replay(size int64, config Config, consume func(index uint64, version uint8, record []byte) error) ([][]byte, uint8, bool, error) {
	if size > j.maxBytes {
		return nil, 0, false, fmt.Errorf("%w: journal size %d exceeds limit %d", ErrCapacity, size, j.maxBytes)
	}
	expectedHeader := makeHeader(config.Magic, config.Identity)
	if size == 0 {
		if config.ExistingOnly {
			return nil, 0, false, fmt.Errorf("%w: empty existing journal", ErrCorrupt)
		}
		if err := writeFull(j.file, expectedHeader); err != nil {
			return nil, 0, false, fmt.Errorf("initialize control-state journal: %w", err)
		}
		if err := j.file.Sync(); err != nil {
			return nil, 0, false, fmt.Errorf("sync new control-state journal: %w", err)
		}
		size = headerBytes
	}
	if size < headerBytes {
		return nil, 0, false, fmt.Errorf("%w: truncated file header", ErrCorrupt)
	}
	header := make([]byte, headerBytes)
	if _, err := j.file.ReadAt(header, 0); err != nil {
		return nil, 0, false, fmt.Errorf("read control-state header: %w", err)
	}
	if !equalBytes(header, expectedHeader) {
		return nil, 0, false, headerMismatch(j.path, header, expectedHeader)
	}

	records := make([][]byte, 0)
	offset := int64(headerBytes)
	var lastCounter uint8
	var haveCounter bool
	for offset < size {
		if size-offset < recordHeaderBytes {
			if config.StrictTail {
				return nil, 0, false, fmt.Errorf("%w: truncated record at %d", ErrCorrupt, offset)
			}
			if err := j.truncateTail(offset); err != nil {
				return nil, 0, false, err
			}
			size = offset
			break
		}
		header := make([]byte, recordHeaderBytes)
		if _, err := j.file.ReadAt(header, offset); err != nil {
			return nil, 0, false, fmt.Errorf("read control-state record header at %d: %w", offset, err)
		}
		length := int64(binary.BigEndian.Uint32(header[0:4]))
		if length < 3 || length > int64(j.maxRecord+2) {
			return nil, 0, false, fmt.Errorf("%w: invalid record length %d at %d", ErrCorrupt, length, offset)
		}
		if size-offset-recordHeaderBytes < length {
			if config.StrictTail {
				return nil, 0, false, fmt.Errorf("%w: truncated record at %d", ErrCorrupt, offset)
			}
			if err := j.truncateTail(offset); err != nil {
				return nil, 0, false, err
			}
			size = offset
			break
		}
		payload := make([]byte, length)
		if _, err := j.file.ReadAt(payload, offset+recordHeaderBytes); err != nil {
			return nil, 0, false, fmt.Errorf("read control-state record at %d: %w", offset, err)
		}
		if got, want := crc32.Checksum(payload, crcTable), binary.BigEndian.Uint32(header[4:8]); got != want {
			return nil, 0, false, fmt.Errorf("%w: checksum mismatch at %d", ErrCorrupt, offset)
		}
		version := payload[1]
		if !j.knownVersion(payload[0], version) {
			return nil, 0, false, fmt.Errorf("%w: unsupported record version %d at %d", ErrCorrupt, version, offset)
		}
		switch payload[0] {
		case recordTypeBoot:
			if len(payload) != 3 {
				return nil, 0, false, fmt.Errorf("%w: malformed startup record at %d", ErrCorrupt, offset)
			}
			if haveCounter && payload[2] != lastCounter+1 {
				return nil, 0, false, fmt.Errorf("%w: non-monotonic recovery counter at %d", ErrCorrupt, offset)
			}
			lastCounter = payload[2]
			haveCounter = true
			j.stats.Starts++
		case recordTypeData:
			if !haveCounter {
				return nil, 0, false, fmt.Errorf("%w: data precedes startup record at %d", ErrCorrupt, offset)
			}
			if consume != nil {
				if err := consume(j.stats.DataRecords, version, payload[2:]); err != nil {
					return nil, 0, false, fmt.Errorf("replay control-state data record %d: %w", j.stats.DataRecords, err)
				}
			} else {
				records = append(records, append([]byte(nil), payload[2:]...))
			}
			j.stats.DataRecords++
			if version > recordFormatVersion {
				j.stats.ExtendedRecords++
			}
		default:
			return nil, 0, false, fmt.Errorf("%w: unknown record type %d at %d", ErrCorrupt, payload[0], offset)
		}
		j.stats.Records++
		offset += recordHeaderBytes + length
	}
	j.stats.Bytes = size
	return records, lastCounter, haveCounter, nil
}

// knownVersion reports whether this journal reads a record of recordType in
// format version. Startup records are always format 1; data records may use
// any format up to MaxDataVersion.
func (j *Journal) knownVersion(recordType, version uint8) bool {
	if version == recordFormatVersion {
		return true
	}
	return recordType == recordTypeData && version > recordFormatVersion && version <= j.maxDataVersion
}

// headerMismatch tells a journal written under another configuration identity
// from a damaged or foreign header. In the first case only the identity digest
// differs: the header checksum, magic and format version all match.
func headerMismatch(path string, header, expected []byte) error {
	switch {
	case binary.BigEndian.Uint32(header[44:48]) != crc32.Checksum(header[:44], crcTable):
		return fmt.Errorf("%w: header checksum mismatch", ErrCorrupt)
	case !equalBytes(header[:12], expected[:12]):
		return fmt.Errorf("%w: header of another component or journal format", ErrCorrupt)
	default:
		return fmt.Errorf("%w: %s", ErrIdentityMismatch, path)
	}
}

func makeHeader(magic string, identity []byte) []byte {
	header := make([]byte, headerBytes)
	copy(header[0:8], magic)
	header[8] = journalFormatVersion
	digest := sha256.Sum256(identity)
	copy(header[12:44], digest[:])
	binary.BigEndian.PutUint32(header[44:48], crc32.Checksum(header[:44], crcTable))
	return header
}

func (j *Journal) appendFrame(payload []byte, syncFile bool) error {
	record := makeFrame(payload)
	if j.stats.Bytes+int64(len(record)) > j.maxBytes {
		return ErrCapacity
	}
	if err := writeFull(j.file, record); err != nil {
		return fmt.Errorf("append control-state journal: %w", err)
	}
	j.stats.Bytes += int64(len(record))
	j.stats.Records++
	if syncFile {
		if err := j.file.Sync(); err != nil {
			return fmt.Errorf("sync control-state journal: %w", err)
		}
		j.synced = j.stats.Bytes
	}
	return nil
}

func makeFrame(payload []byte) []byte {
	record := make([]byte, recordHeaderBytes+len(payload))
	binary.BigEndian.PutUint32(record[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(record[4:8], crc32.Checksum(payload, crcTable))
	copy(record[8:], payload)
	return record
}

func (j *Journal) truncateTail(offset int64) error {
	if err := j.file.Truncate(offset); err != nil {
		return fmt.Errorf("truncate partial control-state tail: %w", err)
	}
	if err := j.file.Sync(); err != nil {
		return fmt.Errorf("sync truncated control-state tail: %w", err)
	}
	j.stats.RecoveredTail = true
	return nil
}

func writeFull(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}
