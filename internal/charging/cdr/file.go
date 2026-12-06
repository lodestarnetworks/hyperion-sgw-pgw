package cdr

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// TS 32.297 clause 6.1.1: the CDR file header, in its field order, without
// CDR routing filter or private extension: 54 octets.
const (
	offFileLength    = 0  // 4 octets, the whole file
	offHeaderLength  = 4  // 4 octets
	offHighRelease   = 8  // release (3 bits) and version (5 bits)
	offLowRelease    = 9  //
	offOpened        = 10 // packed timestamp, file opening
	offLastAppend    = 14 // packed timestamp, last CDR appended
	offCount         = 18 // 4 octets, CDRs in the file
	offSequence      = 22 // 4 octets, file sequence number
	offClosure       = 26 // file closure trigger reason
	offNode          = 27 // 20 octets: 4 zero, then the IPv6 or IPv4-mapped address
	offLostCDR       = 47 // lost CDR indicator
	offFilterLength  = 48 // 2 octets, CDR routing filter (none)
	offExtension     = 50 // 2 octets, private extension (none)
	offHighExtension = 52 // high release identifier extension
	offLowExtension  = 53 // low release identifier extension
	fileHeaderLength = 54
	cdrHeaderLength  = 5
	// Release identifiers: release 7 means "see the extension", which holds
	// the release minus 7 (Rel-15 here). The version is 0.
	releaseRel7Plus  = 7
	releaseExtension = 15 - 7
	// TS 32.297 clause 6.1.2: data record format 1 is BER; TS number 7 is
	// TS 32.251 (PS domain charging).
	recordFormatBER = 1
	tsNumber32251   = 7
)

// Closure reasons (TS 32.297 clause 6.1.1, file closure trigger reason).
const (
	ClosureNormal    = 0
	ClosureSizeLimit = 1
	ClosureTimeLimit = 2
	ClosureMaxCDRs   = 3
	ClosureManual    = 4
	ClosureRecovered = 128 // abnormal: the writer had stopped before closing
)

// FileConfig controls rotation.
type FileConfig struct {
	Directory string
	// NodeID names the files (TS 32.297 clause 6.1.4 node ID part).
	NodeID string
	// Node is the address in the file header.
	Node     netip.Addr
	MaxBytes int64
	MaxAge   time.Duration
	MaxCDRs  uint32
	Now      func() time.Time
}

// Writer appends CDRs to the open file and closes it into a complete,
// named file on rotation. Files are mode 0600; an open file has a ".open"
// name and is completed after a crash on the next start.
type Writer struct {
	cfg      FileConfig
	mu       sync.Mutex
	file     *os.File
	opened   time.Time
	last     time.Time
	count    uint32
	size     int64
	sequence uint32
	written  uint64
	files    uint64
}

// packedTime is TS 32.297's four-octet timestamp: month (4 bits), day (5),
// hour (5), minute (6), UTC offset sign (1), hours (5) and minutes (6).
func packedTime(t time.Time) uint32 {
	_, offset := t.Zone()
	sign := uint32(0)
	if offset < 0 {
		sign, offset = 1, -offset
	}
	return uint32(t.Month())<<28 | uint32(t.Day())<<23 | uint32(t.Hour())<<18 | uint32(t.Minute())<<12 |
		sign<<11 | uint32(offset/3600)<<6 | uint32(offset%3600/60)
}

// OpenWriter completes a file left open by a crash and continues numbering
// after it. sequence is the next file sequence number from durable state.
func OpenWriter(cfg FileConfig, sequence uint32) (*Writer, error) {
	if cfg.Directory == "" || !filepath.IsAbs(cfg.Directory) || cfg.NodeID == "" || strings.ContainsAny(cfg.NodeID, "/_. ") {
		return nil, errors.New("cdr: an absolute directory and a node ID without / _ . or spaces are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	var state unix.Stat_t
	if err := unix.Stat(cfg.Directory, &state); err != nil {
		return nil, fmt.Errorf("cdr directory: %w", err)
	}
	if state.Mode&unix.S_IFMT != unix.S_IFDIR || state.Uid != uint32(os.Geteuid()) || state.Mode&0o022 != 0 {
		return nil, fmt.Errorf("cdr directory must be owned by uid %d and not writable by group or others", os.Geteuid())
	}
	w := &Writer{cfg: cfg, sequence: sequence}
	leftovers, err := filepath.Glob(filepath.Join(cfg.Directory, cfg.NodeID+"_-_*.open"))
	if err != nil {
		return nil, err
	}
	for _, path := range leftovers {
		if err := w.recover(path); err != nil {
			return nil, err
		}
	}
	return w, nil
}

// recover truncates a crashed open file to its last whole CDR, fixes its
// header and gives it its final name with an abnormal closure reason.
func (w *Writer) recover(path string) error {
	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(file)
	if err != nil {
		return err
	}
	if len(raw) < fileHeaderLength {
		return os.Remove(path)
	}
	offset, count := fileHeaderLength, uint32(0)
	for offset+cdrHeaderLength <= len(raw) {
		length := int(binary.BigEndian.Uint16(raw[offset : offset+2]))
		if offset+cdrHeaderLength+length > len(raw) {
			break
		}
		offset += cdrHeaderLength + length
		count++
	}
	if err := file.Truncate(int64(offset)); err != nil {
		return err
	}
	header := raw[:fileHeaderLength]
	binary.BigEndian.PutUint32(header[offFileLength:], uint32(offset))
	binary.BigEndian.PutUint32(header[offCount:], count)
	header[offClosure] = ClosureRecovered
	if _, err := file.WriteAt(header, 0); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	sequence := binary.BigEndian.Uint32(header[offSequence:])
	if sequence >= w.sequence {
		w.sequence = sequence + 1
	}
	final := strings.TrimSuffix(path, ".open")
	if err := os.Rename(path, final); err != nil {
		return err
	}
	return syncDirectory(w.cfg.Directory)
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (w *Writer) name(sequence uint32, opened time.Time) string {
	// TS 32.297 clause 6.1.4: <node ID>_-_<sequence>.<date>_-_<time><zone>.
	return filepath.Join(w.cfg.Directory, fmt.Sprintf("%s_-_%010d.%s_-_%s+0000", w.cfg.NodeID, sequence,
		opened.UTC().Format("20060102"), opened.UTC().Format("1504")))
}

func (w *Writer) openLocked() error {
	now := w.cfg.Now()
	path := w.name(w.sequence, now) + ".open"
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	header := make([]byte, fileHeaderLength)
	binary.BigEndian.PutUint32(header[offFileLength:], fileHeaderLength)
	binary.BigEndian.PutUint32(header[offHeaderLength:], fileHeaderLength)
	header[offHighRelease], header[offLowRelease] = releaseRel7Plus<<5, releaseRel7Plus<<5
	binary.BigEndian.PutUint32(header[offOpened:], packedTime(now))
	binary.BigEndian.PutUint32(header[offLastAppend:], packedTime(now))
	binary.BigEndian.PutUint32(header[offSequence:], w.sequence)
	node := w.cfg.Node.As16()
	copy(header[offNode+4:offLostCDR], node[:])
	header[offHighExtension], header[offLowExtension] = releaseExtension, releaseExtension
	if _, err := file.Write(header); err != nil {
		file.Close()
		os.Remove(path)
		return err
	}
	w.file, w.opened, w.last, w.count, w.size = file, now, now, 0, fileHeaderLength
	return nil
}

// Append writes encoded CDRs, each behind its TS 32.297 CDR header, and
// syncs them, rotating first when a limit is reached.
func (w *Writer) Append(records [][]byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, record := range records {
		if len(record) > 0xffff {
			return errors.New("cdr: record longer than a CDR header can describe")
		}
		if w.file != nil && (w.cfg.MaxBytes > 0 && w.size+int64(cdrHeaderLength+len(record)) > w.cfg.MaxBytes ||
			w.cfg.MaxCDRs > 0 && w.count >= w.cfg.MaxCDRs) {
			reason := ClosureSizeLimit
			if w.cfg.MaxCDRs > 0 && w.count >= w.cfg.MaxCDRs {
				reason = ClosureMaxCDRs
			}
			if err := w.closeLocked(uint8(reason)); err != nil {
				return err
			}
		}
		if w.file == nil {
			if err := w.openLocked(); err != nil {
				return err
			}
		}
		header := make([]byte, cdrHeaderLength, cdrHeaderLength+len(record))
		binary.BigEndian.PutUint16(header[0:2], uint16(len(record)))
		header[2] = releaseRel7Plus << 5
		header[3] = recordFormatBER<<5 | tsNumber32251
		header[4] = releaseExtension
		if _, err := w.file.Write(append(header, record...)); err != nil {
			return err
		}
		w.size += int64(cdrHeaderLength + len(record))
		w.count++
		w.written++
		w.last = w.cfg.Now()
	}
	if w.file == nil {
		return nil
	}
	return w.file.Sync()
}

// Rotate closes the open file when it is older than MaxAge.
func (w *Writer) Rotate() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil || w.cfg.MaxAge <= 0 || w.cfg.Now().Sub(w.opened) < w.cfg.MaxAge {
		return nil
	}
	return w.closeLocked(ClosureTimeLimit)
}

// Close completes the open file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	return w.closeLocked(ClosureNormal)
}

func (w *Writer) closeLocked(reason uint8) error {
	header := make([]byte, offNode)
	binary.BigEndian.PutUint32(header[offFileLength:], uint32(w.size))
	binary.BigEndian.PutUint32(header[offHeaderLength:], fileHeaderLength)
	header[offHighRelease], header[offLowRelease] = releaseRel7Plus<<5, releaseRel7Plus<<5
	binary.BigEndian.PutUint32(header[offOpened:], packedTime(w.opened))
	binary.BigEndian.PutUint32(header[offLastAppend:], packedTime(w.last))
	binary.BigEndian.PutUint32(header[offCount:], w.count)
	binary.BigEndian.PutUint32(header[offSequence:], w.sequence)
	header[offClosure] = reason
	if _, err := w.file.WriteAt(header, 0); err != nil {
		return err
	}
	if err := w.file.Sync(); err != nil {
		return err
	}
	open := w.file.Name()
	if err := w.file.Close(); err != nil {
		return err
	}
	w.file = nil
	w.sequence++
	w.files++
	if err := os.Rename(open, strings.TrimSuffix(open, ".open")); err != nil {
		return err
	}
	return syncDirectory(w.cfg.Directory)
}

// NextSequence is the sequence number the next file will take.
func (w *Writer) NextSequence() uint32 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file != nil {
		return w.sequence + 1
	}
	return w.sequence
}

// Counts reports CDRs written and files completed.
func (w *Writer) Counts() (records, files uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.written, w.files
}

// File is a CDR file read back.
type File struct {
	Length, HeaderLength uint32
	Count, Sequence      uint32
	Closure              uint8
	Node                 netip.Addr
	Records              [][]byte
}

// Read parses a CDR file this writer produced.
func Read(path string) (File, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	if len(raw) < fileHeaderLength {
		return File{}, errors.New("cdr: short file")
	}
	f := File{Length: binary.BigEndian.Uint32(raw[offFileLength:]), HeaderLength: binary.BigEndian.Uint32(raw[offHeaderLength:]),
		Count: binary.BigEndian.Uint32(raw[offCount:]), Sequence: binary.BigEndian.Uint32(raw[offSequence:]), Closure: raw[offClosure],
		Node: netip.AddrFrom16([16]byte(raw[offNode+4 : offLostCDR])).Unmap()}
	if int(f.Length) != len(raw) || f.HeaderLength != fileHeaderLength {
		return File{}, fmt.Errorf("cdr: file length %d for %d octets", f.Length, len(raw))
	}
	for offset := fileHeaderLength; offset < len(raw); {
		if offset+cdrHeaderLength > len(raw) {
			return File{}, errors.New("cdr: truncated CDR header")
		}
		length := int(binary.BigEndian.Uint16(raw[offset : offset+2]))
		if raw[offset+3] != recordFormatBER<<5|tsNumber32251 || offset+cdrHeaderLength+length > len(raw) {
			return File{}, errors.New("cdr: invalid CDR header")
		}
		f.Records = append(f.Records, raw[offset+cdrHeaderLength:offset+cdrHeaderLength+length])
		offset += cdrHeaderLength + length
	}
	if uint32(len(f.Records)) != f.Count {
		return File{}, fmt.Errorf("cdr: header counts %d CDRs, file holds %d", f.Count, len(f.Records))
	}
	return f, nil
}
