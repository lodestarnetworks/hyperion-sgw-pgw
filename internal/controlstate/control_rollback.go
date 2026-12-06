package controlstate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// WriteRollbackJournal is for a private, unpublished staging directory. It
// preserves the last committed boot epoch even across uint8 wrap. A nil
// snapshot copies every frame verbatim under the new validated configuration
// identity. A non-nil snapshot writes only the caller's retired-owner view.
func (j *Journal) WriteRollbackJournal(to string, identity []byte, snapshot [][]byte) (result error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.strictlyRecovered || j.closed || j.started || j.stats.Starts == 0 || !filepath.IsAbs(to) || len(identity) == 0 {
		return errors.New("rollback needs a stopped, complete, strictly replayed journal")
	}
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	header := makeHeader(string(j.header[:8]), identity)
	err = writeFull(f, header)
	if err == nil && snapshot == nil {
		n := j.stats.Bytes - int64(len(header))
		_, err = io.CopyN(f, io.NewSectionReader(j.file, int64(len(header)), n), n)
	} else if err == nil {
		err = writeFull(f, makeFrame([]byte{recordTypeBoot, recordFormatVersion, j.stats.RecoveryCounter - 1}))
		for _, raw := range snapshot {
			if err != nil {
				break
			}
			if len(raw) == 0 || len(raw) > j.maxRecord {
				err = ErrCapacity
				break
			}
			err = writeFull(f, makeFrame(append([]byte{recordTypeData, recordFormatVersion}, raw...)))
		}
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	var n int
	check, err := OpenReplayVersions(Config{Path: to, Identity: identity, Magic: string(j.header[:8]), MaxBytes: j.maxBytes, MaxRecordBytes: j.maxRecord, MaxDataVersion: j.maxDataVersion, ExistingOnly: true, StrictTail: true}, func(_ uint64, _ uint8, raw []byte) error {
		if snapshot != nil && (n >= len(snapshot) || !bytes.Equal(raw, snapshot[n])) {
			return errors.New("rollback snapshot differs")
		}
		n++
		return nil
	})
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, check.Close()) }()
	if check.RecoveryCounter() != j.stats.RecoveryCounter || snapshot != nil && n != len(snapshot) || snapshot == nil && (check.Stats().Records != j.stats.Records || check.Stats().Bytes != j.stats.Bytes) {
		return errors.New("rollback data or recovery counter did not round-trip")
	}
	return nil
}

// RequireRollbackOwner checks the original lock as well as the source path,
// before the standard journal opener has an opportunity to create a lock.
func RequireRollbackOwner(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("expected an absolute primary WAL")
	}
	for _, f := range []string{path, path + ".lock"} {
		resolved, e := filepath.EvalSymlinks(f)
		if e != nil || resolved != f {
			return errors.New("required unredirected primary WAL and stable owner lock")
		}
		var st unix.Stat_t
		if e = unix.Lstat(f, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Nlink != 1 {
			return errors.New("untrusted primary WAL or owner lock")
		}
	}
	return nil
}

type RollbackFile struct {
	Optional bool
	Write    func(from, to string) error
}

func IPv4ControlAddresses(addresses ...string) bool {
	for _, raw := range addresses {
		a, e := netip.ParseAddr(raw)
		if e != nil {
			p, err := netip.ParseAddrPort(raw)
			if err != nil {
				return false
			}
			a = p.Addr()
		}
		if !a.Is4() {
			return false
		}
	}
	return true
}

// ExportControlDirectory publishes the complete role in one no-replace rename.
// The caller holds its primary session WAL lock throughout, excluding daemon
// restart. Unknown sidecars, redirected files and changing inputs fail closed.
func ExportControlDirectory(source, dest, targetBase string, files map[string]RollbackFile) error {
	inputDir := filepath.Dir(source)
	if !filepath.IsAbs(source) || !filepath.IsAbs(dest) || filepath.Clean(dest) != dest || filepath.Base(targetBase) != targetBase || targetBase == "." || targetBase == ".." || targetBase == "" {
		return errors.New("expected absolute paths and a target WAL basename")
	}
	if err := RequireRollbackDirectory(inputDir); err != nil {
		return err
	}
	inventory := func() (map[string]unix.Stat_t, error) {
		result := map[string]unix.Stat_t{}
		entries, e := os.ReadDir(inputDir)
		if e != nil {
			return nil, e
		}
		base := filepath.Base(source)
		for _, entry := range entries {
			name := entry.Name()
			if strings.HasPrefix(name, "."+base+".") && strings.Contains(name, ".compact-") {
				return nil, errors.New("source contains unfinished compaction files; reconcile on its original owner")
			}
			if name != base && !strings.HasPrefix(name, base+".") {
				continue
			}
			suffix := strings.TrimPrefix(name, base)
			f, known := files[suffix]
			if !known && strings.HasSuffix(suffix, ".lock") {
				f, known = files[strings.TrimSuffix(suffix, ".lock")]
			}
			if !known || f.Write == nil {
				return nil, errors.New("unrecognized gateway sidecar; retain original directory")
			}
			var st unix.Stat_t
			if err := unix.Lstat(filepath.Join(inputDir, name), &st); err != nil {
				return nil, err
			}
			if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 || st.Nlink != 1 {
				return nil, errors.New("invalid gateway state file ownership, type or link count")
			}
			result[suffix] = st
		}
		for suffix, member := range files {
			_, exists := result[suffix]
			_, lock := result[suffix+".lock"]
			if !exists && !member.Optional || suffix != ".recovery" && exists != lock {
				return nil, fmt.Errorf("incomplete gateway state %q", suffix)
			}
		}
		return result, nil
	}
	before, err := inventory()
	if err != nil {
		return err
	}
	return PublishRollbackDirectory(dest, func(stage string) error {
		keys := make([]string, 0, len(files))
		for key := range files {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, suffix := range keys {
			if _, exists := before[suffix]; !exists {
				continue
			}
			if err := files[suffix].Write(source+suffix, filepath.Join(stage, targetBase+suffix)); err != nil {
				return fmt.Errorf("rollback member %q: %w", suffix, err)
			}
		}
		after, err := inventory()
		if err != nil {
			return err
		}
		if len(before) != len(after) {
			return errors.New("gateway rollback inventory changed")
		}
		for key, a := range before {
			b, ok := after[key]
			if !ok || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size || a.Ctim != b.Ctim || a.Mtim != b.Mtim {
				return errors.New("gateway source changed during export")
			}
		}
		return nil
	})
}

// RequireRollbackDirectory rejects redirected or writable-by-others owner paths.
func RequireRollbackDirectory(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	var st unix.Stat_t
	if err != nil || resolved != path || unix.Lstat(path, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return errors.New("rollback directory must be unredirected, owned and protected")
	}
	return nil
}

// PublishRollbackDirectory admits a protected, new destination and publishes
// the entire prepared directory with one no-replace rename. Its caller holds
// every necessary source owner lock for the duration of this call.
func PublishRollbackDirectory(dest string, fill func(stage string) error) error {
	if !filepath.IsAbs(dest) || filepath.Clean(dest) != dest {
		return errors.New("expected an absolute new rollback directory")
	}
	parent := filepath.Dir(dest)
	if err := RequireRollbackDirectory(parent); err != nil {
		return err
	}
	if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
		return errors.New("use a new rollback destination directory")
	}
	stage, err := os.MkdirTemp(parent, ".rollback-stage-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if err := fill(stage); err != nil {
		return err
	}
	syncDir := func(path string) error {
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		return errors.Join(f.Sync(), f.Close())
	}
	if err = syncDir(stage); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, dest, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncDir(parent)
}

// WriteRollbackRecovery carries the actual advertised GTP epoch with the WAL.
func WriteRollbackRecovery(from, to string) error {
	info, err := os.Lstat(from)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 16 {
		return errors.New("invalid advertised recovery sidecar")
	}
	counter, found, err := readAdvertised(from)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("missing advertised recovery epoch")
	}
	return writeAdvertised(to, counter)
}

func RoleIdentity(owner []byte, role string) []byte {
	result := make([]byte, 0, len(owner)+len(role)+1)
	result = append(result, owner...)
	result = append(result, 0)
	return append(result, role...)
}
