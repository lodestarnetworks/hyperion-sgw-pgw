package controlstate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ExportRecovered writes a validated, no-replace copy of a stopped journal.
// It keeps the identity, boot history and one projected record per input
// revision. The caller must use ExistingOnly and StrictTail and validate the projected file.
func (j *Journal) ExportRecovered(to string, project func([]byte) ([]byte, error), validate func(string) error) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.strictlyRecovered || j.closed || j.started || j.stats.RecoveredTail || j.stats.Starts == 0 || !filepath.IsAbs(to) || project == nil || validate == nil {
		return errors.New("export requires a stopped intact journal, an absolute destination and a validator")
	}
	return publishExport(to, func(staged string) error {
		out, err := os.OpenFile(staged, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		err = j.writeProjected(out, project)
		if err == nil {
			err = out.Sync()
		}
		return errors.Join(err, out.Close())
	}, validate)
}

// ExportSnapshot writes a validated, no-replace copy of a stopped journal
// that holds only the caller's live snapshot, as a compaction would, under
// the same identity and boot epoch. It is for a reader that cannot replay
// the journal's history, such as an older release that rejects a record
// kind the newer one wrote.
func (j *Journal) ExportSnapshot(to string, identity []byte, snapshot [][]byte, validate func(string) error) error {
	if !filepath.IsAbs(to) || snapshot == nil || validate == nil {
		return errors.New("snapshot export requires an absolute destination, a snapshot and a validator")
	}
	return publishExport(to, func(staged string) error {
		return j.WriteRollbackJournal(staged, identity, snapshot)
	}, validate)
}

// publishExport stages a new journal in a private directory beside to,
// validates it and renames it into place without replacing anything.
func publishExport(to string, write func(staged string) error, validate func(string) error) error {
	dir := filepath.Dir(to)
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(parent.Fd()), &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
		return errors.New("destination directory must be owned by the running uid and not writable by group or others")
	}
	temp, err := os.MkdirTemp(dir, ".wal-export-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(temp)
	staged := filepath.Join(temp, "state")
	if err = write(staged); err != nil {
		return err
	}
	if err = validate(staged); err != nil {
		return fmt.Errorf("verify projected state: %w", err)
	}
	if err = unix.Renameat2(unix.AT_FDCWD, staged, int(parent.Fd()), filepath.Base(to), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return parent.Sync()
}

func (j *Journal) writeProjected(out *os.File, project func([]byte) ([]byte, error)) error {
	if err := writeFull(out, j.header); err != nil {
		return err
	}
	r := io.NewSectionReader(j.file, headerBytes, j.stats.Bytes-headerBytes)
	for {
		var header [recordHeaderBytes]byte
		if _, err := io.ReadFull(r, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		size := binary.BigEndian.Uint32(header[:4])
		if size < 3 || size > uint32(j.maxRecord+2) {
			return ErrCorrupt
		}
		raw := make([]byte, size)
		if _, err := io.ReadFull(r, raw); err != nil {
			return err
		}
		if crc32.Checksum(raw, crcTable) != binary.BigEndian.Uint32(header[4:]) {
			return ErrCorrupt
		}
		if raw[0] == recordTypeData {
			data, err := project(raw[2:])
			if err != nil {
				return err
			}
			if len(data) == 0 || len(data) > j.maxRecord {
				return ErrCapacity
			}
			raw = append([]byte{recordTypeData, recordFormatVersion}, data...)
		}
		if err := writeFull(out, makeFrame(raw)); err != nil {
			return err
		}
	}
}
