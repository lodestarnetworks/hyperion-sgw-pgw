package rules

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// A retained lifetime starts at revision one. Keeping its original frames
// preserves revisions and exact delete matching for every supported WAL reader.
type walLifetime struct{ start, bytes int64 }
type walHistory struct {
	live  map[uint64]walLifetime
	bytes int64
}

func (h *walHistory) track(op byte, id uint64, offset, size int64) {
	current, exists := h.live[id]
	if op == walOperationDelete {
		delete(h.live, id)
		h.bytes -= current.bytes
		return
	}
	if !exists {
		if h.live == nil {
			h.live = make(map[uint64]walLifetime)
		}
		current.start = offset
	}
	current.bytes += size
	h.bytes += size
	h.live[id] = current
}

func currentWALFile(file *os.File, path string) error {
	inode, err := file.Stat()
	if err != nil {
		return err
	}
	named, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !os.SameFile(inode, named) {
		return errors.New("PGW-U journal path changed while acquiring ownership")
	}
	return nil
}

// reclaim runs under the writer mutex and commits the triggering transition in
// the replacement. Deletes can therefore succeed even at the exact byte limit.
func (w *WAL) reclaim(op byte, id uint64, record []byte) error {
	size := int64(walHeaderBytes) + w.history.bytes
	if op == walOperationDelete {
		size -= w.history.live[id].bytes
	} else {
		size += int64(len(record))
	}
	if size > w.maxBytes {
		return ErrWALCapacity
	}
	if err := currentWALFile(w.file, w.path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(w.path))
	if err != nil {
		return err
	}
	defer dir.Close()
	tmp, err := os.CreateTemp(dir.Name(), "."+filepath.Base(w.path)+".compact-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	adopted := false
	defer func() {
		if !adopted {
			_ = tmp.Close()
		}
	}()
	if err := unix.Flock(int(tmp.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return err
	}
	output := bufio.NewWriterSize(tmp, 64<<10)
	if _, err := output.WriteString(walMagic); err != nil {
		return err
	}
	next := walHistory{}
	written := uint64(0)
	// Skip the complete prefix before the oldest still-live lifetime. In a
	// churn-only workload the delete that crosses the cap can replace the
	// entire log with just the header, without scanning historical records.
	start := w.stats.Bytes
	for key, entry := range w.history.live {
		if op != walOperationDelete || key != id {
			start = min(start, entry.start)
		}
	}
	input := bufio.NewReaderSize(io.NewSectionReader(w.file, start, w.stats.Bytes-start), 64<<10)
	var header [walRecordHeaderBytes]byte
	var payload []byte
	for offset := start; offset < w.stats.Bytes; {
		if _, err := io.ReadFull(input, header[:]); err != nil {
			return err
		}
		length := int64(binary.BigEndian.Uint32(header[:4]))
		if length < walPayloadBytesV1 || length > walMaxPayloadBytes || length > w.stats.Bytes-offset-walRecordHeaderBytes {
			return ErrWALCorrupt
		}
		if int64(cap(payload)) < length {
			payload = make([]byte, length)
		}
		payload = payload[:length]
		if _, err := io.ReadFull(input, payload); err != nil {
			return err
		}
		if crc32.Checksum(payload, walCRC) != binary.BigEndian.Uint32(header[4:]) {
			return ErrWALCorrupt
		}
		key := binary.BigEndian.Uint64(payload[10:18])
		keep, live := w.history.live[key]
		frame := int64(walRecordHeaderBytes) + length
		if live && offset >= keep.start && (op != walOperationDelete || key != id) {
			if payload[0] != walOperationUpsert {
				return ErrWALCorrupt
			}
			if _, err := output.Write(header[:]); err != nil {
				return err
			}
			if _, err := output.Write(payload); err != nil {
				return err
			}
			next.track(walOperationUpsert, key, walHeaderBytes+next.bytes, frame)
			written++
		}
		offset += frame
	}
	if op != walOperationDelete {
		if _, err := output.Write(record); err != nil {
			return err
		}
		next.track(op, id, walHeaderBytes+next.bytes, int64(len(record)))
		written++
	}
	if walHeaderBytes+next.bytes != size {
		return fmt.Errorf("%w: compacted lifetime sizes differ", ErrWALCorrupt)
	}
	if err := output.Flush(); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), w.path); err != nil {
		return err
	}
	// Both inodes were exclusively locked across publication. All subsequent
	// appends use the new inode, even if the directory sync reports a fault.
	old := w.file
	w.file = tmp
	adopted = true
	w.history = next
	w.stats.Bytes = size
	w.stats.Records = written
	if err := errors.Join(dir.Sync(), old.Close()); err != nil {
		w.failed = err
		return fmt.Errorf("publish compacted PGW-U WAL: %w", err)
	}
	return nil
}
