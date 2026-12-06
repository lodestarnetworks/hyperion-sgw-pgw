package controlstate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ResolveAdvertisedRecovery returns the GTP Recovery (restart counter) value
// this node advertises to its peers.
//
// TS 23.007 clause 18 ties the restart counter to the loss of context: a peer
// that sees a new value deletes every context it shares with this node. The
// journal's own counter moves on every boot, but a boot that replays the
// journal keeps all its sessions, so advertising that value would make peers
// drop sessions this node still serves. The advertised value is therefore
// persisted next to the journal and only changes on a fresh start, when no
// state was carried over.
//
// path is the advertised-counter file, fresh comes from the journal and epoch
// is the journal's counter prepared for this boot.
func ResolveAdvertisedRecovery(path string, fresh bool, epoch uint8) (uint8, error) {
	return ResolveAdvertisedRecoveryStep(path, fresh, epoch, 1)
}

// ResolveAdvertisedRecoveryStep is ResolveAdvertisedRecovery with the amount
// a fresh start advances the counter by: one, or StaleRecoveryStep after
// GuardRestoredState discarded stale state.
func ResolveAdvertisedRecoveryStep(path string, fresh bool, epoch, step uint8) (uint8, error) {
	if step == 0 {
		step = 1
	}
	previous, havePrevious, err := readAdvertised(path)
	if err != nil {
		return 0, err
	}
	if havePrevious && !fresh {
		return previous, nil
	}
	next := epoch
	if !havePrevious && !fresh {
		// A legacy owner advertised the last committed WAL boot counter.
		// Open has already advanced it by one, including at uint8 wrap.
		next--
	}
	if havePrevious {
		// TS 23.007 clause 18: advance from the counter actually advertised
		// on the last generation, even when this new WAL began at its seed.
		next = previous + step
	} else if fresh {
		next += step - 1
	}
	if err := writeAdvertised(path, next); err != nil {
		return 0, err
	}
	return next, nil
}

func readAdvertised(path string) (uint8, bool, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("read advertised recovery counter %q: %w", path, err)
	}
	value, err := strconv.ParseUint(string(bytes.TrimSpace(raw)), 10, 8)
	if err != nil {
		return 0, false, fmt.Errorf("advertised recovery counter %q is corrupt: %w", path, err)
	}
	return uint8(value), true, nil
}

func writeAdvertised(path string, value uint8) error {
	return writeFileDurably(path, strconv.Itoa(int(value))+"\n", "advertised recovery counter")
}

// writeFileDurably replaces path with content through a synced temporary file
// and syncs the directory, so a crash leaves either the old or the new file.
func writeFileDurably(path, content, what string) error {
	temporary, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", what, err)
	}
	name := temporary.Name()
	defer os.Remove(name)
	if _, err := temporary.WriteString(content); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write %s: %w", what, err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync %s: %w", what, err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("write %s: %w", what, err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("install %s: %w", what, err)
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return fmt.Errorf("sync %s directory: %w", what, err)
	}
	return nil
}

func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}

// EphemeralRecovery is the restart counter a node without durable state
// advertises. Every restart of such a node loses all its contexts, so TS
// 23.007 clause 18 requires peers to see a new value each time; with nothing
// to persist the counter in, it is derived from the start time on top of the
// configured base. Two restarts collide only when they start a
// multiple of 256 seconds apart.
func EphemeralRecovery(base uint8, startUnix int64) uint8 {
	return base + uint8(startUnix)
}
