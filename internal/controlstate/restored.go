package controlstate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// Restored-state guard.
//
// TS 23.007 clause 18: peers learn that this node lost its contexts from a new
// restart counter value. A boot that replays the session journal keeps its
// counter, because it kept its contexts. That is wrong when the journal is an
// old copy, such as a backup restored after a disk failure: the contexts
// created since the copy are gone, yet the counter, and so the peers' view of
// this node, is unchanged. The copy can also hold contexts the peers have
// since deleted, with UE addresses that were handed out again. And a fresh
// start that advances a restored counter file by one can repeat a value the
// node already advertised after the copy was made, which peers ignore.
//
// The wall clock is the one thing a restore cannot roll back. While it runs,
// the node records a heartbeat next to its state. A boot that finds the
// heartbeat older than the configured limit treats the state as stale: it
// moves the session journal aside, so the boot is a fresh start, and advances
// the advertised counter by StaleRecoveryStep instead of one.

// StaleRecoveryStep is how far a boot that discarded stale state advances the
// advertised counter. Fewer than StaleRecoveryStep ordinary fresh starts since
// the copy was made leave the new value different from every value advertised
// since, and newer than each of them in serial-number order (gtpv2.
// NewerRecovery), so peers that compare either way see the restart.
const StaleRecoveryStep uint8 = 100

// HeartbeatPath is the heartbeat file of a state file.
func HeartbeatPath(stateFile string) string { return stateFile + ".alive" }

// ReadHeartbeat returns the last heartbeat recorded for stateFile and whether
// one exists.
func ReadHeartbeat(stateFile string) (time.Time, bool, error) {
	path := HeartbeatPath(stateFile)
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, fmt.Errorf("read state heartbeat %q: %w", path, err)
	}
	seconds, err := strconv.ParseInt(string(bytes.TrimSpace(raw)), 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}, false, fmt.Errorf("state heartbeat %q is corrupt", path)
	}
	return time.Unix(seconds, 0), true, nil
}

// WriteHeartbeat records now as the latest moment stateFile was current.
func WriteHeartbeat(stateFile string, now time.Time) error {
	return writeFileDurably(HeartbeatPath(stateFile), strconv.FormatInt(now.Unix(), 10)+"\n", "state heartbeat")
}

// HeartbeatInterval is how often a node refreshes its heartbeat for a limit:
// a quarter of the limit, at most a minute.
func HeartbeatInterval(limit time.Duration) time.Duration {
	return max(time.Second, min(limit/4, time.Minute))
}

// GuardRestoredState runs before the session journal is opened. With limit
// zero it does nothing. Otherwise, when the heartbeat is older than limit, it
// moves the journal aside and returns StaleRecoveryStep as the fresh-start
// step for ResolveAdvertisedRecoveryStep, with the heartbeat's age and where
// the journal went (empty when there was none). A missing heartbeat (state
// written before the guard was enabled) and a heartbeat in the future (the
// clock went back) are not judged stale.
func GuardRestoredState(stateFile string, limit time.Duration, now time.Time) (step uint8, age time.Duration, moved string, err error) {
	if limit <= 0 || stateFile == "" {
		return 1, 0, "", nil
	}
	beat, ok, err := ReadHeartbeat(stateFile)
	if err != nil || !ok || now.Before(beat) {
		return 1, 0, "", err
	}
	if age = now.Sub(beat); age <= limit {
		return 1, age, "", nil
	}
	moved, err = quarantineJournal(stateFile, now)
	if err != nil {
		return 1, age, "", err
	}
	return StaleRecoveryStep, age, moved, nil
}

// quarantineJournal renames the session journal to <stateFile>.stale-<unix>.
// Its companions stay: the advertised counter must advance from its last
// value, and the other journals reconcile against an empty session set as
// after any loss of the session journal.
func quarantineJournal(stateFile string, now time.Time) (string, error) {
	if _, err := os.Stat(stateFile); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		return "", fmt.Errorf("inspect state file %q: %w", stateFile, err)
	}
	target := stateFile + ".stale-" + strconv.FormatInt(now.Unix(), 10)
	if _, err := os.Stat(target); err == nil {
		return "", fmt.Errorf("stale state target %q already exists", target)
	}
	if err := os.Rename(stateFile, target); err != nil {
		return "", fmt.Errorf("move stale state %q aside: %w", stateFile, err)
	}
	if err := syncDirectory(filepath.Dir(stateFile)); err != nil {
		return "", fmt.Errorf("move stale state %q aside: %w", stateFile, err)
	}
	return target, nil
}

// KeepHeartbeat refreshes the heartbeat of stateFile every interval until the
// returned stop function is called, which waits for the refresher to exit and
// records a last heartbeat. Write failures are passed to report and retried
// on the next tick.
func KeepHeartbeat(parent context.Context, stateFile string, interval time.Duration, report func(error)) (stop func()) {
	ctx, cancel := context.WithCancel(parent)
	var done sync.WaitGroup
	done.Go(func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if err := WriteHeartbeat(stateFile, now); err != nil && report != nil {
					report(err)
				}
			}
		}
	})
	return func() {
		cancel()
		done.Wait()
		if err := WriteHeartbeat(stateFile, time.Now()); err != nil && report != nil {
			report(err)
		}
	}
}
