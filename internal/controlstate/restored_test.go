package controlstate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func writeState(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A heartbeat older than the limit moves only the session journal aside and
// asks for the large counter step; fresher, missing or future heartbeats
// leave the state alone.
func TestGuardRestoredState(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "sgwc.wal")
	writeState(t, state, "journal")
	writeState(t, state+".recovery", "7\n")
	writeState(t, state+".peers", "peers")
	beat := time.Unix(1_800_000_000, 0)

	// No heartbeat yet: state written before the guard was enabled.
	if step, _, moved, err := GuardRestoredState(state, time.Hour, beat); err != nil || step != 1 || moved != "" {
		t.Fatalf("without heartbeat: step %d moved %q err %v", step, moved, err)
	}
	if err := WriteHeartbeat(state, beat); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		limit time.Duration
		now   time.Time
	}{
		{"disabled", 0, beat.Add(48 * time.Hour)},
		{"fresh", time.Hour, beat.Add(59 * time.Minute)},
		{"clock went back", time.Hour, beat.Add(-3 * time.Hour)},
	} {
		if step, _, moved, err := GuardRestoredState(state, c.limit, c.now); err != nil || step != 1 || moved != "" {
			t.Fatalf("%s: step %d moved %q err %v", c.name, step, moved, err)
		}
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatalf("journal moved early: %v", err)
	}

	now := beat.Add(3 * time.Hour)
	step, age, moved, err := GuardRestoredState(state, time.Hour, now)
	if err != nil || step != StaleRecoveryStep || age != 3*time.Hour {
		t.Fatalf("stale: step %d age %s err %v", step, age, err)
	}
	if want := state + ".stale-1800010800"; moved != want {
		t.Fatalf("moved to %q, want %q", moved, want)
	}
	if raw, err := os.ReadFile(moved); err != nil || string(raw) != "journal" {
		t.Fatalf("quarantined journal %q %v", raw, err)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("journal still in place: %v", err)
	}
	for _, companion := range []string{".recovery", ".peers"} {
		if _, err := os.Stat(state + companion); err != nil {
			t.Fatalf("companion %s touched: %v", companion, err)
		}
	}
	// With no journal left, a stale heartbeat still asks for the large step:
	// the counter file may be as old as the heartbeat.
	step, _, moved, err = GuardRestoredState(state, time.Hour, now.Add(time.Second))
	if err != nil || step != StaleRecoveryStep || moved != "" {
		t.Fatalf("stale without journal: step %d moved %q err %v", step, moved, err)
	}
}

func TestGuardRejectsCorruptHeartbeat(t *testing.T) {
	state := filepath.Join(t.TempDir(), "pgwc.wal")
	writeState(t, HeartbeatPath(state), "yesterday")
	if _, _, _, err := GuardRestoredState(state, time.Hour, time.Now()); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt heartbeat accepted: %v", err)
	}
}

// After stale state, the counter moves by StaleRecoveryStep. The new value
// differs from, and is newer in serial-number order than, every value that up
// to StaleRecoveryStep-1 ordinary fresh starts could have advertised since the
// restored copy (TS 23.007 clause 18).
func TestStaleRecoveryStepOutrunsOrdinaryRestarts(t *testing.T) {
	for _, restored := range []uint8{0, 7, 155, 200, 255} {
		path := filepath.Join(t.TempDir(), "state.recovery")
		if err := writeAdvertised(path, restored); err != nil {
			t.Fatal(err)
		}
		next, err := ResolveAdvertisedRecoveryStep(path, true, 3, StaleRecoveryStep)
		if err != nil || next != restored+StaleRecoveryStep {
			t.Fatalf("restored %d: next %d err %v", restored, next, err)
		}
		for ordinary := 0; ordinary < int(StaleRecoveryStep); ordinary++ {
			seen := restored + uint8(ordinary)
			if next == seen || !gtpv2.NewerRecovery(seen, next) {
				t.Fatalf("restored %d: %d is not newer than %d after %d ordinary restarts", restored, next, seen, ordinary)
			}
		}
		// A replayed journal keeps the value whatever the step.
		if kept, err := ResolveAdvertisedRecoveryStep(path, false, 4, StaleRecoveryStep); err != nil || kept != next {
			t.Fatalf("restored %d: replay changed %d to %d (%v)", restored, next, kept, err)
		}
	}
	// Without a counter file the first value is the journal epoch plus the
	// extra step, and an ordinary step keeps today's behaviour.
	dir := t.TempDir()
	if got, err := ResolveAdvertisedRecoveryStep(filepath.Join(dir, "a"), true, 9, StaleRecoveryStep); err != nil || got != 9+StaleRecoveryStep-1 {
		t.Fatalf("no counter file: %d %v", got, err)
	}
	if got, err := ResolveAdvertisedRecoveryStep(filepath.Join(dir, "b"), true, 9, 1); err != nil || got != 9 {
		t.Fatalf("ordinary first boot: %d %v", got, err)
	}
}

func TestKeepHeartbeatRefreshesUntilStopped(t *testing.T) {
	state := filepath.Join(t.TempDir(), "sgwc.wal")
	if err := WriteHeartbeat(state, time.Unix(1, 0)); err != nil {
		t.Fatal(err)
	}
	stop := KeepHeartbeat(context.Background(), state, 10*time.Millisecond, func(err error) { t.Error(err) })
	deadline := time.Now().Add(5 * time.Second)
	for {
		beat, ok, err := ReadHeartbeat(state)
		if err != nil {
			t.Fatal(err)
		}
		if ok && beat.Unix() > 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("heartbeat never refreshed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	if err := WriteHeartbeat(state, time.Unix(2, 0)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if beat, _, _ := ReadHeartbeat(state); beat.Unix() != 2 {
		t.Fatalf("heartbeat written after stop: %d", beat.Unix())
	}
	if got := HeartbeatInterval(time.Hour); got != time.Minute {
		t.Fatalf("interval for 1h: %s", got)
	}
	if got := HeartbeatInterval(2 * time.Minute); got != 30*time.Second {
		t.Fatalf("interval for 2m: %s", got)
	}
}
