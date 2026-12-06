package charging

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestReservationsRestartLegacyCollisionAndFencing(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "charging")
	owner := []byte("pgw-1")
	if _, err := Open(path, owner, nil); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing checkpoint: %v", err)
	}
	if err := Provision(path, owner); err != nil {
		t.Fatal(err)
	}
	if err := Provision(path, owner); err == nil {
		t.Fatal("reprovisioned existing state")
	}
	if _, err := Open(path, []byte("pgw-2"), nil); !errors.Is(err, controlstate.ErrIdentityMismatch) {
		t.Fatalf("wrong owner: %v", err)
	}
	live := []session.Session{{PGWUser: session.FTEID{TEID: 1}, DedicatedBearers: map[uint8]session.Bearer{6: {PGWUser: session.FTEID{TEID: 3}}}}}
	a, err := Open(path, owner, live)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Open(path, owner, nil); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("second owner: %v", err)
	}
	for _, expected := range []uint32{2, 4} {
		if got, err := a.Allocate(); err != nil || got != expected {
			t.Fatalf("id=%d want=%d err=%v", got, expected, err)
		}
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Allocate(); err == nil {
		t.Fatal("closed ledger returned cached identifier")
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte{0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	live = append(live, session.Session{ChargingID: 2})
	a, err = Open(path, owner, live)
	if err != nil {
		t.Fatal(err)
	}
	if !a.wal.Stats().RecoveredTail {
		t.Fatal("partial uncommitted frame not recovered")
	}
	const count = 2048
	ch := make(chan uint32, count)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range count / 16 {
				id, err := a.Allocate()
				if err != nil {
					t.Error(err)
					return
				}
				ch <- id
			}
		}()
	}
	wg.Wait()
	close(ch)
	seen := map[uint32]bool{}
	for id := range ch {
		if id <= blockSize || seen[id] {
			t.Fatalf("reused id %d", id)
		}
		seen[id] = true
	}
	if len(seen) != count {
		t.Fatal("missing ids")
	}
	a.Close()
	for _, bad := range [][]session.Session{{{ChargingID: math.MaxUint32}}, {{ChargingID: 2}, {PGWUser: session.FTEID{TEID: 2}}}} {
		if _, err := Open(path, owner, bad); err == nil {
			t.Fatal("accepted inconsistent restored IDs")
		}
	}
}

func TestFinalReservationNeverWraps(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "charging")
	owner := []byte("pgw-end")
	j, _, err := controlstate.Open(config(path, owner, false))
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Start(); err != nil {
		t.Fatal(err)
	}
	if err = j.Append(mark(math.MaxUint32 - 2)); err != nil {
		t.Fatal(err)
	}
	j.Close()
	a, err := Open(path, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint32{math.MaxUint32 - 1, math.MaxUint32} {
		if id, err := a.Allocate(); id != want || err != nil {
			t.Fatalf("last block got %d %v", id, err)
		}
	}
	for range 2 {
		if id, err := a.Allocate(); id != 0 || !errors.Is(err, ErrExhausted) {
			t.Fatalf("exhaustion id=%d err=%v", id, err)
		}
	}
	a.Close()
	a, err = Open(path, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err = a.Allocate(); !errors.Is(err, ErrExhausted) {
		t.Fatal("restart reused exhausted space")
	}
}

func TestUncleanExitBurnsOutstandingReservation(t *testing.T) {
	const helper = "PGW_CHARGING_CRASH_FIXTURE"
	owner := []byte("pgw-crash")
	if path := os.Getenv(helper); path != "" {
		a, err := Open(path, owner, nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := a.Allocate()
		if err != nil || id != 1 {
			t.Fatalf("helper reservation %d: %v", id, err)
		}
		// No Close or deferred cleanup. The kernel releases ownership at exit.
		os.Exit(0)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "charging")
	if err := Provision(path, owner); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestUncleanExitBurnsOutstandingReservation$")
	child.Env = append(os.Environ(), helper+"="+path)
	if output, err := child.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v %s", err, output)
	}
	a, err := Open(path, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	id, err := a.Allocate()
	if id != blockSize+1 || err != nil {
		t.Fatalf("reissued previous reservation: %d %v", id, err)
	}
}
