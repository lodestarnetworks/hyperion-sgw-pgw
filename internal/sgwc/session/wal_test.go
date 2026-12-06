package session

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

func TestSGWCWALRoundTripRestoreAndFence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc.wal")
	identity := []byte("sgwc=london-1;s11=10.20.0.1;salt=fingerprint")
	log, recovered, err := OpenWAL(path, 1<<20, identity, 41)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 0 || log.RecoveryCounter() != 41 {
		t.Fatalf("new state recovered=%+v counter=%d", recovered, log.RecoveryCounter())
	}
	if _, _, err := OpenWAL(path, 1<<20, identity, 41); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("second SGW-C owner error = %v, want ErrLocked", err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, log)
	candidate := validSession(700)
	candidate.PDNType = 3
	created, err := store.Create(candidate)
	if err != nil {
		t.Fatal(err)
	}
	updated, err := store.Update(created.ID, created.Revision, func(candidate *Session) error {
		candidate.State = StateActive
		bearer := candidate.Bearers[5]
		bearer.State = BearerActive
		candidate.Bearers[5] = bearer
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, recovered, err := OpenWAL(path, 1<<20, identity, 41)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.RecoveryCounter() != 42 || len(recovered) != 1 || recovered[0].Revision != updated.Revision {
		t.Fatalf("reopened counter=%d recovered=%+v", reopened.RecoveryCounter(), recovered)
	}
	if err := reopened.Start(); err != nil {
		t.Fatal(err)
	}
	restored := NewStoreWithPersister(10, reopened)
	if err := restored.Restore(recovered); err != nil {
		t.Fatal(err)
	}
	got, ok := restored.FindByOwner(updated.SubscriberKey, updated.APN)
	if !ok || got.ID != updated.ID || got.State != StateActive || got.PDNType != 3 {
		t.Fatalf("restored SGW-C session = %+v, %v", got, ok)
	}
	nextCandidate := validSession(701)
	nextCandidate.SubscriberKey = "subscriber-hash-b"
	next, err := restored.Create(nextCandidate)
	if err != nil {
		t.Fatal(err)
	}
	if next.ID <= updated.ID {
		t.Fatalf("restored next ID = %d, want greater than %d", next.ID, updated.ID)
	}
}

type failingPersister struct{ err error }

func (p failingPersister) Commit(_, _ *Session) error            { return p.err }
func (p failingPersister) CommitRelocation(_, _ []Session) error { return p.err }

func TestSGWCStorePoisonsAfterDurableFailure(t *testing.T) {
	store := NewStoreWithPersister(10, failingPersister{err: errors.New("disk full")})
	if _, err := store.Create(validSession(800)); !errors.Is(err, ErrPersistence) {
		t.Fatalf("durable create error = %v, want ErrPersistence", err)
	}
	if store.Count() != 0 {
		t.Fatal("failed durable create mutated SGW-C indexes")
	}
	if _, err := store.Create(validSession(801)); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("second mutation error = %v, want ErrPoisoned", err)
	}
}

func TestSGWCWALCompactsAndRestoresLatestRevision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc-compact.wal")
	identity := []byte("sgwc=compact-test;s11=10.20.0.1;salt=fingerprint")
	log, _, err := OpenWAL(path, 16<<10, identity, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, log)
	current, err := store.Create(validSession(900))
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 80; index++ {
		current, err = store.Update(current.ID, current.Revision, func(candidate *Session) error {
			if candidate.State == StateActive {
				candidate.State = StateIdle
			} else {
				candidate.State = StateActive
			}
			return nil
		})
		if err != nil {
			t.Fatalf("update %d: %v", index, err)
		}
	}
	if stats := log.Stats(); stats.Compactions == 0 || stats.Bytes >= 16<<10 {
		t.Fatalf("SGW-C compacted stats = %+v", stats)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, recovered, err := OpenWAL(path, 16<<10, identity, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || recovered[0].Revision != current.Revision || recovered[0].State != current.State {
		t.Fatalf("compacted SGW-C recovery = %+v, want revision %d state %s", recovered, current.Revision, current.State)
	}
	if err := reopened.Start(); err != nil {
		t.Fatal(err)
	}
	restored := NewStoreWithPersister(10, reopened)
	if err := restored.Restore(recovered); err != nil {
		t.Fatal(err)
	}
	if err := restored.Delete(current.ID, current.Revision); err != nil {
		t.Fatal(err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	final, recovered, err := OpenWAL(path, 16<<10, identity, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer final.Close()
	if len(recovered) != 0 {
		t.Fatalf("deleted SGW-C session recovered after compaction: %+v", recovered)
	}
}

func TestSGWCWALSemanticFailureDoesNotCommitStartup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc-invalid.wal")
	identity := []byte("sgwc=semantic-test")
	config := controlstate.Config{
		Path: path, Magic: sgwcWALMagic, Identity: identity, MaxBytes: 1 << 20,
		MaxRecordBytes: controlstate.DefaultMaxRecord, RecoverySeed: 12,
	}
	journal, _, err := controlstate.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Append([]byte("valid frame, invalid SGW-C JSON")); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenWAL(path, 1<<20, identity, 12); !errors.Is(err, controlstate.ErrCorrupt) {
		t.Fatalf("semantic decode error = %v, want ErrCorrupt", err)
	}
	audit, records, err := controlstate.Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	if len(records) != 1 || audit.Stats().Starts != 1 || audit.RecoveryCounter() != 13 {
		t.Fatalf("semantic failure changed startup history: records=%d stats=%+v", len(records), audit.Stats())
	}
}

func TestRelocationWALRollback(t *testing.T) {
	dir := t.TempDir()
	identity := []byte("two PDNs, one S11 context")
	path := filepath.Join(dir, "clean.wal")
	wal, _, err := OpenWAL(path, 1<<20, identity, 255)
	if err != nil {
		t.Fatal(err)
	}
	if err := wal.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, wal)
	first := validSession(500)
	if _, err := store.Create(first); err != nil {
		t.Fatal(err)
	}
	second := validSession(501)
	second.S11Control = first.S11Control
	second.APN = "ims"
	second.Bearers = map[uint8]Bearer{6: {EBI: 6, QCI: 5, Default: true, State: BearerPending}}
	if _, err := store.Create(second); err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	mme := FTEID{TEID: 7654, IP: netip.MustParseAddr("192.0.2.123")}
	if err := store.RelocateMME(before[:1], mme, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("partial relocation %v", err)
	}
	if err := store.RelocateMME(before, mme, map[uint8]FTEID{12: {TEID: 99, IP: mme.IP}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown EBI %v", err)
	}
	if !reflect.DeepEqual(before, store.Snapshot()) {
		t.Fatal("rejected relocation changed PDNs")
	}
	if err := store.RelocateMME(before, mme, nil); err != nil {
		t.Fatal(err)
	}
	want := store.Snapshot()
	if want[0].MMEControl != mme || want[1].MMEControl != mme || want[0].Revision != 2 || want[1].Revision != 2 {
		t.Fatal("incomplete relocation")
	}
	if err := store.RelocateMME(before, first.MMEControl, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision %v", err)
	}
	if _, _, err := RewriteWAL(path, 1<<20, identity, 255, 10); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("active rewrite %v", err)
	}
	crash := filepath.Join(dir, "crash.wal")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crash, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	config := controlstate.Config{Path: crash, Magic: sgwcWALMagic, Identity: identity, MaxBytes: 1 << 20, RecoverySeed: 255}
	if _, _, err := controlstate.Open(config); !errors.Is(err, controlstate.ErrCorrupt) {
		t.Fatalf("legacy reader accepted relocation: %v", err)
	}
	if n, c, err := RewriteWAL(crash, 1<<20, identity, 255, 10); n != 2 || c != 1 || err != nil {
		t.Fatalf("offline conversion = %d sessions, %d records, %v", n, c, err)
	}
	for _, p := range []string{path, crash} {
		w, rows, err := OpenWAL(p, 1<<20, identity, 255)
		if err != nil {
			t.Fatal(err)
		}
		if w.Stats().ExtendedRecords != 0 || w.RecoveryCounter() != 0 || !reflect.DeepEqual(rows, want) {
			t.Fatalf("recovered %+v: %+v", w.Stats(), rows)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if n, c, err := RewriteWAL(p, 1<<20, identity, 255, 10); n != 2 || c != 0 || err != nil {
			t.Fatalf("repeated conversion = %d sessions, %d records, %v", n, c, err)
		}
	}
}

func TestTargetSGWTransferRollback(t *testing.T) {
	const size = 1 << 20
	identity := []byte("isolated SGW transfer")
	for _, phase := range []RelocationPhase{RelocationPrepared, RelocationCommitted, "deleted"} {
		t.Run(string(phase), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state")
			log, _, err := OpenWAL(path, size, identity, 9)
			if err != nil {
				t.Fatal(err)
			}
			if err := log.Start(); err != nil {
				t.Fatal(err)
			}
			store := NewStoreWithPersister(5, log)
			candidate := validSession(700)
			candidate.Relocation = RelocationPrepared
			created, err := store.Create(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if phase != RelocationPrepared {
				created, err = store.Update(created.ID, created.Revision, func(s *Session) error { s.Relocation = RelocationCommitted; return nil })
				if err != nil {
					t.Fatal(err)
				}
			}
			if phase == "deleted" {
				if err := store.Delete(created.ID, created.Revision); err != nil {
					t.Fatal(err)
				}
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			_, _, convertErr := RewriteWAL(path, size, identity, 9, 5)
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if phase == RelocationPrepared {
				if convertErr == nil || !bytes.Equal(before, after) {
					t.Fatal("rollback must refuse ambiguous transfer without changing WAL")
				}
			} else if convertErr != nil || bytes.Contains(after, []byte(`"Relocation"`)) {
				t.Fatalf("old-format conversion retained transfer fields or failed: %v", convertErr)
			}
			again, recovered, err := OpenWAL(path, size, identity, 9)
			if err != nil {
				t.Fatal(err)
			}
			defer again.Close()
			if again.RecoveryCounter() != 10 {
				t.Fatal("conversion changed recovery counter")
			}
			if phase == "deleted" {
				if len(recovered) != 0 {
					t.Fatal("deleted PDN returned after conversion")
				}
				return
			}
			if phase == RelocationCommitted {
				created.Relocation = ""
			}
			// Compare serialized state to avoid monotonic time components.
			want, _ := encodeWALRecord(walOperationSnapshot, created)
			if len(recovered) != 1 {
				t.Fatal("lost PDN")
			}
			got, _ := encodeWALRecord(walOperationSnapshot, recovered[0])
			if !bytes.Equal(got, want) {
				t.Fatal("rollback lost an established tunnel, rule or revision")
			}
		})
	}
}

func TestGuardedRollbackChecksReceiptUnderPrimaryWALOwnership(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "stopped.wal")
	id := []byte("synthetic G5 identity")
	const limit = 2 << 20
	w, _, err := OpenWAL(path, limit, id, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	debt := errors.New("unresolved command")
	_, _, err = RewriteWALGuarded(path, limit, id, 0, 10, func() error {
		if competing, _, err := OpenWAL(path, limit, id, 0); err == nil {
			_ = competing.Close()
			t.Fatal("guard allowed another WAL owner")
		}
		return debt
	})
	if !errors.Is(err, debt) {
		t.Fatalf("rollback debt lost: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("refused rewrite modified valid primary WAL", err)
	}
	if _, _, err := RewriteWALGuarded(path, limit, id, 0, 10, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	// A torn primary is evidence that needs normal recovery. A guarded
	// conversion must not repair it behind a refused sidecar check.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte{0, 1}); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	before, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = RewriteWALGuarded(path, limit, id, 0, 10, func() error { t.Fatal("guard ran on a torn primary"); return nil })
	if err == nil {
		t.Fatal("torn stopped primary passed")
	}
	after, err = os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("guarded converter silently repaired torn WAL")
	}

}
