package recoverystate

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

func TestStorePersistsCountersAndFencesOwners(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer-recovery.wal")
	identity := []byte("sgwc=london-1;peer-recovery=v1")
	store, err := Open(path, 1<<20, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path, 1<<20, identity); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("second owner error = %v, want ErrLocked", err)
	}
	if err := store.Start(); err != nil {
		t.Fatal(err)
	}
	for key, counter := range map[string]uint8{
		"s11|10.77.6.2:2123":  44,
		"s5|10.250.20.2:2123": 55,
	} {
		if err := store.Commit(key, counter); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Commit("s11|not-an-endpoint", 1); err == nil {
		t.Fatal("invalid key was accepted")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := Open(path, 1<<20, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got := reopened.Snapshot()
	if got["s11|10.77.6.2:2123"] != 44 || got["s5|10.250.20.2:2123"] != 55 || len(got) != 2 {
		t.Fatalf("recovered counters = %+v", got)
	}
}

func TestStoreCompactionPreservesLatestCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peer-recovery-compact.wal")
	identity := []byte("sgwc=compact;peer-recovery=v1")
	store, err := Open(path, 2048, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Start(); err != nil {
		t.Fatal(err)
	}
	for counter := 0; counter < 200; counter++ {
		if err := store.Commit("s11|10.77.6.2:2123", uint8(counter)); err != nil {
			t.Fatalf("counter %d: %v", counter, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, 2048, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := reopened.Snapshot()["s11|10.77.6.2:2123"]; got != 199 {
		t.Fatalf("compacted counter = %d, want 199", got)
	}
}

func TestLegacyPortAliasMigration(t *testing.T) {
	const node = "s11|10.77.6.2:2123"
	for _, test := range []struct {
		name     string
		alias    uint8
		conflict bool
	}{{"matching", 17, false}, {"conflicting", 18, true}} {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "peers")
			identity := []byte("legacy-port-state")
			j, _, err := controlstate.Open(controlstate.Config{Path: path, Magic: journalMagic, Identity: identity, MaxBytes: 1 << 20, MaxRecordBytes: 512})
			if err != nil {
				t.Fatal(err)
			}
			if err := j.Start(); err != nil {
				t.Fatal(err)
			}
			for key, counter := range map[string]uint8{node: 17, "s11|10.77.6.2:49152": test.alias} {
				raw, err := encodeRecord(key, counter)
				if err != nil {
					t.Fatal(err)
				}
				if err := j.Append(raw); err != nil {
					t.Fatal(err)
				}
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			s, err := Open(path, 1<<20, identity)
			if test.conflict {
				if err == nil {
					s.Close()
					t.Fatal("conflicting historical aliases accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if counters := s.Snapshot(); len(counters) != 1 || counters[node] != 17 {
				t.Fatalf("migrated counters: %v", counters)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			if err := s.Commit("s11|10.77.6.2:49153", 19); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			// Read the actual wire keys with the previous-format journal decoder.
			j, records, err := controlstate.Open(controlstate.Config{Path: path, Magic: journalMagic, Identity: identity, MaxBytes: 1 << 20, MaxRecordBytes: 512})
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			var last uint8
			for _, raw := range records {
				rec, err := decodeRecord(raw)
				if err != nil || rec.Key != node {
					t.Fatalf("stored peer key %q, err=%v", rec.Key, err)
				}
				last = rec.Counter
			}
			if last != 19 {
				t.Fatalf("stored counter %d", last)
			}
		})
	}
}
