package session

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReleaseAPGWRateEvidenceUsesOriginalLiveCreate(t *testing.T) {
	for _, mode := range []string{"original", "compacted", "updated"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "pgwc.wal")
			id := []byte("private-pgw-evidence")
			w, _, err := OpenWAL(path, 1<<20, id, 40)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			store := NewStoreWithPersister(2, w)
			created, err := store.Create(testSession(10))
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "compacted":
				if err := w.compactLocked(); err != nil {
					t.Fatal(err)
				}
			case "updated":
				if _, err := store.Update(created.ID, created.Revision, func(*Session) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			digest := fmt.Sprintf("%x", sha256.Sum256(raw))
			called := false
			check := func(rows []Session, original map[uint64]bool) error {
				called = true
				if len(rows) != 1 || original[rows[0].ID] != (mode == "original") {
					t.Fatal("incorrect creation witness")
				}
				return nil
			}
			if err := WithReleaseARateWitness(path, 1<<20, id, digest, check); err == nil || called {
				t.Fatal("admitted active PGW writer")
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if err := WithReleaseARateWitness(path, 1<<20, id, digest, check); err != nil || !called {
				t.Fatal("stopped PGW witness", err)
			}
			raw, err = os.ReadFile(path)
			if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
				t.Fatal("source changed")
			}
		})
	}
}
