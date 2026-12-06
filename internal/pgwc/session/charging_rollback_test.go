package session

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

func TestChargingRollbackPreservesHistoryAndLiveLegacyBearers(t *testing.T) {
	dir := t.TempDir()
	path, to := filepath.Join(dir, "original"), filepath.Join(dir, "rollback")
	identity := []byte("pgw-charging-history-test")
	w, _, err := OpenWAL(path, 1<<20, identity, 31)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, w)
	legacy, err := store.Create(testSession(5))
	if err != nil {
		t.Fatal(err)
	}
	if legacy.EffectiveChargingID() != legacy.PGWUser.TEID {
		t.Fatal("legacy ID changed")
	}
	candidate := testSession(6)
	candidate.ChargingID = 81
	active, err := store.Create(candidate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.Update(active.ID, active.Revision, func(s *Session) error { s.ChargingID++; return nil }); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("mutable default charging ID: %v", err)
	}
	if _, err = WriteLegacyChargingWAL(path, to, 1<<20, identity); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("active owner: %v", err)
	}
	w.Close()
	if _, err = WriteLegacyChargingWAL(path, to, 1<<20, identity); err == nil {
		t.Fatal("exported live assigned default")
	}
	w, live, err := OpenWAL(path, 1<<20, identity, 31)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 2 || live[1].ChargingID != 81 {
		t.Fatal("lost explicit ID on restart")
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	store = NewStoreWithPersister(10, w)
	if err = store.Restore(live); err != nil {
		t.Fatal(err)
	}
	if err = store.Delete(active.ID, active.Revision); err != nil {
		t.Fatal(err)
	}
	b := testDedicatedBearer(6)
	b.ChargingID = 82
	legacy, err = store.Update(legacy.ID, legacy.Revision, func(s *Session) error { s.DedicatedBearers = map[uint8]Bearer{6: b}; return nil })
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err = WriteLegacyChargingWAL(path, to, 1<<20, identity); err == nil {
		t.Fatal("exported live assigned dedicated bearer")
	}
	w, live, err = OpenWAL(path, 1<<20, identity, 31)
	if err != nil {
		t.Fatal(err)
	}
	if live[0].DedicatedBearers[6].ChargingID != 82 {
		t.Fatal("lost dedicated charging ID on restart")
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	store = NewStoreWithPersister(10, w)
	if err = store.Restore(live); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Update(legacy.ID, legacy.Revision, func(s *Session) error {
		b := s.DedicatedBearers[6]
		b.ChargingID++
		s.DedicatedBearers[6] = b
		return nil
	}); !errors.Is(err, ErrInvalidSession) {
		t.Fatal("mutable dedicated charging ID")
	}
	legacy, err = store.Update(legacy.ID, legacy.Revision, func(s *Session) error { delete(s.DedicatedBearers, 6); return nil })
	if err != nil {
		t.Fatal(err)
	}
	total := w.Stats().Records
	w.Close()
	baseline, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := WriteLegacyChargingWAL(path, to, 1<<20, identity); n != 1 || err != nil {
		t.Fatalf("export=%d %v", n, err)
	}
	dst, err := os.ReadFile(to)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(baseline, []byte("ChargingID")) || bytes.Contains(dst, []byte("ChargingID")) {
		t.Fatal("legacy history still contains explicitly assigned IDs")
	}
	if st, err := os.Stat(to); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("export is not private")
	}
	if _, err = WriteLegacyChargingWAL(path, to, 1<<20, identity); !errors.Is(err, os.ErrExist) {
		t.Fatalf("overwrite accepted: %v", err)
	}
	w, live, err = OpenWAL(to, 1<<20, identity, 31)
	if err != nil {
		t.Fatal(err)
	}
	if w.Stats().Records != total || w.RecoveryCounter() != 34 || len(live) != 1 || !reflect.DeepEqual(live[0], legacy) {
		t.Fatal("lost history, epoch or current state")
	}
	w.Close()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err = WriteLegacyChargingWAL(path, to+"-torn", 1<<20, identity); !errors.Is(err, controlstate.ErrCorrupt) {
		t.Fatalf("exported torn WAL: %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, append(baseline, 1)) {
		t.Fatal("export changed source")
	}
}

func TestMappedDefaultRequiresDrainAndExportsHistoricalGates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "default.wal")
	to := path + ".legacy"
	identity := []byte("default-rule-rollback")
	w, _, err := OpenWAL(path, 1<<20, identity, 5)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	s := NewStoreWithPersister(8, w)
	candidate := testSession(8)
	candidate.GxSessionID = "gx-fixture"
	candidate.DefaultRule.Owner = "gx-fixture-rule"
	current, err := s.Create(candidate)
	if err != nil {
		t.Fatal(err)
	}
	current, err = s.Update(current.ID, current.Revision, func(v *Session) error { v.DefaultRule.Closed = true; v.DefaultRule.Pending = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteLegacyChargingWAL(path, to, 1<<20, identity); err == nil {
		t.Fatal("exported a managed live default bearer")
	}
	w, live, err := OpenWAL(path, 1<<20, identity, 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(live) != 1 || live[0].DefaultRule != current.DefaultRule {
		t.Fatal("pending gate did not survive restart")
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	s = NewStoreWithPersister(8, w)
	if err = s.Restore(live); err != nil {
		t.Fatal(err)
	}
	if err = s.Delete(current.ID, current.Revision); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if n, err := WriteLegacyChargingWAL(path, to, 1<<20, identity); err != nil || n != 0 {
		t.Fatalf("drained export %d %v", n, err)
	}
	raw, err := os.ReadFile(to)
	if err != nil || bytes.Contains(raw, []byte("DefaultRule")) || !bytes.Contains(raw, []byte("gx-fixture")) {
		t.Fatal("export lost historical Gx binding or retained new gate fields")
	}
}
