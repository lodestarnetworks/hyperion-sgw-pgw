package rules

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBoundedWorkerWALReclaimsCompletedLifetimes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.wal")
	limit := int64(walHeaderBytes + 5*(walRecordHeaderBytes+walPayloadBytesV2))
	log, _, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	commit := func(prev, next *Session) {
		t.Helper()
		if err := log.Commit(prev, next); err != nil {
			t.Fatal(err)
		}
	}
	a := testSession(1)
	a.Revision = 1
	b := testSession(2)
	b.Revision = 1
	commit(nil, &a)
	commit(&a, nil)
	commit(nil, &b)
	updated := b
	updated.Revision++
	updated.Remote.TEID = 8888
	commit(&b, &updated)
	a.Remote.TEID = 9999
	commit(nil, &a) // a fresh lifetime reuses a previous UP-SEID.
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	log, _, err = OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	final := updated
	final.Revision++
	final.DownlinkGateOpen = false
	commit(&updated, &final)
	if _, _, err := OpenWAL(path, limit); !errors.Is(err, ErrWALLocked) {
		t.Fatalf("lost exclusive ownership after publication: %v", err)
	}
	if log.Stats().Records != 4 || log.Stats().Bytes >= limit {
		t.Fatal("obsolete generations still consume journal capacity")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	log, restored, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	if !reflect.DeepEqual(restored, []Session{a, final}) {
		t.Fatal("restart changed revision, tunnel, gate or live session")
	}
	commit(&a, nil)     // Append after restart at the limit.
	commit(&final, nil) // Reclaim the last live session at the limit.
	if log.Stats().Bytes != walHeaderBytes || log.Stats().Records != 0 {
		t.Fatal("drain did not reclaim the full journal")
	}
}
func TestFullWorkerWALAllowsDeleteAndReadmission(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.wal")
	limit := int64(walHeaderBytes + walRecordHeaderBytes + walPayloadBytesV2)
	w, _, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(1)
	s.Revision = 1
	for i := 0; i < 75; i++ {
		if err := w.Commit(nil, &s); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
		if err := w.Commit(&s, nil); err != nil {
			t.Fatalf("delete %d: %v", i, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	reloaded, rows, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer reloaded.Close()
	if len(rows) != 0 {
		t.Fatal("removed session reappeared")
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(files) != 1 {
		t.Fatal("left partial replacements")
	}
}
