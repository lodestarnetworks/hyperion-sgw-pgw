package rules

import (
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
)

func TestChargedWALReplayAndDrainedRollback(t *testing.T) {
	dir := t.TempDir()
	source, dest := filepath.Join(dir, "worker.wal"), filepath.Join(dir, "rollback.wal")
	w, _, err := OpenWAL(source, DefaultWALMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(2)
	s.Revision = 1
	s.ControlPeer = netip.MustParseAddrPort("192.0.2.1:8805")
	s.QuotaURRID = 80
	s.QuotaURRs = []QuotaURR{{URRID: 80, Generation: 3, HasVolumeQuota: true, VolumeQuota: 42}}
	if err := w.Commit(nil, &s); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteReleaseAWAL(source, dest, DefaultWALMaxBytes); err == nil {
		t.Fatal("downgraded an active charged session")
	}
	w, recovered, err := OpenWAL(source, DefaultWALMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered) != 1 || !reflect.DeepEqual(recovered[0].QuotaURRs, s.QuotaURRs) || recovered[0].QuotaURRID != s.QuotaURRID {
		t.Fatalf("lost grant on replay: %+v", recovered)
	}
	if err := w.Commit(&recovered[0], nil); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := WriteReleaseAWAL(source, dest, DefaultWALMaxBytes); err != nil || n != 0 {
		t.Fatalf("drained conversion: %d, %v", n, err)
	}
}
