package rules

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIPv6TunnelJournalRestoreDrainAndLegacySibling(t *testing.T) {
	p := filepath.Join(t.TempDir(), "worker.wal")
	next := testSession(1)
	next.Revision = 1
	next.Local.IP = netip.MustParseAddr("fd31::1")
	next.Remote.IP = netip.MustParseAddr("fd31::2")
	next.ControlPeer = netip.MustParseAddrPort("[fd32::2]:8805")
	next.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:1::/64")
	bearer := testDedicatedBearer(1, 100)
	bearer.Local.IP, bearer.Remote.IP = next.Local.IP, next.Remote.IP
	next.DedicatedBearers = []Bearer{bearer}
	canonicalize(&next)
	legacy := testSession(2)
	legacy.Revision = 1
	w, _, err := OpenWAL(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Session{&next, &legacy} {
		if err := w.Commit(nil, s); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if raw[walHeaderBytes+walRecordHeaderBytes+1] != walFormatVersionV8 {
		t.Fatal("IPv6 GTP-U record did not use frame V8")
	}
	if _, err := WriteReleaseAWAL(p, p+".live", DefaultWALMaxBytes); err == nil {
		t.Fatal("live IPv6 outer lifetime accepted by old release exporter")
	}
	w, recovered, err := OpenWAL(p, 0)
	if err != nil || len(recovered) != 2 || !reflect.DeepEqual(recovered[0], next) || !reflect.DeepEqual(recovered[1], legacy) {
		t.Fatalf("incorrect replay: %+v %v", recovered, err)
	}
	if err = w.Commit(&next, nil); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err := WriteReleaseAWAL(p, p+".drained", DefaultWALMaxBytes); err != nil || count != 1 {
		t.Fatalf("drained export: %d %v", count, err)
	}
	converted, recovered, err := OpenWAL(p+".drained", 0)
	if err != nil {
		t.Fatal(err)
	}
	defer converted.Close()
	if len(recovered) != 1 || !reflect.DeepEqual(recovered[0], legacy) {
		t.Fatalf("lost IPv4 sibling: %+v", recovered)
	}
	frame, err := os.ReadFile(p + ".drained")
	if err != nil {
		t.Fatal(err)
	}
	oldFrame, err := encodeWALPayload(walOperationUpsert, legacy)
	if err != nil {
		t.Fatal(err)
	}
	if len(frame) != walHeaderBytes+walRecordHeaderBytes+len(oldFrame) || frame[walHeaderBytes+walRecordHeaderBytes+1] != walFormatVersionV2 {
		t.Fatal("conversion retained an incompatible lifetime")
	}
	mismatch := next
	mismatch.Remote.IP = legacy.Remote.IP
	if err := validate(mismatch); err == nil {
		t.Fatal("mismatched default bearer S5-U families accepted")
	}
}
