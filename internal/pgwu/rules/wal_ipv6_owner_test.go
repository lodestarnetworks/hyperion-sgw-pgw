package rules

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIPv6PFCPDurableOwnershipAndDrain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "worker.wal")
	q := p + ".release-a"
	first := testSession(1)
	first.Revision = 1
	first.ControlPeer = netip.MustParseAddrPort("[fd51::23]:8805")
	w, _, err := OpenWAL(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Commit(nil, &first); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	frames, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	frame := frames[walHeaderBytes+walRecordHeaderBytes:]
	if frame[1] != 7 {
		t.Fatalf("version %d", frame[1])
	}
	if _, err := WriteReleaseAWAL(p, q, DefaultWALMaxBytes); err == nil {
		t.Fatal("accepted live IPv6 owner for IPv4 rollback")
	}
	w, restored, err := OpenWAL(p, 0)
	if err != nil || len(restored) != 1 || !reflect.DeepEqual(restored[0], first) {
		t.Fatalf("wrong restored IPv6 owner %+v, %v", restored, err)
	}
	if err = w.Commit(&first, nil); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if count, err := WriteReleaseAWAL(p, q, DefaultWALMaxBytes); err != nil || count != 0 {
		t.Fatalf("drained conversion: count %d, err %v", count, err)
	}
	w, restored, err = OpenWAL(q, 0)
	if err != nil || len(restored) != 0 {
		t.Fatalf("drained output: %+v, %v", restored, err)
	}
	defer w.Close()
	for _, adjust := range []func([]byte){
		func(b []byte) { b[18], b[19] = 0, 0 }, func(b []byte) { b[walIPv6OwnerHeader+1] = 7 },
		func(b []byte) { b[walIPv6OwnerHeader+63] = 10; b[walIPv6OwnerHeader+68] = 1 },
	} {
		bad := append([]byte(nil), frame...)
		adjust(bad)
		if _, _, err := decodeWALPayload(bad); err == nil {
			t.Fatal("ambiguous IPv6 owner frame accepted")
		}
	}
}
