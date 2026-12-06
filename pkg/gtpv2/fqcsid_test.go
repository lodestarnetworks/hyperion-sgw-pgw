package gtpv2

import (
	"net/netip"
	"testing"
)

func TestFQCSIDRoundTripAndSharing(t *testing.T) {
	for _, addr := range []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("fd00::1")} {
		f := FQCSIDForAddress(addr, 7, 9)
		ie, err := NewFQCSIDIE(FQCSIDSGWInstance, f)
		if err != nil {
			t.Fatal(err)
		}
		back, err := ie.FQCSID()
		if err != nil || !back.Shares(FQCSIDForAddress(addr, 9)) || back.Shares(FQCSIDForAddress(addr, 8)) || ie.Instance != 1 {
			t.Fatalf("round trip %+v %v", back, err)
		}
	}
	if FQCSIDForAddress(netip.MustParseAddr("10.0.0.1"), 1).Shares(FQCSIDForAddress(netip.MustParseAddr("10.0.0.2"), 1)) {
		t.Fatal("different nodes share a connection set")
	}
	if _, err := (IE{Type: IEFQCSID, Value: []byte{0x01, 10, 0, 0}}).FQCSID(); err == nil {
		t.Fatal("accepted a truncated FQ-CSID")
	}
}
