package pfcp

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestSingleAddressGTPUTunnelWireFamilies(t *testing.T) {
	for _, sample := range []struct {
		address     string
		flag        byte
		description uint16
		removal     byte
	}{
		{"10.1.0.1", 1, 0x0100, 0}, {"fd41::9", 2, 0x0200, 1},
	} {
		addr := netip.MustParseAddr(sample.address)
		ie, err := NewFTEIDIE(TunnelFTEID(0x10203040, addr))
		if err != nil {
			t.Fatal(err)
		}
		want := append([]byte{sample.flag, 0x10, 0x20, 0x30, 0x40}, addr.AsSlice()...)
		if !bytes.Equal(ie.Value, want) {
			t.Fatalf("F-TEID for %s: %x", addr, ie.Value)
		}
		decoded, err := ie.FTEID()
		if err != nil || decoded.TunnelAddress() != addr {
			t.Fatalf("bad F-TEID decode %v", err)
		}
		outer, err := NewOuterHeaderCreationIE(GTPUHeader(0x10203040, addr))
		if err != nil {
			t.Fatal(err)
		}
		want = append([]byte{byte(sample.description >> 8), 0, 0x10, 0x20, 0x30, 0x40}, addr.AsSlice()...)
		if !bytes.Equal(outer.Value, want) {
			t.Fatalf("OHC for %s: %x", addr, outer.Value)
		}
		h, err := outer.OuterHeaderCreation()
		if err != nil || h.TunnelAddress() != addr || GTPURemoval(addr) != sample.removal {
			t.Fatalf("bad OHC/removal for %s", addr)
		}
	}
	dual := FTEID{TEID: 1, IPv4: netip.MustParseAddr("10.1.0.1"), IPv6: netip.MustParseAddr("fd41::9")}
	if dual.TunnelAddress().IsValid() {
		t.Fatal("accepted ambiguous dual-family PDI on single-address receiver")
	}
}
