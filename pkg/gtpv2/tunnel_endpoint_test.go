package gtpv2

import (
	"net/netip"
	"testing"
)

func TestUserTunnelSelectsMatchingAdvertisedFamily(t *testing.T) {
	v4, v6 := netip.MustParseAddr("10.1.0.4"), netip.MustParseAddr("fd31::6")
	both := FTEID{InterfaceType: InterfaceS1UENodeBGTPU, TEID: 1, IPv4: v4, IPv6: v6}
	for _, addr := range []netip.Addr{v4, v6} {
		ie, err := NewFTEIDIE(0, both.InFamily(addr))
		if err != nil {
			t.Fatal(err)
		}
		one, err := ie.FTEID()
		if err != nil || one != EndpointFTEID(both.InterfaceType, 1, addr) || one.UserAddress() != addr {
			t.Fatalf("selected wrong address: %+v, %v", one, err)
		}
	}
	if got := EndpointFTEID(both.InterfaceType, 1, v4).InFamily(v6).UserAddress(); got.IsValid() {
		t.Fatal("unoffered IPv6 address invented")
	}
}
