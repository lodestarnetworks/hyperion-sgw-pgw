package session

import (
	"net/netip"
	"testing"
)

func TestControlIPv6IndependentOfUserPlane(t *testing.T) {
	s := testSession(12)
	s.PGWControl.IP = netip.MustParseAddr("fd20:5::2")
	s.SGWControl.IP = netip.MustParseAddr("fd20:5::1")
	s.Switch = &DownlinkSwitch{Control: FTEID{TEID: 93, IP: netip.MustParseAddr("fd20:5::3")}, Bearers: map[uint8]FTEID{s.EBI: s.SGWUser}}
	if _, err := NewStore().Create(s); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"::", "ff02::1", "fe80::1%eth0", "127.0.0.4"} {
		s.Switch.Control.IP = netip.MustParseAddr(target)
		if _, err := NewStore().Create(s); err == nil {
			t.Fatal("accepted incompatible relocation control address")
		}
	}
	s.Switch = nil
	s.SGWControl.IP = netip.MustParseAddr("192.0.2.1")
	if _, err := NewStore().Create(s); err == nil {
		t.Fatal("accepted mismatched S5-C families")
	}
}
