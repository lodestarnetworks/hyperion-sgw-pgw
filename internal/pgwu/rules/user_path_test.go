package rules

import (
	"net/netip"
	"testing"
)

func TestMonitoredWorkerNextHopLifecycle(t *testing.T) {
	s := NewStoreWithLimit(4)
	session := testSession(1)
	session.ControlPeer = netip.MustParseAddrPort("[fd01::1]:8805")
	session.DedicatedBearers = []Bearer{testDedicatedBearer(1, 100)}
	session.DedicatedBearers[0].Remote.IP = netip.MustParseAddr("10.202.20.21")
	watch := []netip.Addr{session.Remote.IP, session.DedicatedBearers[0].Remote.IP}
	one, err := s.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	s.MonitorUserPaths(watch)
	check := func(peer netip.Addr, active bool) {
		t.Helper()
		found := false
		s.WithUserPathOwner(peer, func(owner netip.AddrPort) {
			if owner != session.ControlPeer {
				t.Fatal("incorrect owner")
			}
			found = true
		})
		if active != found {
			t.Fatal("incorrect path membership", active, found)
		}
	}
	check(watch[0], true)
	check(watch[1], true)
	two, err := s.Update(one.UPSEID, one.Revision, func(next *Session) error { next.DedicatedBearers = nil; return nil })
	if err != nil {
		t.Fatal(err)
	}
	check(watch[0], true)
	check(watch[1], false)
	if err := s.Delete(two.UPSEID, two.Revision); err != nil {
		t.Fatal(err)
	}
	check(watch[0], false)
}
