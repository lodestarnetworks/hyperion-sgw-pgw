package rules

import (
	"net/netip"
	"testing"
)

func TestAccessPeerFollowsBearerAcrossHandoverAndIdle(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.10")
	next := netip.MustParseAddr("192.0.2.11")
	session := validRules()
	session.PDRs[2] = PDR{ID: 2, SourceInterface: SourceCore, LocalFTEID: FTEID{TEID: 301, IP: netip.MustParseAddr("192.0.2.1")}, FARID: 2, URRIDs: []uint32{1}}
	f := FAR{ID: 2, ApplyAction: ActionForward, DestinationInterface: DestinationAccess, OuterHeader: &FTEID{TEID: 19, IP: first}}
	session.FARs[2] = f
	store := NewStore()
	active, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(want netip.Addr) {
		t.Helper()
		m, found := store.LookupPacket(SourceAccess, 100)
		if !found || m.AccessPeer != want {
			t.Fatalf("access peer=%v wanted %v, found=%v", m.AccessPeer, want, found)
		}
	}
	verify(first)
	update := func(change func(*Session)) {
		t.Helper()
		active, err = store.Update(active.UPSEID, active.Revision, func(s *Session) error { change(s); return nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	update(func(s *Session) { far := s.FARs[2]; far.OuterHeader.IP = next; s.FARs[2] = far })
	verify(next)
	update(func(s *Session) {
		far := s.FARs[2]
		far.ApplyAction = ActionDrop
		far.OuterHeader = nil
		s.FARs[2] = far
	})
	verify(netip.Addr{})
	update(func(s *Session) { s.FARs[2] = f; p := s.PDRs[2]; p.ID = 3; p.LocalFTEID.TEID = 302; s.PDRs[3] = p })
	verify(netip.Addr{})
}
