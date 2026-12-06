package pfcpserver

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	association "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	transport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type failOneRemoval struct{}

func (failOneRemoval) Apply(prev, next *rules.Session) error {
	if next == nil && prev.UPSEID == 2 {
		return errors.New("forwarding backend could not remove one session")
	}
	return nil
}

func TestGraceRebuildRequiresCompleteOwnedPurge(t *testing.T) {
	peer := netip.MustParseAddrPort("127.0.0.1:8805")
	for _, tc := range []struct {
		name      string
		applier   rules.Applier
		second    netip.AddrPort
		remaining int
	}{
		{"incomplete backend deletion", failOneRemoval{}, peer, 1},
		{"inventory from different port", nil, netip.AddrPortFrom(peer.Addr(), 8810), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := rules.NewStoreWithApplier(5, tc.applier)
			s, err := New(Config{UserIP: peer.Addr(), Advertise: peer.Addr(), Listen: netip.AddrPortFrom(peer.Addr(), 0),
				AllowedCP: []netip.Addr{peer.Addr()}, Transport: transport.DefaultConfig()}, st)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			now := time.Now().UTC()
			s.associations, err = association.New(association.Config{Timeout: time.Second, GraceWindow: time.Second, Now: func() time.Time { return now }})
			if err != nil {
				t.Fatal(err)
			}
			node, _ := pfcp.NewNodeIDIE(peer.Addr(), "")
			ts, _ := pfcp.NewRecoveryTimeStampIE(now)
			setup := pfcp.Message{IEs: []pfcp.IE{node, ts}}
			s.associationSetup(peer, setup)
			for i, owner := range []netip.AddrPort{peer, tc.second} {
				id := uint64(i + 1)
				session := rules.Session{CPSEID: id, UPSEID: id, UEIPv4: netip.AddrFrom4([4]byte{10, 1, 0, byte(id)}),
					Local: rules.Tunnel{IP: peer.Addr(), TEID: uint32(id)}, Remote: rules.Tunnel{IP: peer.Addr(), TEID: 100 + uint32(id)},
					UplinkGateOpen: true, DownlinkGateOpen: true, ControlPeer: owner}
				if _, err := st.Create(session); err != nil {
					t.Fatal(err)
				}
				s.sessionOwner[id] = owner
			}
			now = now.Add(2 * time.Second)
			s.sweepAssociations()
			now = now.Add(2 * time.Second)
			s.sweepAssociations()
			if st.Count() != tc.remaining || s.associations.State(peer.Addr()) != association.StateUnavailable {
				t.Fatalf("unexpected expiry state %s, remaining %d", s.associations.State(peer.Addr()), st.Count())
			}
			s.associationSetup(peer, setup)
			if s.bindings[peer.Addr()].rebuild != nil || s.AssociationState(peer.Addr()) != association.StateReconciling || st.Count() != tc.remaining {
				t.Fatal("unproved purge permitted missing-session reconstruction")
			}
		})
	}
}

func TestOutstandingColdInventoryIsBoundedAcrossControllers(t *testing.T) {
	first := netip.MustParseAddr("127.0.0.1")
	second := first.Next()
	s := &Server{store: rules.NewStoreWithLimit(2), bindings: make(map[netip.Addr]controlBinding)}
	inventory := s.reserveRebuild(first, 2)
	if inventory == nil {
		t.Fatal("inventory within capacity refused")
	}
	inventory.paths[77] = purgedPath{ipv4: netip.MustParseAddr("10.0.0.1")}
	s.bindings[first] = controlBinding{rebuild: inventory}
	if s.reserveRebuild(second, 1) != nil {
		t.Fatal("competing inventory exceeded worker capacity")
	}
	next := s.reserveRebuild(first, 1)
	if next == nil || next.reserved != 2 || next.paths[77] != inventory.paths[77] {
		t.Fatal("second outage lost an unclaimed session identity")
	}
	if s.reserveRebuild(first, 2) != nil {
		t.Fatal("repeated outage exceeded worker capacity")
	}
	delete(s.bindings, first)
	if s.reserveRebuild(second, 1) == nil || s.reserveRebuild(first, 0) != nil {
		t.Fatal("release retained capacity or an empty outage acquired capacity")
	}
}
