package pfcpserver

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	pt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type markerWAL struct {
	fail   bool
	writes int
}

func (w *markerWAL) Commit(prev, next *rules.Session) error {
	if w.fail {
		return errors.New("fixture durable write unavailable")
	}
	w.writes++
	return nil
}

type markerRecorder struct {
	store    *rules.Store
	fail     bool
	sent     []rules.Tunnel
	sentMark pfcp.TransportMark
}

func (*markerRecorder) LockPathSwitch(uint64) (func(), bool) { return func() {}, true }
func (m *markerRecorder) PrepareEndMarker(local, remote rules.Tunnel, mark pfcp.TransportMark) (func() error, error) {
	return func() error {
		now, ok := m.store.FindByUPSEID(10)
		if !ok || now.Remote == remote || now.Local != local {
			return errors.New("fixture detected pre-commit send")
		}
		if m.fail {
			return errors.New("fixture socket unavailable")
		}
		m.sent = append(m.sent, remote)
		m.sentMark = mark
		return nil
	}, nil
}

func TestSxbOldPathMarkerCommitReplayAndInventory(t *testing.T) {
	for _, base := range []string{"192.0.2.11", "fd22:aa::11"} {
		t.Run(base, func(t *testing.T) { checkMarkerCommitReplay(t, netip.MustParseAddr(base)) })
	}
}

func checkMarkerCommitReplay(t *testing.T, address netip.Addr) {
	peer := netip.MustParseAddrPort("127.0.0.1:8805")
	local := rules.Tunnel{IP: address, TEID: 5}
	old := rules.Tunnel{IP: address.Next(), TEID: 7}
	next := rules.Tunnel{IP: old.IP.Next(), TEID: 8}
	wal := new(markerWAL)
	st := rules.NewStoreWithParticipants(3, nil, wal)
	rec := &markerRecorder{store: st}
	s, err := New(Config{UserIP: local.IP, Advertise: peer.Addr(), Listen: netip.AddrPortFrom(peer.Addr(), 0), AllowedCP: []netip.Addr{peer.Addr()}, Transport: pt.DefaultConfig(), EndMarkers: rec}, st)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.associations.Setup(peer.Addr(), peer.Addr(), "", time.Now())
	seed := func(id uint64) {
		u := rules.Session{CPSEID: id + 1, UPSEID: id, UEIPv4: netip.AddrFrom4([4]byte{10, 1, 1, byte(id)}), Local: local, Remote: old, DownlinkMark: 47, MaxDownlinkBitsPerSecond: 120000, UplinkGateOpen: true, DownlinkGateOpen: true, ControlPeer: peer}
		if id != 10 {
			u.Local.TEID++
			u.Remote.TEID++
		}
		if _, err := st.Create(u); err != nil {
			t.Fatal(err)
		}
		s.sessionOwner[id] = peer
	}
	seed(10)
	far := func(id uint32, target rules.Tunnel) pfcp.IE {
		ie := testCreateFAR(t, id, pfcp.InterfaceAccess, &target)
		children, _ := ie.Children()
		params, _ := children[2].Children()
		children[2], _ = pfcp.NewGroupedIE(pfcp.IEUpdateForwardingParameters, append(params, pfcp.NewPFCPSMReqFlagsIE(pfcp.SMReqSendEndMarker))...)
		update, _ := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, children...)
		return update
	}
	run := func(want uint8, ies ...pfcp.IE) {
		t.Helper()
		resp := s.sessionModification(peer, pfcp.Message{Header: pfcp.Header{HasSEID: true, SEID: 10}, IEs: ies})
		code, _ := resp.Find(pfcp.IECause)
		c, _ := code.Cause()
		if c != want {
			t.Fatalf("cause %d wanted %d", c, want)
		}
	}
	run(pfcp.CauseRuleCreationFailure, far(2, next), far(99, next))

	s.config.EndMarkers = nil
	run(pfcp.CauseRuleCreationFailure, far(2, next))
	s.config.EndMarkers = rec
	first, _ := st.FindByUPSEID(10)
	if first.Remote != old || len(rec.sent) != 0 {
		t.Fatal("uncommitted switch emitted an End Marker")
	}
	run(pfcp.CauseRequestAccepted, far(2, next))
	run(pfcp.CauseRequestAccepted, far(2, next))
	if actual, _ := st.FindByUPSEID(10); actual.Remote != next || actual.DownlinkMark != 47 || actual.MaxDownlinkBitsPerSecond != 120000 || actual.Revision != first.Revision+1 || wal.writes != 2 || len(rec.sent) != 1 || rec.sent[0] != old || rec.sentMark != 47 {
		t.Fatal("idempotence or bearer state incorrect", actual, rec.sent, wal.writes)
	}
	seed(20)
	setup := func(stamp time.Time) {
		n, _ := pfcp.NewNodeIDIE(peer.Addr(), "")
		ts, _ := pfcp.NewRecoveryTimeStampIE(stamp)
		s.associationSetup(peer, pfcp.Message{IEs: []pfcp.IE{n, ts}})
	}
	setup(time.Now().Add(time.Hour))
	if len(s.reconcilePending[peer.Addr()]) != 2 {
		t.Fatal("recovery inventory not populated")
	}
	run(pfcp.CauseRequestAccepted, far(2, next))
	reply := s.associationUpdate(peer)
	code, _ := reply.Find(pfcp.IECause)
	cause, _ := code.Cause()
	if cause != pfcp.CauseRequestAccepted || st.Count() != 1 || len(rec.sent) != 1 {
		t.Fatal("reconciliation purged retained session or missed stale sibling")
	}
	rec.fail = true
	run(pfcp.CauseRequestAccepted, far(2, old))
	run(pfcp.CauseRequestAccepted, far(2, old))
	if last, _ := st.FindByUPSEID(10); last.Remote != old || s.Counters().EndMarkersSent != 1 || s.Counters().EndMarkerSendErrors != 1 {
		t.Fatal("local send failure rolled back a published route or was not counted")
	}

	wal.fail = true
	rec.fail = false
	run(pfcp.CauseSystemFailure, far(2, next))
	run(pfcp.CauseSystemFailure, far(2, next))
	if last, _ := st.FindByUPSEID(10); last.Remote != old || len(rec.sent) != 1 || s.Counters().EndMarkersSent != 1 {
		t.Fatal("failed WAL commit sent a phantom marker")
	}
}
