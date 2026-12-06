package pfcpserver

import (
	"container/heap"
	"net/netip"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// One buffering episode yields one report for every QCI, including IMS
// signalling, and a Session Modification from the CP starts a new episode.
func TestDownlinkReportOncePerBufferingEpisode(t *testing.T) {
	ip := netip.MustParseAddr("127.89.5.1")
	peer := netip.AddrPortFrom(netip.MustParseAddr("127.89.5.2"), 8805)
	store := rules.NewStore()
	session, err := store.Create(rules.Session{
		UPSEID: 21, CPSEID: 121,
		PDRs: map[uint16]rules.PDR{2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 31, IP: ip}, FARID: 2}},
		FARs: map[uint32]rules.FAR{2: {ID: 2, ApplyAction: rules.ActionBuffer | rules.ActionNotifyControlPlane}},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{
		Listen: netip.AddrPortFrom(ip, 0), Advertise: ip, AccessUserIP: ip, CoreUserIP: ip,
		AllowedCP: []netip.Addr{peer.Addr()}, ReportSuppression: time.Hour, Transport: pfcptransport.DefaultConfig(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	srv.sessionOwner[session.UPSEID] = peer
	srv.associations.Setup(peer.Addr(), peer.Addr(), "", time.Now())

	for _, qci := range []uint8{5, 9} {
		if !srv.QueueDownlinkReport(session.UPSEID, 2, qci, 1, 0, time.Time{}) {
			t.Fatalf("QCI %d: first buffered packet was not reported", qci)
		}
		if srv.QueueDownlinkReport(session.UPSEID, 2, qci, 1, 0, time.Time{}) {
			t.Fatalf("QCI %d: second packet in the same episode was reported again", qci)
		}
		response := srv.sessionModification(peer, pfcp.Message{
			Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID},
		})
		cause, ok := response.Find(pfcp.IECause)
		if value, err := cause.Cause(); !ok || err != nil || value != pfcp.CauseRequestAccepted {
			t.Fatalf("modification rejected: %v %v", value, err)
		}
		// Drain the queued report so the next round starts clean.
		heap.Pop(&srv.scheduled)
		delete(srv.waiting, reportKey{session.UPSEID, 2})
		srv.pendingReports.Add(-1)
	}

	t.Run("immediate retained packet replacement", func(t *testing.T) {
		first := time.Now()
		observer := &retainedPacket{first: first}
		srv.SetSessionObserver(observer)
		offer := func(head time.Time) bool {
			return srv.QueueDownlinkReport(session.UPSEID, 2, 9, 1, 0, head)
		}
		if offer(first.Add(-time.Second)) || len(srv.scheduled) != 0 {
			t.Fatal("obsolete direct callback took a queue slot")
		}
		if !offer(first) || offer(first) {
			t.Fatal("expected one admission for the original retained packet")
		}
		observer.first = first.Add(time.Millisecond)
		if !offer(observer.first) || offer(first) || offer(observer.first) {
			t.Fatal("expected one admission for the replacement retained packet")
		}
		if srv.pendingReports.Load() != 1 || len(srv.scheduled) != 1 || !srv.scheduled[0].First.Equal(observer.first) {
			t.Fatal("replacement lost its scheduled report")
		}
	})
}
