package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type discardRecorder struct {
	UserPlane
	sessions []uint64
}

func (p *discardRecorder) DropBufferedPackets(_ context.Context, s pfcpclient.Session) error {
	p.sessions = append(p.sessions, s.UPSEID)
	return nil
}

func TestPagingFailureOwnsOnlyCurrentIdlePendingPDN(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	up := &discardRecorder{UserPlane: h.up}
	g := h.gateway
	g.up = up
	internet := h.store.Snapshot()[0]
	if internet.APN != "internet" {
		t.Fatal("unexpected fixture order")
	}
	release := func(sequence uint32) {
		m := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageReleaseAccessBearersRequest, HasTEID: true, TEID: deleteTestS11TEID, SequenceNumber: sequence}}
		response, err := g.handleS11(context.Background(), h.mme, m)
		if err != nil || response == nil {
			t.Fatalf("release: %v", err)
		}
		c, _ := response.Find(gtpv2.IECause, 0)
		cause, err := c.Cause()
		if err != nil || cause.Value != 16 {
			t.Fatal("release rejected")
		}
	}
	page := func() {
		now := time.Now()
		if !g.ddn.admit(deleteTestS11TEID, pagingRequestKey{sessionID: internet.ID, ebi: 5}, 8, now) || !g.paging.start(internet.ID, 5, 9, now) {
			t.Fatal("fresh paging episode not admitted")
		}
	}
	failure := func(seq uint32, port uint16, cause uint8) {
		request := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageDownlinkDataNotificationFailureIndication, HasTEID: true, TEID: deleteTestS11TEID, SequenceNumber: seq}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}}
		reply, err := g.handleS11(context.Background(), netip.AddrPortFrom(h.mme.Addr(), port), request)
		if reply != nil || err != nil {
			t.Fatal("failure indication is one-way")
		}
	}
	// A failure before the release, or a different peer port/cause, cannot discard.
	release(0xfffffe)
	page()
	failure(0xfffffd, 2123, 87)
	failure(1, 51515, 87)
	failure(1, 2123, 110)
	if len(up.sessions) != 0 {
		t.Fatal("stale/wrong failure discarded data")
	}
	failure(1, 2123, 87)
	if len(up.sessions) != 1 || up.sessions[0] != internet.PFCPUserSEID {
		t.Fatalf("discarded %v", up.sessions)
	}
	if _, n := g.paging.snapshot(time.Now()); n != 0 {
		t.Fatal("terminal page remained pending")
	}
	page()
	failure(1, 2123, 87)
	if len(up.sessions) != 1 {
		t.Fatal("duplicate discarded a fresh page")
	}
	// Delayed, previously unseen failure from a prior access epoch. No EBI is
	// carried on the wire, so the release sequence is used as the lower bound.
	release(10)
	page()
	failure(8, 2123, 87)
	if len(up.sessions) != 1 {
		t.Fatal("previous idle episode discarded current data")
	}
	failure(11, 2123, 87)
	if len(up.sessions) != 2 {
		t.Fatal("new failure was not processed")
	}
	sibling := h.store.Snapshot()[1]
	release(20)
	g.paging.start(sibling.ID, 6, 5, time.Now())
	page()
	failure(21, 2123, gtpv2.CauseServiceDenied)
	if len(up.sessions) != 3 || up.sessions[2] != internet.PFCPUserSEID || !g.paging.awaiting(pagingRequestKey{sessionID: sibling.ID, ebi: 6}) {
		t.Fatal("service rejection was not confined to the PDN that sent the DDN")
	}
	release(30)
	g.paging.start(sibling.ID, 6, 5, time.Now())
	page()
	failure(31, 2123, gtpv2.CausePagingRestricted)
	if len(up.sessions) != 3 || g.paging.awaiting(pagingRequestKey{sessionID: internet.ID, ebi: 5}) || !g.paging.awaiting(pagingRequestKey{sessionID: sibling.ID, ebi: 6}) {
		t.Fatal("page rejection touched unrelated buffered traffic or kept the rejected episode pending")
	}
	page()
	failure(31, 2123, gtpv2.CausePagingRestricted)
	if !g.paging.awaiting(pagingRequestKey{sessionID: internet.ID, ebi: 5}) {
		t.Fatal("old rejection consumed a new page")
	}
}

func TestPagingFailureWhileActiveRetainsPage(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	up := &discardRecorder{UserPlane: h.up}
	g := h.gateway
	g.up = up
	current := h.store.Snapshot()[0]
	g.ddn.released(deleteTestS11TEID, 42)
	g.ddn.admit(deleteTestS11TEID, pagingRequestKey{sessionID: current.ID, ebi: 5}, 8, time.Now())
	g.paging.start(current.ID, 5, 9, time.Now())
	request := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: 70, HasTEID: true, TEID: deleteTestS11TEID, SequenceNumber: 43}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(87, 0)}}
	_, _ = g.handleS11(context.Background(), h.mme, request)
	if len(up.sessions) != 0 {
		t.Fatal("late failure touched an active bearer")
	}
}

func TestDDNAckDiscardScopesAndOtherCauses(t *testing.T) {
	for _, tc := range []struct {
		name                         string
		cause                        uint8
		mixed, discard, pending, err bool
	}{
		{name: "correlated rejection", cause: gtpv2.CauseUnableToPageUE, discard: true},
		{name: "partial access", cause: gtpv2.CauseUnableToPageUE, mixed: true},
		{name: "stored paging restriction", cause: gtpv2.CausePagingRestricted, pending: true},
		{name: "handover", cause: gtpv2.CauseTemporarilyRejectedHandover, pending: true},
		{name: "restoration", cause: 115, err: true},
		{name: "indication cause in Ack", cause: 87, err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), true, "internet", "ims"))
			g := h.gateway
			current, _ := g.store.FindByPFCPControlSEID(0x0400)
			sibling, _ := g.store.FindByPFCPControlSEID(0x0401)
			if tc.mixed {
				if _, err := g.store.Update(current.ID, current.Revision, func(s *session.Session) error {
					s.State = session.StateActive
					// The triggering default bearer still has no S1-U tunnel.
					active := s.Bearers[5]
					active.EBI, active.Default, active.State = 7, false, session.BearerActive
					active.SGWUAccess.TEID += 100
					active.SGWUCore.TEID += 100
					active.ENBUser = session.FTEID{TEID: 1234, IP: relocationENodeB.IPv4}
					s.Bearers[7] = active
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			}
			rec := &discardRecorder{UserPlane: g.up}
			g.up = rec
			g.paging.start(sibling.ID, 6, 5, time.Now())
			h.oldMME.setDDNCause(tc.cause)
			err := g.HandleDownlinkReport(context.Background(), pfcpclient.DownlinkReport{CPSEID: current.PFCPControlSEID, PDRID: 2})
			if (err != nil) != tc.err {
				t.Fatalf("DDN error=%v", err)
			}
			if (len(rec.sessions) == 1) != tc.discard || (tc.discard && rec.sessions[0] != current.PFCPUserSEID) {
				t.Fatalf("discarded %v", rec.sessions)
			}
			if len(g.paging.pendingFor([]session.Session{sibling})) != 1 || (len(g.paging.pendingFor([]session.Session{current})) == 1) != tc.pending {
				t.Fatal("incorrect pending paging ownership")
			}
		})
	}
}
