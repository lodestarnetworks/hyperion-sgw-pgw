package gateway

import (
	"context"
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestConfirmedLinkedReleaseScope(t *testing.T) {
	s := session.Session{EBI: 5, PGWControl: session.FTEID{TEID: 123}}
	for _, tc := range []struct {
		name       string
		teid       uint32
		cause, ebi uint8
		want       bool
	}{
		{"linked PDN accepted", 123, 16, 5, true},
		{"another bearer", 123, 16, 6, false},
		{"absent LBI", 123, 16, 0, false},
		{"other tunnel", 124, 16, 5, false},
		{"peer tunnel already gone", 0, 64, 0, true},
		{"relayed remote absence", 123, 64, 5, false},
		{"missing TEID on accepted response", 0, 16, 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: tc.teid}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(tc.cause, 0)}}
			if tc.ebi != 0 {
				l, _ := gtpv2.NewEBIIE(tc.ebi, 0)
				m.IEs = append(m.IEs, l)
			}
			if confirmedLinkedRelease(m, s) != tc.want {
				t.Fatal("incorrect release confirmation")
			}
		})
	}
}

type releasingTestPeer struct{ authorizedPolicy }

func (releasingTestPeer) ReleasePending(id string) bool {
	return id == "pgw.test;12345678901234567890123456789012"
}

type releaseTestPlane struct {
	*scriptedReplayPlane
	failure error
}

func (p *releaseTestPlane) DeleteIfPresent(ctx context.Context, s pfcpclient.Session) error {
	if p.failure != nil {
		return p.failure
	}
	return p.Delete(ctx, s)
}

func TestRestartDuringPolicyReleaseKeepsLeaseUntilSxbWithdrawn(t *testing.T) {
	g, base, sessions := replayPGWC(t, 1)
	plane := &releaseTestPlane{scriptedReplayPlane: base, failure: errors.New("worker unavailable")}
	g.up = plane
	g.config.PolicyPeer = releasingTestPeer{}
	live, e := g.store.Update(sessions[0].ID, sessions[0].Revision, func(s *session.Session) error {
		s.GxSessionID = "pgw.test;12345678901234567890123456789012"
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	gate := g.peers[live.SGWControl.IP]
	gate.epoch.Marking = true
	if err := g.finishMark(live.SGWControl.IP, gate); err != nil {
		t.Fatal(err)
	}
	if g.withdrawMarked(ctx, live.ID, live.PGWUser.IP, false) == nil {
		t.Fatal("SGW recovery discarded the PGW-U reservation")
	}
	s, ok := g.store.Find(live.ID)
	if !ok || s.State != session.StateDeleting {
		t.Fatal("SGW loss not journaled")
	}
	out, e := g.replaySession(ctx, live.ID, true)
	if e == nil || out != replay.Failed || len(base.probes) != 0 {
		t.Fatal("failed withdrawal treated as positive session replay", out, e)
	}
	if g.ReleasePolicyPDN(ctx, live.ID, live.GxSessionID) == nil || g.store.Count() != 1 {
		t.Fatal("lost lease with unconfirmed worker")
	}
	plane.failure = nil
	if err := g.ReleasePolicyPDN(ctx, live.ID, live.GxSessionID); err != nil || g.store.Count() != 0 {
		t.Fatal("release continued to target a lost S5 tunnel", err)
	}
}
