package gateway

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type bufferingPlane struct {
	*recoveryUserPlane
	failure  error
	buffered []pfcpclient.RuleIDs
}

func (p *bufferingPlane) DeactivateBearer(_ context.Context, _ *pfcpclient.Session, rules pfcpclient.RuleIDs) error {
	if p.failure == nil {
		p.buffered = append(p.buffered, rules)
	}
	return p.failure
}

func TestErrorIndicationAfterPathSwitch(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "ims")
	current := h.store.Snapshot()[0]
	remote := netip.MustParseAddr("192.0.2.31")
	current, err := h.store.Update(current.ID, current.Revision, func(next *session.Session) error {
		b := next.Bearers[5]
		b.ENBUser = session.FTEID{TEID: 36, IP: remote}
		b.Rules.DownlinkFAR = 2
		next.Bearers[5] = b
		b.EBI, b.Default, b.ENBUser.TEID, b.Rules.DownlinkFAR = 6, false, 37, 4
		next.Bearers[6] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	up := &bufferingPlane{recoveryUserPlane: h.up}
	h.gateway.up = up
	report := pfcpclient.ErrorIndication{CPSEID: current.PFCPControlSEID, UPSEID: current.PFCPUserSEID, Remote: pfcpclient.Tunnel{TEID: 37, IP: remote}}
	stale := report
	stale.Remote.IP = netip.MustParseAddr("192.0.2.32")
	if err := h.gateway.HandleErrorIndication(context.Background(), stale); err != nil || len(up.buffered) != 0 {
		t.Fatalf("stale path accepted: %v, %v", up.buffered, err)
	}
	up.failure = errors.New("temporarily unavailable")
	if err := h.gateway.HandleErrorIndication(context.Background(), report); err == nil {
		t.Fatal("buffer request failed but the report was acknowledged")
	}
	if next, _ := h.store.Find(current.ID); next.Revision != current.Revision {
		t.Fatal("unsuccessful PFCP update changed durable state")
	}
	up.failure = nil
	for i := 0; i < 2; i++ {
		if err := h.gateway.HandleErrorIndication(context.Background(), report); err != nil {
			t.Fatal(err)
		}
	}
	next, _ := h.store.Find(current.ID)
	if next.State != session.StateActive || next.Bearers[5] != current.Bearers[5] || next.Bearers[6].State != session.BearerIdle || next.Bearers[6].ENBUser.TEID != 0 ||
		next.Revision != current.Revision+1 || len(up.buffered) != 1 || up.buffered[0].DownlinkFAR != 4 {
		t.Fatal("the reported bearer was not isolated and buffered exactly once")
	}
	report.Remote.TEID = 36
	if err := h.gateway.HandleErrorIndication(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	if next, _ = h.store.Find(current.ID); next.State != session.StateIdle || next.PFCPUserSEID != current.PFCPUserSEID {
		t.Fatal("fully buffered session lost its core tunnel or failed to become idle")
	}
}
