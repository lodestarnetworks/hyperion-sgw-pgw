package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func overloadReport(t *testing.T, sequence uint32, reduction uint8, validity time.Duration) gtpv2.Message {
	t.Helper()
	ie, err := gtpv2.NewOverloadControlIE(0, gtpv2.OverloadControl{Sequence: sequence, Reduction: reduction, Validity: validity})
	if err != nil {
		t.Fatal(err)
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(1), ie}}
}

// An overloaded MME gets fewer Downlink Data Notifications for ordinary
// bearers while its report is valid; the buffered downlink is discarded
// (TS 29.274 clause 12.3).
func TestMMEOverloadHoldsBackPaging(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.OverloadControl = true }, "internet")
	ctx := context.Background()
	h.gateway.handleS11(ctx, h.mme, overloadReport(t, 5, 100, 10*time.Minute))
	current, _ := h.store.FindBySubscriberAndEBI("delete-session-subscriber", 5)
	if _, err := h.store.Update(current.ID, current.Revision, func(s *session.Session) error {
		s.State = session.StateIdle
		b := s.Bearers[5]
		b.State, b.ENBUser = session.BearerIdle, session.FTEID{}
		s.Bearers[5] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.gateway.notifyDownlink(ctx, current.ID, defaultBearer); err != nil {
		t.Fatal(err)
	}
	if got := h.gateway.Counters(); got.DDNRequests != 0 || got.OverloadThrottled != 1 || got.OverloadedMMEs != 1 {
		t.Fatalf("counters %+v", got)
	}
	// Voice and IMS signalling bearers are never held back.
	if held, _ := h.gateway.holdBackDDN(ctx, current, session.Bearer{QCI: 5}); held {
		t.Fatal("held back paging for an IMS signalling bearer")
	}
}

// A stale report does not replace a newer one, a newer one ends the
// reduction, and an expired one no longer applies.
func TestMMEOverloadSequenceAndValidity(t *testing.T) {
	var o mmeOverload
	o.draw = func() float64 { return 0.5 }
	mme := netip.MustParseAddr("127.86.0.9")
	now := time.Now()
	o.observe(mme, overloadReport(t, 5, 60, time.Minute), now)
	o.observe(mme, overloadReport(t, 3, 0, time.Minute), now)
	if !o.throttle(mme, now) {
		t.Fatal("a stale report replaced the current one")
	}
	if o.throttle(mme, now.Add(2*time.Minute)) {
		t.Fatal("an expired report still applies")
	}
	o.observe(mme, overloadReport(t, 6, 0, time.Minute), now)
	if o.throttle(mme, now) {
		t.Fatal("a newer report with no reduction did not end it")
	}
	o.observe(mme, overloadReport(t, 7, 40, time.Minute), now)
	if o.throttle(mme, now) {
		t.Fatal("a 40% reduction held back a draw above it")
	}
}

// Without the setting reports are ignored.
func TestMMEOverloadOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	h.gateway.handleS11(context.Background(), h.mme, overloadReport(t, 1, 100, time.Minute))
	if h.gateway.Counters().OverloadedMMEs != 0 {
		t.Fatal("recorded an overload report while switched off")
	}
}
