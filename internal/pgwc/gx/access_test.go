package gx

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// modifyAccess sends an S5 Modify Bearer Request carrying only access
// information, as an SGW relays a RAT or time-zone change.
func (r *pgwRig) modifyAccess(s session.Session, ies ...gtpv2.IE) {
	r.t.Helper()
	reply, err := r.s5.Do(r.ctx, r.gw.S5Addr(), gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: s.PGWControl.TEID}, IEs: ies})
	if err != nil {
		r.t.Fatal(err)
	}
	ie, _ := reply.Find(gtpv2.IECause, 0)
	if cause, err := ie.Cause(); err != nil || cause.Value != gtpv2.CauseRequestAccepted {
		r.t.Fatalf("Modify Bearer not accepted: %v %v", cause, err)
	}
}

// TS 29.212 clause 5.3.7: armed RAT_CHANGE and UE_TIME_ZONE_CHANGE triggers
// report a changed RAT type or UE time zone seen on S5, and only a change.
func TestRATAndTimeZoneChangesReachThePCRF(t *testing.T) {
	r := newPGWRig(t, rigOptions{
		gx:      func(c *config.GxPeer) { c.AsyncRuleReports, c.ReportAccessChanges = true, true },
		gateway: func(g *gateway.Config) { g.ChangeNotification = true },
	})
	r.pcrf.SetResponder(func(p *gxtest.PCRF, req gxtest.Request) *diam.Message {
		a := gxtest.DefaultResponder(p, req)
		if req.Type == gxtest.CreditInitial {
			a.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, gxtest.Vendor, datatype.Enumerated(ratChange))
			a.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, gxtest.Vendor, datatype.Enumerated(ueTimeZoneChange))
		}
		return a
	})
	if cause, _ := r.attach("001010000000501"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	pdn := r.store.Snapshot()[0]
	rat := func(v byte) gtpv2.IE { return gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{v}} }
	zone := func(offset, dst byte) gtpv2.IE { return gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{offset, dst}} }
	updates := func() int { return countCredit(r.pcrf, gxtest.CreditUpdate) }

	// What the CCR-I already told the PCRF (E-UTRAN, +04:00 / +1 h DST) is no change.
	r.modifyAccess(pdn, rat(6), zone(0x40, 1))
	time.Sleep(300 * time.Millisecond)
	if updates() != 0 {
		t.Fatal("an unchanged RAT or time zone was reported")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.modifyAccess(pdn, rat(6), zone(0x80, 0))
	report, at, err := r.pcrf.Wait(ctx, 0, func(q gxtest.Request) bool { return q.Type == gxtest.CreditUpdate })
	if err != nil {
		t.Fatal(err)
	}
	triggers := gxtest.All(report.Msg.AVP, avp.EventTrigger, gxtest.Vendor)
	if len(triggers) != 1 || gxtest.Number(triggers, avp.EventTrigger, gxtest.Vendor) != ueTimeZoneChange ||
		!bytes.Equal(gxtest.Value(report.Msg.AVP, avp.TGPPMSTimeZone, gxtest.Vendor), []byte{0x80, 0}) ||
		gxtest.Single(report.Msg.AVP, avp.RATType, gxtest.Vendor) != nil || report.Number != 1 {
		t.Fatalf("time-zone report: triggers %d, number %d", len(triggers), report.Number)
	}

	// A change of radio, seen in a Change Notification.
	r.changeNotificationRAT(pdn, 9)
	report, _, err = r.pcrf.Wait(ctx, at+1, func(q gxtest.Request) bool { return q.Type == gxtest.CreditUpdate })
	if err != nil {
		t.Fatal(err)
	}
	if gxtest.Number(report.Msg.AVP, avp.EventTrigger, gxtest.Vendor) != ratChange || gxtest.Number(report.Msg.AVP, avp.RATType, gxtest.Vendor) != 1007 ||
		gxtest.Single(report.Msg.AVP, avp.TGPPMSTimeZone, gxtest.Vendor) != nil || report.Number != 2 {
		t.Fatalf("RAT report: number %d", report.Number)
	}
	r.wait(func() bool { return r.peer.AccessReports() == 2 })
	r.peer.mu.Lock()
	b := r.peer.bindings[pdn.GxSessionID]
	r.peer.mu.Unlock()
	if b.RAT != 9 || !bytes.Equal(b.TimeZone, []byte{0x80, 0}) || b.Access != nil {
		t.Fatalf("binding after reports: RAT %d zone %x access %v", b.RAT, b.TimeZone, b.Access)
	}
}

// A RAT or time-zone trigger is honoured only with report_access_changes:
// without it, it keeps the strict initial grant refusing it as before.
func TestAccessTriggersNeedTheirSwitch(t *testing.T) {
	triggers := []*diam.AVP{eventTrigger(ratChange)}
	bits, _, known := locationTriggers(triggers)
	if !known || bits != reportRAT {
		t.Fatalf("RAT_CHANGE bits %b known %v", bits, known)
	}
	if enabledTriggers(config.GxPeer{ReportLocation: true})&reportRAT != 0 {
		t.Fatal("report_location alone honours RAT_CHANGE")
	}
	if enabledTriggers(config.GxPeer{ReportAccessChanges: true}) != accessMask {
		t.Fatal("report_access_changes must honour RAT_CHANGE and UE_TIME_ZONE_CHANGE only")
	}
	m := diam.NewRequest(diam.CreditControl, application, nil)
	m.AddAVP(eventTrigger(ratChange))
	if _, rearmed := withoutLocationTriggers(m, locationMask); rearmed != nil {
		t.Fatal("a RAT trigger was accepted with only location reporting enabled")
	}
	if _, rearmed := withoutLocationTriggers(m, accessMask); rearmed == nil || *rearmed != reportRAT {
		t.Fatal("a RAT trigger was not re-armed with access reporting enabled")
	}
}

// An answer carrying policy this PGW-C cannot enforce does not settle an
// access report: it is repeated, under the same CC-Request-Number, and given
// up after five attempts.
func TestAccessReportAnswerWithUnenforceablePolicyIsRepeated(t *testing.T) {
	r := newPGWRig(t, rigOptions{gx: func(c *config.GxPeer) { c.AsyncRuleReports, c.ReportAccessChanges = true, true }})
	r.pcrf.SetResponder(func(p *gxtest.PCRF, req gxtest.Request) *diam.Message {
		a := gxtest.DefaultResponder(p, req)
		switch req.Type {
		case gxtest.CreditInitial:
			a.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, gxtest.Vendor, datatype.Enumerated(ueTimeZoneChange))
		case gxtest.CreditUpdate:
			a.AddAVP(gxtest.Group(avp.ChargingRuleInstall, gxtest.Policy(avp.ChargingRuleName, datatype.OctetString("not.here"))))
		}
		return a
	})
	if cause, _ := r.attach("001010000000502"); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("attach cause %d", cause)
	}
	pdn := r.store.Snapshot()[0]
	r.modifyAccess(pdn, gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{0x80, 0}})
	r.wait(func() bool {
		r.peer.mu.Lock()
		defer r.peer.mu.Unlock()
		return countCredit(r.pcrf, gxtest.CreditUpdate) >= maxAccessAttempts && r.peer.bindings[pdn.GxSessionID].Access == nil
	})
	for _, q := range r.pcrf.Requests() {
		if q.Type == gxtest.CreditUpdate && q.Number != 1 {
			t.Fatalf("a repeated report took CC-Request-Number %d", q.Number)
		}
	}
	if r.peer.AccessReports() != 0 {
		t.Fatal("an unenforced answer was counted as a settled report")
	}
}
