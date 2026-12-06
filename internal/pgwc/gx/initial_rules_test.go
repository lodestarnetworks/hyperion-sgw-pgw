package gx

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.212 clause 4.5.12 (pull mode): rules a CCA-I installs that the PCEF
// cannot apply are reported INACTIVE in a new CCR; the attach goes on.
func TestInitialRulesThePCEFCannotApplyAreReported(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			r := newPGWRig(t, rigOptions{gx: func(c *config.GxPeer) {
				c.AsyncRuleReports, c.ReportInitialRuleFailures = true, enabled
			}})
			r.pcrf.SetResponder(func(p *gxtest.PCRF, req gxtest.Request) *diam.Message {
				a := gxtest.DefaultResponder(p, req)
				if req.Type == gxtest.CreditInitial {
					a.AddAVP(gxtest.Group(avp.ChargingRuleInstall,
						gxtest.Policy(avp.ChargingRuleName, datatype.OctetString("unknown.rule")),
						gxtest.Policy(avp.ChargingRuleBaseName, datatype.UTF8String("base.rules")),
						gxtest.Group(avp.ChargingRuleDefinition, gxtest.Policy(avp.ChargingRuleName, datatype.OctetString("video")))))
					a.AddAVP(gxtest.Group(avp.ChargingRuleRemove, gxtest.Policy(avp.ChargingRuleName, datatype.OctetString("never.installed"))))
				}
				return a
			})
			cause, _ := r.attach("001010000000401")
			if !enabled {
				if cause != gtpv2.CauseSystemFailure {
					t.Fatalf("without the switch a CCA-I rule must still refuse the attach, got cause %d", cause)
				}
				return
			}
			if cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("attach cause %d", cause)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			report, _, err := r.pcrf.Wait(ctx, 0, func(q gxtest.Request) bool { return q.Type == gxtest.CreditUpdate })
			if err != nil {
				t.Fatal(err)
			}
			if report.Number != 1 {
				t.Fatalf("report CC-Request-Number %d, want 1", report.Number)
			}
			got := map[string]int64{}
			for _, group := range gxtest.All(report.Msg.AVP, chargingRuleReport, gxtest.Vendor) {
				// The dictionary does not type Charging-Rule-Report; decode it.
				grouped, err := diam.DecodeGroupedFromBytes(group.Data.Serialize(), application, dict.Default)
				if err != nil {
					t.Fatal(err)
				}
				members := grouped.AVP
				name := string(gxtest.Value(members, avp.ChargingRuleName, gxtest.Vendor))
				if base := gxtest.Value(members, avp.ChargingRuleBaseName, gxtest.Vendor); base != nil {
					name = "base:" + string(base)
				}
				if gxtest.Number(members, pccRuleStatus, gxtest.Vendor) != pccRuleInactive {
					t.Fatalf("rule %s not reported INACTIVE", name)
				}
				got[name] = gxtest.Number(members, ruleFailureCode, gxtest.Vendor)
			}
			want := map[string]int64{"unknown.rule": ruleFailureUnknownName, "base:base.rules": ruleFailureUnknownName, "video": ruleFailureNoBearer}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("reports %v, want %v", got, want)
			}
			if r.peer.InitialRuleFailures() != 3 {
				t.Fatalf("initial rule failures %d, want 3", r.peer.InitialRuleFailures())
			}
			r.wait(func() bool {
				r.peer.mu.Lock()
				defer r.peer.mu.Unlock()
				for _, b := range r.peer.bindings {
					if b.Initial != nil {
						return false
					}
				}
				return true
			})
		})
	}
}
