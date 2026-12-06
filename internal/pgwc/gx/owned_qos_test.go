package gx

import (
	"bytes"
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestOwnedMediaQoSOnlyAmendment(t *testing.T) {
	control, handle := ruleFixture()
	id := control.current.GxSessionID
	ctx := context.Background()
	call := func(handler RuleHandler, m *diam.Message, want uint32) {
		t.Helper()
		if got := handler(ctx, id, m); got != want {
			t.Fatalf("RAR result %d, want %d", got, want)
		}
	}
	install := mediaRAR(id, "10.46.0.2", "10.1.66.3", 128000, false)
	changed := mediaRAR(id, "10.46.0.2", "10.1.66.3", 64000, false)
	def := children(children(changed.AVP, avp.ChargingRuleInstall), avp.ChargingRuleDefinition)
	qos := singleAVP(def, avp.QoSInformation, vendor)
	amend := func(name string) *diam.Message {
		r := diam.NewRequest(diam.ReAuth, application, nil)
		r.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		r.AddAVP(policyGroup(avp.ChargingRuleInstall, policyGroup(avp.ChargingRuleDefinition, named(name), qos)))
		return r
	}
	request := amend("rx-bedcafe-1")
	call(handle, request, diam.InvalidAVPValue)
	call(handle, install, diam.Success)
	before := control.current.DedicatedBearers[7]
	call(handle, amend("different-owner"), diam.InvalidAVPValue)
	queued := ruleHandler(control, func(string) (session.Session, bool) { return control.current, true }, validateQueuedRule)
	call(queued, request, diam.InvalidAVPValue)
	call(queued, changed, diam.Success)
	replay := ruleHandler(control, func(string) (session.Session, bool) { return control.current, true }, applyQueuedRule)
	call(replay, request, diam.InvalidAVPValue)
	control.reject = true
	call(handle, request, diam.UnableToComply)
	if control.current.DedicatedBearers[7].UplinkMBR != 128000 {
		t.Fatal("declined amendment changed committed bearer")
	}
	control.reject = false
	call(handle, request, diam.Success)
	call(handle, request, diam.Success)
	after := control.current.DedicatedBearers[7]
	if control.creates != 1 || control.updates != 2 || after.PolicyID != before.PolicyID || !bytes.Equal(after.TFT, before.TFT) ||
		after.EBI != 7 || after.UplinkGBR != 64000 || after.UplinkMBR != 64000 || after.DownlinkGBR != 128000 || after.DownlinkMBR != 128000 || after.QCI != 1 ||
		control.current.DedicatedBearers[8].PolicyID != "other-policy" {
		t.Fatal("QoS-only update or repeat changed the bearer identity, filters or a sibling")
	}
	control.eligibility = map[string]bool{"ims": false}
	call(handle, request, diam.AuthorizationRejected)
}
