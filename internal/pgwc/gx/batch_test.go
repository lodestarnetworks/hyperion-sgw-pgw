package gx

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

func TestGroupedRuleOperationsRetainNotificationAndOwnership(t *testing.T) {
	m := diam.NewRequest(diam.ReAuth, application, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("test"))
	m.AddAVP(policyGroup(avp.ChargingRuleInstall, named("audio"), named("video"), policyAVP(resourceAllocationNotification, datatype.Enumerated(0))))
	m.AddAVP(policyGroup(avp.ChargingRuleRemove, named("old")))
	_, rules, code := splitRuleRequest(m)
	if code != diam.Success || len(rules) != 3 || !rules[0].Notify || !rules[1].Notify || rules[2].Notify || string(rules[1].Name) != "video" {
		t.Fatalf("group entries or notification scope invalid: %d", code)
	}
	b := binding{ID: "test", APN: "ims", Work: &rules[0], More: rules[1:]}
	raw, err := b.encode()
	if err != nil {
		t.Fatal(err)
	}
	// The previous reader only recognized rule_progress or a legacy ID.
	var previous struct {
		Policy *binding `json:"rule_progress"`
		ID     string
	}
	if err = json.Unmarshal(raw, &previous); err != nil || previous.Policy != nil || previous.ID != "" {
		t.Fatal("previous reader could silently accept a partial batch")
	}
	back, _, err := readBinding(raw)
	if err != nil || !bytes.Equal(requestDigest(rules), requestDigest(back.ruleList())) {
		t.Fatal("lost request ownership across journal replay", err)
	}
	b.More[1].Applied = true
	bad, _ := b.encode()
	if _, _, err := readBinding(bad); err == nil {
		t.Fatal("accepted journal progress skipping two pending rules")
	}
	m.AddAVP(policyGroup(avp.ChargingRuleRemove, named("audio")))
	if _, _, code := splitRuleRequest(m); code != diam.InvalidAVPValue {
		t.Fatal("accepted conflicting ownership of one rule")
	}
}
