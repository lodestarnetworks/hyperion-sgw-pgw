package gx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func checkImplicitARPOnS5(t *testing.T, msg gtpv2.Message, qci, priority uint8) {
	t.Helper()
	group, _ := msg.Find(gtpv2.IEBearerContext, 0)
	ies, err := group.Children()
	qos, ok := gtpv2.FindIE(ies, gtpv2.IEBearerQoS, 0)
	actual, decodeErr := qos.BearerQoSDetails()
	if err != nil || !ok || decodeErr != nil || actual.Priority != priority || actual.QCI != qci || actual.PreemptionCapable || !actual.PreemptionVulnerable || qos.Value[0] != 0x40|priority<<2 {
		t.Errorf("S5 type %d did not convey expected QCI %d, priority %d and default PCI/PVI", msg.Header.MessageType, qci, priority)
	}
}

func TestGxDefaultARPInterpretation(t *testing.T) {
	const id = "pgw.test;00000000000000000000000000000001"
	for _, tc := range []struct {
		name                string
		optional            []*diam.AVP
		capable, vulnerable bool
	}{
		{name: "both omitted", vulnerable: true},
		{name: "explicit capability", optional: []*diam.AVP{qosValue(avp.PreemptionCapability, 0)}, capable: true, vulnerable: true},
		{name: "explicit vulnerability", optional: []*diam.AVP{qosValue(avp.PreemptionVulnerability, 1)}},
		{name: "both explicit", optional: []*diam.AVP{qosValue(avp.PreemptionVulnerability, 1), qosValue(avp.PreemptionCapability, 0)}, capable: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := gateway.PolicyQoS{QCI: 9, ARP: 8, PreemptionCapable: tc.capable, PreemptionVulnerable: tc.vulnerable}
			req := gateway.PolicyRequest{APN: "internet", QoS: want}
			cfg := config.GxPeer{}
			reply := answerCredit(creditReceived{msg: creditRequest(cfg, id, req.APN, creditInitial, 0)}, cfg)
			arp := append([]*diam.AVP{qosValue(avp.PriorityLevel, 8)}, tc.optional...)
			granted := policyGroup(1049, qosValue(avp.QoSClassIdentifier, 9), policyGroup(avp.AllocationRetentionPriority, arp...))
			reply.AddAVP(granted)
			reply.AddAVP(policyGroup(avp.QoSInformation, qosValue(1041, 128000), qosValue(1040, 128000)))
			t.Run("CCA-I", func(t *testing.T) {
				if grant, err := grantFor(reply, id, req, cfg); err != nil || grant.DefaultQoS != nil {
					t.Fatalf("equivalent CCA-I grant was not accepted unchanged: %v", err)
				}
				req.QoS.PreemptionVulnerable = !want.PreemptionVulnerable
				if _, err := grantFor(reply, id, req, cfg); err == nil {
					t.Fatal("strict profile permitted a changed default ARP")
				}
				cfg.AuthorizeDefaultQoS = true
				if grant, err := grantFor(reply, id, req, cfg); err != nil || grant.DefaultQoS == nil || *grant.DefaultQoS != want {
					t.Fatalf("authorized default ARP change was not applied: %v", err)
				}
			})
			t.Run("CCA-U", func(t *testing.T) {
				live := session.Session{ID: 1, State: session.StateActive, QCI: 9, ARP: 8, GxDefaultPreemption: session.DefaultPreemption{Recorded: true, Capable: tc.capable, Vulnerable: tc.vulnerable}}
				if !unchangedDefaultGrant(granted, live) {
					t.Fatal("matching CCA-U did not confirm the stored ARP")
				}
				live.GxDefaultPreemption.Recorded = false
				if unchangedDefaultGrant(granted, live) {
					t.Fatal("CCA-U accepted without recorded ARP")
				}
				live.GxDefaultPreemption.Recorded = true
				live.GxDefaultPreemption.Capable = !tc.capable
				if unchangedDefaultGrant(granted, live) {
					t.Fatal("CCA-U accepted different ARP")
				}
			})
		})
	}
}
