package gx

import (
	"bytes"
	"context"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestPCRFPostActivationBearerLoss(t *testing.T) {
	for _, scenario := range []string{"loss-ack", "loss-named-removal", "loss-unrelated-rule", "loss-native-grant", "loss-native-changed-arp", "loss-native-changed-rate", "loss-native-ambiguous", "loss-arp-defaults", "loss-async"} {
		t.Run(scenario, func(t *testing.T) { testPredefinedWire(t, nil, scenario) })
	}
}
func exerciseBearerLoss(t *testing.T, ctx context.Context, cfg config.GxPeer, id string, g *gateway.Gateway, store *session.Store, table *rules.Store, s5 *gt.Endpoint, ccs chan creditReceived, rar func(uint32, []*diam.AVP, uint32), initial *diam.Message, scenario string) {
	t.Helper()
	s := store.Snapshot()[0]
	name := []byte("rx-bedcafe-1")
	// Synchronous native RAR installs actual TFT/QER and the original opaque name.
	msg := mediaRAR(id, s.UEIPv4.String(), "10.1.66.3", 128000, false)
	if scenario == "loss-arp-defaults" {
		arp := policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 14))
		msg = mediaRARWithARP(id, s.UEIPv4.String(), "10.1.66.3", 128000, false, arp)
	}
	install := children(msg.AVP, avp.ChargingRuleInstall)
	next := uint32(1)
	var active creditReceived
	if cfg.AsyncRuleReports {
		install = append(install, policyAVP(resourceAllocationNotification, datatype.Enumerated(0)))
	}
	rar(avp.ChargingRuleInstall, install, diam.Success)
	if cfg.AsyncRuleReports {
		active = receive(t, ccs)
		group, err := diam.DecodeGroupedFromBytes(singleValue(active.msg.AVP, chargingRuleReport, vendor), application, dict.Default)
		if err != nil || !creditAnswerMatches(active.msg, id, creditUpdate, next) || uintValue(active.msg.AVP, avp.EventTrigger, vendor) != 22 ||
			!bytes.Equal(singleValue(group.AVP, avp.ChargingRuleName, vendor), name) || uintValue(group.AVP, pccRuleStatus, vendor) != 0 || uintValue(group.AVP, ruleFailureCode, vendor) != -1 {
			t.Fatal("requested successful resource allocation did not report ACTIVE/22 on the original rule")
		}
		next++
	}
	s = store.Snapshot()[0]
	b := s.DedicatedBearers[6]
	if scenario == "loss-arp-defaults" && (!s.GxDefaultPreemption.Recorded || s.GxDefaultPreemption.Capable || !s.GxDefaultPreemption.Vulnerable || b.PreemptionCapable || !b.PreemptionVulnerable) {
		t.Fatal("gateway did not retain the effective default and dedicated ARP")
	}
	row, ok := table.FindByCPSEID(s.PFCPControlSEID)
	if !ok || b.EBI != 6 || !bytes.Equal(name, b.GxRuleName) || !row.DedicatedBearers[0].UplinkGateOpen || !row.DedicatedBearers[0].DownlinkGateOpen {
		t.Fatal("native activation did not install the named dedicated rule")
	}
	idIE, _ := gtpv2.NewEBIIE(b.EBI, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, idIE)
	// Repeat the complete dual-address SGW sender from Create Session.
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{TEID: s.SGWControl.TEID, IPv4: s.SGWControl.IP, IPv6: netip.MustParseAddr("2001:db8::51"), InterfaceType: gtpv2.InterfaceS5S8SGWGTPC})
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: s.PGWControl.TEID, MessageType: gtpv2.MessageDeleteBearerCommand}, IEs: []gtpv2.IE{group, sender}}
	trigger := make(chan gtpv2.Message, 1)
	go func() {
		reply, err := s5.ExchangeDeleteBearerCommand(ctx, g.S5Addr(), req)
		if err != nil {
			trigger <- gtpv2.Message{}
			return
		}
		trigger <- reply
	}()
	if cfg.AsyncRuleReports {
		for g.Counters().DeleteBearerRequests == 0 {
			select {
			case <-ctx.Done():
				t.Fatal("PGW failed to receive the overlapping command")
			case <-time.After(time.Millisecond):
			}
		}
		row, _ = table.FindByCPSEID(s.PFCPControlSEID)
		if g.Sessions()[0].BearerCommand != nil || !row.DedicatedBearers[0].UplinkGateOpen || !row.DedicatedBearers[0].DownlinkGateOpen {
			t.Fatal("loss overtook an outstanding activation report")
		}
		a := answerCredit(active, cfg)
		for _, code := range []uint32{avp.SupportedFeatures, 1049, avp.QoSInformation} {
			a.AddAVP(singleAVP(initial.AVP, code, vendor))
		}
		if _, err := a.WriteTo(active.conn); err != nil {
			t.Fatal(err)
		}
	}
	report := receive(t, ccs)
	if !creditAnswerMatches(report.msg, id, creditUpdate, next) {
		t.Fatal("CCR-U did not identify the original Gx session and next request number")
	}
	raw, err := diam.DecodeGroupedFromBytes(singleValue(report.msg.AVP, chargingRuleReport, vendor), application, dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	avps := raw.AVP
	if !bytes.Equal(singleValue(avps, avp.ChargingRuleName, vendor), name) || uintValue(avps, pccRuleStatus, vendor) != 1 || uintValue(avps, ruleFailureCode, vendor) != 10 {
		t.Fatal("missing exact named inactive/failure report")
	}
	row, _ = table.FindByCPSEID(s.PFCPControlSEID)
	if !row.UplinkGateOpen || !row.DownlinkGateOpen || len(row.DedicatedBearers) != 1 || row.DedicatedBearers[0].UplinkGateOpen || row.DedicatedBearers[0].DownlinkGateOpen || row.UPSEID != s.PFCPUserSEID {
		t.Fatal("PCEF reported inactive before quiescing precisely the dedicated QER")
	}
	select {
	case <-trigger:
		t.Fatal("S5 99 preceded usable CCA-U")
	default:
	}
	if cfg.AsyncRuleReports {
		rar(avp.ChargingRuleInstall, children(msg.AVP, avp.ChargingRuleInstall), diam.TooBusy)
	}
	answer := answerCredit(report, cfg)
	if scenario == "loss-named-removal" {
		answer.AddAVP(policyGroup(avp.ChargingRuleRemove, named(string(name))))
	}
	if scenario == "loss-unrelated-rule" {
		answer.AddAVP(policyGroup(avp.ChargingRuleRemove, named("other-active-rule")))
	}
	if strings.HasPrefix(scenario, "loss-native") || scenario == "loss-arp-defaults" || cfg.AsyncRuleReports {
		// Match the commissioned PCRF's V-only default grants, including
		// the optional supported-feature advertisement on Gx CCA-U.
		for _, code := range []uint32{avp.SupportedFeatures, 1049, avp.QoSInformation} {
			a := singleAVP(initial.AVP, code, vendor)
			a.Flags = avp.Vbit
			answer.AddAVP(a)
		}
		switch scenario {
		case "loss-native-changed-arp":
			group := children(children(answer.AVP, 1049), avp.AllocationRetentionPriority)
			a := singleAVP(group, avp.PreemptionVulnerability, vendor)
			a.Data = datatype.Enumerated(1 - uintValue(group, avp.PreemptionVulnerability, vendor))
		case "loss-native-changed-rate":
			a := singleAVP(children(answer.AVP, avp.QoSInformation), 1041, vendor)
			a.Data = datatype.Unsigned32(s.APNAMBRUplinkBPS + 1000)
		case "loss-native-ambiguous":
			answer.AddAVP(singleAVP(initial.AVP, 1049, vendor))
		}
	}
	if _, err := answer.WriteTo(report.conn); err != nil {
		t.Fatal(err)
	}
	r := receive(t, trigger)
	if scenario == "loss-unrelated-rule" || strings.HasPrefix(scenario, "loss-native-") && scenario != "loss-native-grant" {
		if r.Header.MessageType != 67 || g.Sessions()[0].BearerCommand == nil || len(g.Sessions()[0].DedicatedBearers) != 1 {
			t.Fatal("unsupported additional PCC policy permitted release")
		}
		return
	}
	ie, found := r.Find(gtpv2.IEEBI, 1)
	got, err := ie.EBI()
	if err != nil || !found || got != b.EBI || r.Header.MessageType != 99 || r.Header.SequenceNumber < 0x800000 {
		t.Fatal("missing correlated dedicated S5 trigger")
	}
	done, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, idIE, gtpv2.NewCauseIE(16, 0))
	if err := s5.ReplyDeleteTrigger(g.S5Addr(), r, gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: s.PGWControl.TEID, MessageType: 100}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(16, 0), done}}); err != nil {
		t.Fatal(err)
	}
	for len(g.Sessions()[0].DedicatedBearers) != 0 {
		select {
		case <-ctx.Done():
			t.Fatal("dedicated rule failed to drain")
		case <-time.After(time.Millisecond):
		}
	}
	row, _ = table.FindByCPSEID(s.PFCPControlSEID)
	if len(row.DedicatedBearers) != 0 || !row.UplinkGateOpen || !row.DownlinkGateOpen || row.UPSEID != s.PFCPUserSEID || store.Count() != 1 {
		t.Fatal("dedicated release changed the default PDN")
	}
	if cfg.AsyncRuleReports {
		// The old transaction has settled. A fresh same-name RAR can create
		// a replacement, without inheriting the old loss or freeing its EBI.
		rar(avp.ChargingRuleInstall, children(msg.AVP, avp.ChargingRuleInstall), diam.Success)
		for len(g.Sessions()[0].DedicatedBearers) == 0 {
			select {
			case <-ctx.Done():
				t.Fatal("replacement bearer was not admitted")
			case <-time.After(time.Millisecond):
			}
		}
		row, _ = table.FindByCPSEID(s.PFCPControlSEID)
		if len(row.DedicatedBearers) != 1 || !row.DedicatedBearers[0].UplinkGateOpen || !row.DedicatedBearers[0].DownlinkGateOpen {
			t.Fatal("replacement inherited the original loss gates")
		}
	}
	// Whole-PDN disconnect must use the next numbered CCR-T.
	linked, _ := gtpv2.NewEBIIE(s.EBI, 0)
	dsr := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: s.PGWControl.TEID, MessageType: gtpv2.MessageDeleteSessionRequest}, IEs: []gtpv2.IE{linked}}
	if _, err = s5.Do(ctx, g.S5Addr(), dsr); err != nil {
		t.Fatal(err)
	}
	term := receive(t, ccs)
	if !creditAnswerMatches(term.msg, id, creditTerminate, next+1) {
		t.Fatal("CCR-T reused an already delivered update number")
	}
	if _, err = answerCredit(term, cfg).WriteTo(term.conn); err != nil {
		t.Fatal(err)
	}
}
