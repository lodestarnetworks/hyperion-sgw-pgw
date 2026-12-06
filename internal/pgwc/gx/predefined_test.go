package gx

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func named(name string) *diam.AVP { return policyAVP(avp.ChargingRuleName, datatype.OctetString(name)) }

func TestPCRFPredefinedDefaultUsesActualSxbGate(t *testing.T) {
	testPredefinedWire(t, nil, "rules")
}

func TestInitialEUTRANLocationIsOnlyOnCCRInitial(t *testing.T) {
	testPredefinedWire(t, nil, "initial-location")
}

func testPredefinedWire(t *testing.T, observer func(*testing.T, context.Context, *rules.Store, netip.Addr, netip.Addr) func(session.Session, bool), scenario string) {
	if scenario == "loss-arp-defaults" {
		previous := gtpv2.CurrentARPEncoding()
		gtpv2.SetARPEncoding(gtpv2.ARPEncoding3GPP)
		t.Cleanup(func() { gtpv2.SetARPEncoding(previous) })
	}
	loss := strings.HasPrefix(scenario, "loss")
	release := scenario == "release"
	withRate := scenario == "rate"
	lifetime := 18 * time.Second
	if withRate {
		// The SGW will not dispatch a default-rate change when it knows
		// its own lifetime cannot cover the paged MME procedure.
		lifetime = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), lifetime)
	defer cancel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: listener.Addr().String(), AsyncRuleReports: true, SendEquipmentAndNumber: true, SessionRelease: release, UpdateAPNAMBR: withRate, PredefinedDefaultRules: map[string]config.PredefinedDefaultRule{"internet": {Name: "internet.default", QCI: 9, ARP: 8}}}
	cfg.SendInitialEUTRANLocation = scenario == "initial-location"
	if loss {
		cfg.AsyncRuleReports = scenario == "loss-async"
		cfg.ReportBearerLoss = true
		cfg.AuthorizeDefaultQoS = scenario == "loss-arp-defaults"
		cfg.PredefinedDefaultRules = nil
	}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "fixture PCRF"})
	ccs := make(chan creditReceived, 8)
	raas := make(chan *diam.Message, 8)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { ccs <- creditReceived{c, m} }))
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { raas <- m }))
	go diam.Serve(listener, server)
	dir := t.TempDir()
	owner := []byte("predefined-test")
	p, err := Open(cfg, filepath.Join(dir, "gx"), 1<<20, 16, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	wal, _, err := session.OpenWAL(filepath.Join(dir, "pgw"), 1<<20, owner, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	if err = wal.Start(); err != nil {
		t.Fatal(err)
	}
	store := session.NewStoreWithPersister(16, wal)
	cp, up, sgw := netip.MustParseAddr("127.86.1.1"), netip.MustParseAddr("127.86.1.2"), netip.MustParseAddr("127.86.1.3")
	table := rules.NewStoreWithLimit(16)
	observe := func(session.Session, bool) {}
	if observer != nil {
		observe = observer(t, ctx, table, up, sgw)
	}
	u, err := pfcpserver.New(pfcpserver.Config{Listen: netip.AddrPortFrom(up, 0), Advertise: up, UserIP: up, AllowedCP: []netip.Addr{cp}, Transport: pt.DefaultConfig()}, table)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	go u.Serve(ctx)
	c, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(cp, 0), Advertise: cp, Remote: u.LocalAddr(), StartedAt: time.Now(), Transport: pt.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	go c.Serve(ctx)
	if err = c.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	if withRate {
		// A wall-clock NAS procedure exceeds the PFCP association's
		// heartbeat interval. Exercise the same ordinary Sxb liveness
		// traffic as the running PGW-C so the worker can accept rollback.
		heartbeats, stop := context.WithCancel(ctx)
		joined := make(chan struct{})
		go func() {
			defer close(joined)
			tick := time.NewTicker(3 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-heartbeats.Done():
					return
				case <-tick.C:
					probe, cancel := context.WithTimeout(heartbeats, time.Second)
					err := c.Heartbeat(probe)
					cancel()
					if err != nil && heartbeats.Err() == nil {
						t.Errorf("Sxb heartbeat failed: %v", err)
						return
					}
				}
			}
		}()
		defer func() { stop(); <-joined }()
	}
	pool, err := ipam.New(netip.MustParsePrefix("10.86.1.0/24"), netip.MustParseAddr("10.86.1.1"), 16)
	if err != nil {
		t.Fatal(err)
	}
	gc := gateway.Config{S5Listen: netip.AddrPortFrom(cp, 0), S5Advertise: cp, PGWUUserIP: up, APN: "internet", AllowedSGW: []netip.Addr{sgw}, PolicyPeer: p, SubscriberSalt: []byte("test-salt"), ProcedureTimeout: 3 * time.Second, Transport: gt.DefaultConfig()}
	gc.SendInitialEUTRANLocation = cfg.SendInitialEUTRANLocation
	if loss {
		eligible := true
		gc.APN = ""
		gc.APNProfiles = []gateway.APNProfile{{APN: "internet", Pool: pool, GxDedicatedRules: &eligible}}
		gc.MMEDedicatedBearerDelete = true
		gc.ReportBearerLoss = true
		pool = nil
	}
	g, err := gateway.New(gc, store, pool, c)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	go g.Serve(ctx)
	peerctx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- p.RunRules(peerctx, g, Lookup(store)) }()
	defer func() { stop(); <-done; p.Close() }()
	wait := func(check func() bool) {
		t.Helper()
		for !check() {
			if err := ctx.Err(); err != nil {
				t.Fatal(err)
			}
			time.Sleep(time.Millisecond * 5)
		}
	}
	wait(p.Ready)
	linkedRequests := make(chan linkedExchange, 1)
	var handler gt.Handler
	var port uint16
	if release || loss {
		port = 2123
		handler = func(_ context.Context, _ netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
			if m.Header.MessageType == gtpv2.MessageCreateBearerRequest {
				live := store.Snapshot()[0]
				if scenario == "loss-arp-defaults" {
					checkImplicitARPOnS5(t, m, 1, 14)
				}
				ebi, _ := gtpv2.NewEBIIE(6, 0)
				remote, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 315, IPv4: sgw})
				cause := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
				bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, cause, remote)
				return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: live.PGWControl.TEID}, IEs: []gtpv2.IE{cause, bearer}}, nil
			}
			if m.Header.MessageType != gtpv2.MessageDeleteBearerRequest {
				return nil, nil
			}
			x := linkedExchange{m, make(chan gtpv2.Message, 1)}
			select {
			case linkedRequests <- x:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			select {
			case reply := <-x.reply:
				return &reply, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	tpt := gt.DefaultConfig()
	tpt.MatchDeleteCommands = loss
	s5, err := gt.Listen(netip.AddrPortFrom(sgw, port), handler, tpt)
	if err != nil {
		t.Fatal(err)
	}
	defer s5.Close()
	go s5.Serve(ctx)
	imsi, _ := gtpv2.NewIMSIIE("001010000000001")
	apn, _ := gtpv2.NewAPNIE("internet")
	pdn, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: 100, IPv4: sgw, IPv6: netip.MustParseAddr("2001:db8::51")})
	user, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 101, IPv4: sgw})
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 9, 8, 64000, 128000, 0, 0)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos, user)
	ambr, _ := gtpv2.NewAMBRIE(0, 256000, 512000)
	s5RAT, gxRAT := byte(9), int64(1007)
	if cfg.SendInitialEUTRANLocation {
		s5RAT, gxRAT = 6, 1004
	}
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}, IEs: []gtpv2.IE{imsi, apn, pdn, sender, bearer, ambr,
		{Type: gtpv2.IEMEI, Value: []byte{0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0x65}},
		{Type: gtpv2.IERATType, Value: []byte{s5RAT}}, {Type: gtpv2.IEServingNetwork, Value: []byte{0x00, 0xf1, 0x10}},
		{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 1}}, {Type: gtpv2.IEMSISDN, Value: []byte{0x21, 0xf3}},
	}}
	if cfg.SendInitialEUTRANLocation {
		req.IEs = append(req.IEs, gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{8, 0x00, 0xf1, 0x10, 0x34, 0x12}})
	}
	attached := make(chan uint8, 1)
	go func() {
		reply, err := s5.Do(ctx, g.S5Addr(), req)
		if err != nil {
			attached <- 0
			return
		}
		ie, _ := reply.Find(gtpv2.IECause, 0)
		cause, _ := ie.Cause()
		if scenario == "loss-arp-defaults" && cause.Value == gtpv2.CauseRequestAccepted {
			checkImplicitARPOnS5(t, reply, 9, 8)
		}
		attached <- cause.Value
	}()
	initial := receive(t, ccs)
	if uintValue(initial.msg.AVP, avp.RATType, vendor) != gxRAT || uintValue(initial.msg.AVP, avp.IPCANType, vendor) != 5 {
		t.Fatal("CCR-I access type differs from S5")
	}
	if cfg.SendInitialEUTRANLocation {
		location := singleAVP(initial.msg.AVP, avp.TGPPUserLocationInfo, vendor)
		if location == nil || location.Flags != avp.Vbit|avp.Mbit || !bytes.Equal(location.Data.Serialize(), []byte{128, 0x00, 0xf1, 0x10, 0x34, 0x12}) {
			t.Fatal("initial S5 context did not reach the configured PCRF in the expected encoding")
		}
	}
	var gateways [][]byte
	var ids = make(map[int64]string)
	for _, a := range initial.msg.AVP {
		switch {
		case a.Code == avp.ANGWAddress && a.VendorID == vendor:
			if a.Flags != avp.Vbit {
				t.Fatal("incorrect AN-GW-Address flags")
			}
			gateways = append(gateways, a.Data.Serialize())
		case a.Code == avp.SubscriptionID && a.VendorID == 0:
			grouped := a.Data.(*diam.GroupedAVP)
			ids[uintValue(grouped.AVP, avp.SubscriptionIDType, 0)] = string(singleValue(grouped.AVP, avp.SubscriptionIDData, 0))
		}
	}
	if len(gateways) != 2 || !bytes.Equal(gateways[0], append([]byte{0, 1}, sgw.AsSlice()...)) || !bytes.Equal(gateways[1], append([]byte{0, 2}, netip.MustParseAddr("2001:db8::51").AsSlice()...)) {
		t.Fatal("CCR-I lost an SGW control address or encoded the wrong address family")
	}
	if ids[0] != "123" || ids[1] != "001010000000001" || string(singleValue(initial.msg.AVP, avp.TGPPSGSNMCCMNC, vendor)) != "00101" || !bytes.Equal(singleValue(initial.msg.AVP, avp.TGPPMSTimeZone, vendor), []byte{0x40, 1}) {
		t.Fatal("CCR-I access and subscription context did not match S5")
	}
	equipment := singleAVP(initial.msg.AVP, avp.UserEquipmentInfo, 0)
	if equipment == nil || equipment.Flags != 0 {
		t.Fatal("missing IMEISV group")
	}
	eq := equipment.Data.(*diam.GroupedAVP)
	if uintValue(eq.AVP, avp.UserEquipmentInfoType, 0) != 0 || string(singleValue(eq.AVP, avp.UserEquipmentInfoValue, 0)) != "1234567890123456" {
		t.Fatal("incorrect IMEISV encoding")
	}
	for _, code := range []uint32{avp.IPCANType, avp.TGPPSGSNMCCMNC, avp.TGPPMSTimeZone} {
		if singleAVP(initial.msg.AVP, code, vendor).Flags != avp.Vbit|avp.Mbit {
			t.Fatal("missing mandatory flag", code)
		}
	}
	ans := answerCredit(initial, cfg)
	defaultQoS := singleAVP(initial.msg.AVP, 1049, vendor)
	if scenario == "loss-arp-defaults" {
		defaultQoS = policyGroup(1049, qosValue(avp.QoSClassIdentifier, 9), policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 8)))
	}
	ans.AddAVP(defaultQoS)
	ans.AddAVP(singleAVP(initial.msg.AVP, avp.QoSInformation, vendor))
	ans.NewAVP(avp.SupportedFeatures, avp.Vbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, vendor, datatype.Unsigned32(1)), diam.NewAVP(avp.FeatureList, avp.Vbit, vendor, datatype.Unsigned32(11)),
	}})
	if !loss {
		ans.AddAVP(policyGroup(avp.ChargingRuleInstall, named("internet.default")))
	}
	if _, err = ans.WriteTo(initial.conn); err != nil {
		t.Fatal(err)
	}
	if cause := receive(t, attached); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("S5 attach cause=%d", cause)
	}
	id := store.Snapshot()[0].GxSessionID
	gate := func(open bool) bool {
		live := store.Snapshot()[0]
		actual, ok := table.FindByCPSEID(live.PFCPControlSEID)
		return ok && live.DefaultRule.Owner == ruleID(id, []byte("internet.default")) && !live.DefaultRule.Pending && live.DefaultRule.Closed != open && actual.UplinkGateOpen == open && actual.DownlinkGateOpen == open && actual.MaxUplinkBitsPerSecond == 64000 && actual.MaxDownlinkBitsPerSecond == 128000 && actual.APNAMBR.UplinkBPS == 256000 && actual.APNAMBR.DownlinkBPS == 512000
	}
	if !loss && !gate(true) {
		t.Fatalf("initial PGW-U gate or rate incorrect: %+v", table.Snapshot())
	}
	observe(store.Snapshot()[0], true)
	rar := func(code uint32, children []*diam.AVP, want uint32) {
		t.Helper()
		m := diam.NewRequest(diam.ReAuth, application, nil)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost))
		m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm))
		m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
		m.AddAVP(policyGroup(code, children...))
		if _, err := m.WriteTo(initial.conn); err != nil {
			t.Fatal(err)
		}
		r := receive(t, raas)
		if r.Header.EndToEndID != m.Header.EndToEndID || uintValue(r.AVP, avp.ResultCode, 0) != int64(want) {
			t.Fatalf("unexpected RAA %d; want %d", uintValue(r.AVP, avp.ResultCode, 0), want)
		}
	}
	if loss {
		exerciseBearerLoss(t, ctx, cfg, id, g, store, table, s5, ccs, rar, ans, scenario)
		return
	}
	rar(avp.ChargingRuleRemove, []*diam.AVP{named("unrelated")}, diam.AuthorizationRejected)
	rar(avp.ChargingRuleInstall, []*diam.AVP{named("internet.default"), named("other")}, diam.InvalidAVPValue)
	if !gate(true) {
		t.Fatal("rejected operation modified gate")
	}
	rar(avp.ChargingRuleRemove, []*diam.AVP{named("internet.default")}, diam.Success)
	wait(func() bool { p.mu.Lock(); _, busy := p.jobs[id]; p.mu.Unlock(); return !busy && gate(false) })
	observe(store.Snapshot()[0], false)
	rar(avp.ChargingRuleInstall, []*diam.AVP{named("internet.default"), policyAVP(resourceAllocationNotification, datatype.Enumerated(0))}, diam.Success)
	report := receive(t, ccs)
	if hasPolicyField(report.msg.AVP, avp.TGPPUserLocationInfo) {
		t.Fatal("initial location appeared on a later rule report")
	}
	grouped, err := diam.DecodeGroupedFromBytes(singleValue(report.msg.AVP, chargingRuleReport, vendor), application, dict.Default)
	if err != nil {
		t.Fatal(err)
	}
	group := grouped.AVP
	if !gate(true) || uintValue(group, pccRuleStatus, vendor) != 0 || string(singleValue(group, avp.ChargingRuleName, vendor)) != "internet.default" || uintValue(report.msg.AVP, avp.CCRequestNumber, 0) != 1 {
		t.Fatalf("gateOpen=%v status=%d rule=%q request=%d type=%d failure=%d owner=%+v", gate(true), uintValue(group, pccRuleStatus, vendor), singleValue(group, avp.ChargingRuleName, vendor), uintValue(report.msg.AVP, avp.CCRequestNumber, 0), uintValue(report.msg.AVP, avp.CCRequestType, 0), uintValue(group, ruleFailureCode, vendor), store.Snapshot()[0].DefaultRule)
	}
	observe(store.Snapshot()[0], true)
	if withRate {
		testAMBRDecisions(t, ctx, p, g, store, table, observe, cfg, initial.conn, ccs, raas, report, wait)
		return
	}
	if _, err = answerCredit(report, cfg).WriteTo(report.conn); err != nil {
		t.Fatal(err)
	}
	if release {
		wait(func() bool { p.mu.Lock(); defer p.mu.Unlock(); _, busy := p.jobs[id]; return !busy })
		verifySessionRelease(t, ctx, p, g, store, table, observe, cfg, initial.conn, ccs, raas, linkedRequests, wait)
	}

}

func TestMappedCCARejectsMissingUnrelatedAndMixedPolicy(t *testing.T) {
	const id = "pgw.test;00000000000000000000000000000001"
	cfg := config.GxPeer{PredefinedDefaultRules: map[string]config.PredefinedDefaultRule{"internet": {Name: "default", QCI: 9, ARP: 8}}}
	request := gateway.PolicyRequest{APN: "internet", QoS: gateway.PolicyQoS{QCI: 9, ARP: 8}}
	tests := []struct {
		name, apn string
		extras    []*diam.AVP
	}{
		{"absent", "internet", nil}, {"wrong-name", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("other"))}},
		{"wrong-apn", "ims", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default"))}},
		{"extra-name", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default"), named("other"))}},
		{"remove", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default")), policyGroup(avp.ChargingRuleRemove, named("default"))}},
		{"duplicate-group", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default")), policyGroup(avp.ChargingRuleInstall, named("default"))}},
		{"mixed-inline-definition", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default"), policyGroup(avp.ChargingRuleDefinition, named("default")))}},
		{"unhandled-policy", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default")), policyAVP(avp.EventTrigger, datatype.Enumerated(23))}},
		{"wrong-qci", "internet", []*diam.AVP{policyGroup(avp.ChargingRuleInstall, named("default"))}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			a := answerCredit(creditReceived{msg: creditRequest(cfg, id, tc.apn, creditInitial, 0)}, cfg)
			qci := uint32(9)
			if tc.name == "wrong-qci" {
				qci = 8
			}
			a.AddAVP(policyGroup(1049, qosValue(avp.QoSClassIdentifier, qci), policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 8), qosValue(avp.PreemptionCapability, 1), qosValue(avp.PreemptionVulnerability, 1))))
			a.AddAVP(policyGroup(avp.QoSInformation, qosValue(1041, 128000), qosValue(1040, 128000)))
			for _, v := range tc.extras {
				a.AddAVP(v)
			}
			r := request
			r.APN = tc.apn
			if _, err := grantFor(a, id, r, cfg); err == nil {
				t.Fatal("accepted unimplementable grant")
			}
		})
	}
}
