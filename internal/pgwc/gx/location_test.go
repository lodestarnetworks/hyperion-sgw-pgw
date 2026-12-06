package gx

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func eventTrigger(value int) *diam.AVP {
	return diam.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(value))
}

func TestLocationTriggersMapToChangeReportingAction(t *testing.T) {
	for _, tc := range []struct {
		triggers  []int
		cra       uint8
		supported bool
	}{
		{[]int{userLocationChange}, 6, true},
		{[]int{taiChange, ecgiChange}, 6, true},
		{[]int{ecgiChange}, 4, true},
		{[]int{taiChange}, 3, true},
		{[]int{taiChange, noEventTriggers}, 0, true},
		// RAT and time-zone triggers are known (report_access_changes) but
		// ask the MME for nothing; whether they are honoured is up to the
		// configuration (enabledTriggers).
		{[]int{ratChange, ueTimeZoneChange}, 0, true},
		{[]int{1 /* QOS_CHANGE */}, 0, false},
		{nil, 0, true},
	} {
		var avps []*diam.AVP
		for _, v := range tc.triggers {
			avps = append(avps, eventTrigger(v))
		}
		bits, _, supported := locationTriggers(avps)
		if got := changeReportingAction(bits); got != tc.cra || supported != tc.supported {
			t.Fatalf("%v: action %d supported %v, want %d %v", tc.triggers, got, supported, tc.cra, tc.supported)
		}
	}
}

func TestLocationEventsReportOnlyWhatChanged(t *testing.T) {
	tai1, tai2 := []byte{0x00, 0xf1, 0x10, 0x00, 0x01}, []byte{0x00, 0xf1, 0x10, 0x00, 0x02}
	ecgi1, ecgi2 := []byte{0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 0x01}, []byte{0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 0x02}
	loc := func(tai, ecgi []byte) []byte { return append(append([]byte{130}, tai...), ecgi...) }
	if got := locationEvents(reportTAI|reportECGI, loc(tai1, ecgi1), loc(tai1, ecgi2)); len(got) != 1 || got[0] != ecgiChange {
		t.Fatalf("cell change events %v", got)
	}
	if got := locationEvents(reportTAI|reportECGI, loc(tai1, ecgi1), loc(tai2, ecgi2)); len(got) != 2 {
		t.Fatalf("tracking area and cell change events %v", got)
	}
	if got := locationEvents(reportTAI, loc(tai1, ecgi1), loc(tai1, ecgi2)); len(got) != 0 {
		t.Fatalf("a cell change inside the tracking area reported for TAI_CHANGE: %v", got)
	}
	if got := locationEvents(reportULC, loc(tai1, ecgi1), loc(tai1, ecgi2)); len(got) != 1 || got[0] != userLocationChange {
		t.Fatalf("user location change events %v", got)
	}
}

// initialAnswer builds a CCA-I that grants exactly the requested default QoS.
func initialAnswer(id string, extra ...*diam.AVP) *diam.Message {
	m := diam.NewRequest(diam.CreditControl, application, nil).Answer(diam.Success)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(creditInitial))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("pcrf.test"))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	m.AddAVP(policyGroup(1049, qosValue(1028, 9), policyGroup(1034, qosValue(1046, 8), qosValue(1047, 1), qosValue(1048, 1))))
	m.AddAVP(policyGroup(1016, qosValue(1041, 128000), qosValue(1040, 128000)))
	for _, a := range extra {
		m.AddAVP(a)
	}
	return m
}

// A location Event-Trigger in the CCA-I asks the MME for reports when the
// feature is on, and is refused by the strict default-bearer grant as before
// when it is off or for triggers this PGW cannot honour.
func TestGrantHonoursLocationTriggers(t *testing.T) {
	request := gateway.PolicyRequest{IMSI: "001010000000001", APN: "internet", IPv4: netip.MustParseAddr("10.46.0.2"),
		QoS: gateway.PolicyQoS{QCI: 9, ARP: 8, PreemptionVulnerable: true}, APNAMBRUplinkBPS: 128000, APNAMBRDownlinkBPS: 128000}
	strict := config.GxPeer{RetainSubscribedQoS: true}
	id := "pgw.test;01"
	retained := func(extra ...*diam.AVP) *diam.Message {
		m := diam.NewRequest(diam.CreditControl, application, nil).Answer(diam.Success)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(creditInitial))
		m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(0))
		for _, a := range extra {
			m.AddAVP(a)
		}
		return m
	}
	if _, err := grantFor(retained(eventTrigger(userLocationChange)), id, request, strict); err == nil {
		t.Fatal("strict grant accepted a location trigger with reporting off")
	}
	strict.ReportLocation = true
	grant, err := grantFor(retained(eventTrigger(userLocationChange)), id, request, strict)
	if err != nil || grant.LocationReporting != 6 {
		t.Fatalf("grant %+v %v", grant, err)
	}
	if _, err := grantFor(retained(eventTrigger(2)), id, request, strict); err == nil {
		t.Fatal("strict grant accepted an unsupported trigger")
	}
	if grant, err := grantFor(retained(), id, request, strict); err != nil || grant.LocationReporting != 0 {
		t.Fatalf("grant without triggers %+v %v", grant, err)
	}
}

// End to end against a PCRF: the armed trigger survives in the journal, each
// new location becomes one CCR-U with the next request number, a repeated
// location sends nothing, and an unanswered report is retransmitted unchanged
// after a restart (TS 29.212 clause 5.3.7, RFC 6733 clause 5.5.4).
func TestLocationReportsReachPCRFAndSurviveRestart(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String(), ReportLocation: true, AsyncRuleReports: true}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "test PCRF"})
	credits := make(chan creditReceived, 16)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { credits <- creditReceived{c, m} }))
	go diam.Serve(l, server)
	path := filepath.Join(t.TempDir(), "peer")
	open := func(active []session.Session) (*Peer, func()) {
		p, err := Open(cfg, path, 1<<20, 16, []byte("fixture"), active)
		if err != nil {
			t.Fatal(err)
		}
		p.lookup = func(id string) (session.Session, bool) {
			return session.Session{GxSessionID: id, APN: "internet"}, true
		}
		p.validate = func(context.Context, string, *diam.Message, *gateway.DedicatedQoSOwner) uint32 {
			return diam.UnableToComply
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- p.Run(ctx, func(context.Context, string, *diam.Message) uint32 { return diam.UnableToComply })
		}()
		deadline := time.Now().Add(4 * time.Second)
		for !p.Ready() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !p.Ready() {
			cancel()
			<-done
			t.Fatal("PCRF unavailable")
		}
		return p, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if err := p.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	p, stop := open(nil)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	granted := make(chan gateway.PolicyGrant, 1)
	go func() {
		g, e := p.Authorize(context.Background(), gateway.PolicyRequest{IMSI: "001010000000001", APN: "internet", IPv4: netip.MustParseAddr("10.46.0.2"), QoS: gateway.PolicyQoS{QCI: 9, ARP: 8}})
		if e != nil {
			t.Error(e)
		}
		granted <- g
	}()
	initial := receive(t, credits)
	a := answerCredit(initial, cfg)
	a.AddAVP(policyGroup(1049, qosValue(1028, 9), policyGroup(1034, qosValue(1046, 8), qosValue(1047, 1), qosValue(1048, 1))))
	a.AddAVP(policyGroup(1016, qosValue(1041, 128000), qosValue(1040, 128000)))
	a.AddAVP(eventTrigger(userLocationChange))
	if _, err := a.WriteTo(initial.conn); err != nil {
		t.Fatal(err)
	}
	grant := receive(t, granted)
	if grant.LocationReporting != 6 {
		t.Fatalf("grant %+v, want Change Reporting Action 6", grant)
	}
	id := grant.SessionID
	location := func(cell byte) []byte {
		return []byte{130, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, cell}
	}
	check := func(m *diam.Message, number int64, value []byte) {
		t.Helper()
		if string(singleValue(m.AVP, avp.SessionID, 0)) != id || uintValue(m.AVP, avp.CCRequestType, 0) != creditUpdate || uintValue(m.AVP, avp.CCRequestNumber, 0) != number ||
			uintValue(m.AVP, avp.EventTrigger, vendor) != userLocationChange || !bytes.Equal(singleValue(m.AVP, avp.TGPPUserLocationInfo, vendor), value) {
			t.Fatalf("report %d: unexpected CCR-U", number)
		}
	}
	if err := p.ReportLocation(id, location(1)); err != nil {
		t.Fatal(err)
	}
	first := receive(t, credits)
	check(first.msg, 1, location(1))
	if _, err := answerCredit(first, cfg).WriteTo(first.conn); err != nil {
		t.Fatal(err)
	}
	// The same location again sends nothing.
	deadline := time.Now().Add(4 * time.Second)
	for {
		p.mu.Lock()
		reported := bytes.Equal(p.bindings[id].Reported, location(1))
		p.mu.Unlock()
		if reported {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first report never completed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := p.ReportLocation(id, location(1)); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-credits:
		t.Fatalf("repeated location sent CCR-U %d", uintValue(m.msg.AVP, avp.CCRequestNumber, 0))
	case <-time.After(300 * time.Millisecond):
	}
	// A report left unanswered across a restart is retransmitted unchanged.
	if err := p.ReportLocation(id, location(2)); err != nil {
		t.Fatal(err)
	}
	second := receive(t, credits)
	check(second.msg, 2, location(2))
	stop()
	stop = nil
	p, stop = open([]session.Session{{GxSessionID: id, APN: "internet"}})
	again := receive(t, credits)
	check(again.msg, 2, location(2))
	if again.msg.Header.EndToEndID != second.msg.Header.EndToEndID || again.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		t.Fatal("restart renumbered or did not flag the retransmission")
	}
	if _, err := answerCredit(again, cfg).WriteTo(again.conn); err != nil {
		t.Fatal(err)
	}
}
