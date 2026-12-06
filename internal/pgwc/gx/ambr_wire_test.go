package gx

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	sgw "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	ss "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestPCRFAPNAMBRThroughSGWAndSxb(t *testing.T) { testPredefinedWire(t, nil, "rate") }

// No Sxa operation is necessary for an APN-AMBR-only update. Unexpected
// mutation of SGW-U rules will fail the test via the nil embedded interface.
type noSGWPolicer struct{ sgw.UserPlane }
type accessRateRequest struct {
	m      gtpv2.Message
	answer chan uint8
}

func rateAccess(t *testing.T, ctx context.Context, pgw *gateway.Gateway, s session.Session) chan accessRateRequest {
	t.Helper()
	ip := s.SGWControl.IP
	mme := netip.MustParseAddr("127.86.1.8")
	s11 := netip.MustParseAddr("127.86.1.7")
	mmeTEID := uint32(131)
	s11TEID := uint32(132)
	f := func(teid uint32, addr netip.Addr) ss.FTEID { return ss.FTEID{TEID: teid, IP: addr} }
	store := ss.NewStore()
	_, e := store.Create(ss.Session{SubscriberKey: "fixture", APN: s.APN, State: ss.StateActive, MMEControl: f(mmeTEID, mme), S11Control: f(s11TEID, s11), S5Control: f(s.SGWControl.TEID, ip), PGWControl: f(s.PGWControl.TEID, pgw.S5Addr().Addr()), PFCPControlSEID: 42, PFCPUserSEID: 43, Bearers: map[uint8]ss.Bearer{s.EBI: {EBI: s.EBI, QCI: 9, ARP: 8, Default: true, State: ss.BearerActive, SGWUAccess: f(199, s11), SGWUCore: f(s.SGWUser.TEID, s.SGWUser.IP), PGWUser: f(s.PGWUser.TEID, s.PGWUser.IP)}}})
	if e != nil {
		t.Fatal(e)
	}
	tr := gt.DefaultConfig()
	requests := make(chan accessRateRequest, 4)
	peer, e := gt.Listen(netip.AddrPortFrom(mme, 2123), func(_ context.Context, _ netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		if m.Header.MessageType != gtpv2.MessageUpdateBearerRequest {
			return nil, nil
		}
		r := accessRateRequest{m, make(chan uint8, 1)}
		select {
		case requests <- r:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var cause uint8
		select {
		case cause = <-r.answer:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		c := gtpv2.NewCauseIE(cause, 0)
		ebi, _ := gtpv2.NewEBIIE(s.EBI, 0)
		b, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, c)
		return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerResponse, TEID: s11TEID}, IEs: []gtpv2.IE{c, b}}, nil
	}, tr)
	if e != nil {
		t.Fatal(e)
	}
	control, e := sgw.New(sgw.Config{S11Listen: netip.AddrPortFrom(s11, 0), S11Advertise: s11, S5Listen: netip.AddrPortFrom(ip, 2123), S5Advertise: ip, PGWControl: pgw.S5Addr(), SGWUAccessIP: s11, SGWUCoreIP: s.SGWUser.IP, AllowedMME: []netip.Addr{mme}, SubscriberSalt: []byte("fixture-salt"), ProcedureTimeout: time.Second, EchoInterval: -1, Transport: tr}, store, noSGWPolicer{})
	if e != nil {
		peer.Close()
		t.Fatal(e)
	}
	local, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	done2 := make(chan struct{})
	go func() { defer close(done); control.Serve(local) }()
	go func() { defer close(done2); peer.Serve(local) }()
	t.Cleanup(func() { cancel(); control.Close(); peer.Close(); <-done; <-done2 })
	return requests
}

func testAMBRDecisions(t *testing.T, ctx context.Context, p *Peer, g *gateway.Gateway, store *session.Store, table *rules.Store, observe func(session.Session, bool), cfg config.GxPeer, conn diam.Conn, credits chan creditReceived, answers chan *diam.Message, report creditReceived, wait func(func() bool)) {
	t.Helper()
	live := store.Snapshot()[0]
	id := live.GxSessionID
	requests := rateAccess(t, ctx, g, live)
	group := func(ul, dl uint64) *diam.AVP {
		fields := appendRate(nil, 1041, 2849, ul)
		fields = appendRate(fields, 1040, 2848, dl)
		return policyGroup(avp.QoSInformation, fields...)
	}
	rar := func(ul, dl uint64) *diam.Message {
		m := diam.NewRequest(diam.ReAuth, application, nil)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost))
		m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm))
		m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
		m.AddAVP(group(ul, dl))
		return m
	}
	send := func(m *diam.Message, code uint32) {
		t.Helper()
		if _, err := m.WriteTo(conn); err != nil {
			t.Fatal(err)
		}
		a := receive(t, answers)
		if a.Header.EndToEndID != m.Header.EndToEndID || uintValue(a.AVP, avp.ResultCode, 0) != int64(code) {
			t.Fatal("RAR rejected", uintValue(a.AVP, avp.ResultCode, 0))
		}
	}
	worker := func(ul, dl uint64) bool {
		s, ok := table.FindByCPSEID(live.PFCPControlSEID)
		return ok && s.APNAMBR.UplinkBPS == ul && s.APNAMBR.DownlinkBPS == dl && s.MaxUplinkBitsPerSecond == 64000 && s.MaxDownlinkBitsPerSecond == 128000
	}
	wall := os.Getenv("SGW_TEST_RATE_WALLCLOCK") == "1"
	access := func(ul, dl uint64, cause uint8) {
		t.Helper()
		r := receive(t, requests)
		ie, ok := r.m.Find(gtpv2.IEAMBR, 0)
		up, down, e := ie.AMBR()
		contexts := gtpv2.FindAllIEs(r.m.IEs, gtpv2.IEBearerContext, 0)
		if !ok || e != nil || up != ul || down != dl || len(contexts) != 1 || !worker(ul, dl) {
			t.Fatal("wrong S11/Sxb aggregate", up, down, e)
		}
		children, e := contexts[0].Children()
		if e != nil || len(children) != 1 {
			t.Fatal("bearer QoS was changed")
		}
		ebi, e := children[0].EBI()
		if e != nil || ebi != live.EBI {
			t.Fatal("wrong default bearer")
		}
		if wall && cause == 87 {
			// A pending S5 handler occupies one worker. Another ordinary
			// transaction on this same UDP endpoint must still complete.
			probePendingRateEcho(t, ctx, g.S5Addr().Addr(), live.SGWControl.IP)
			time.Sleep(40 * time.Second)
		}
		r.answer <- cause
	}
	converged := func(ul, dl uint64) {
		t.Helper()
		wait(func() bool {
			p.mu.Lock()
			_, busy := p.jobs[id]
			p.mu.Unlock()
			s := store.Snapshot()[0]
			return !busy && worker(ul, dl) && s.APNAMBRUplinkBPS == ul && s.APNAMBRDownlinkBPS == dl
		})
	}
	cca := answerCredit(report, cfg)
	cca.AddAVP(group(128000, 256000))
	if _, e := cca.WriteTo(report.conn); e != nil {
		t.Fatal(e)
	}
	access(128000, 256000, gtpv2.CauseRequestAccepted)
	converged(128000, 256000)
	observe(store.Snapshot()[0], true)
	change := rar(32000, 0)
	start := time.Now()
	send(change, diam.Success)
	if wall {
		if time.Since(start) > 3*time.Second {
			t.Fatal("RAA waited for the access outcome")
		}
		time.Sleep(16 * time.Second)
	}
	send(change, diam.Success)
	access(32000, 256000, gtpv2.CauseRequestAccepted)
	converged(32000, 256000)
	observe(store.Snapshot()[0], true)
	fail := rar(0, 512000)
	send(fail, diam.Success)
	if wall {
		rateStart := time.Now()
		access(32000, 512000, 87) // UE not responding after fifth T3486 expiry
		// Cause 87 does not prove the UE kept its previous rate. Require
		// the ordinary S11 restoration to be confirmed before reporting 29.
		access(32000, 256000, gtpv2.CauseRequestAccepted)
		t.Logf("Rate expiry and old-rate access restoration after %s", time.Since(rateStart).Round(time.Millisecond))
	} else {
		access(32000, 512000, gtpv2.CauseRequestRejected)
	}
	failure := receive(t, credits)
	update, code := parseRateReport(failure.msg)
	if code != diam.Success || update != (gateway.APNRate{Uplink: 32000, Downlink: 256000}) || uintValue(failure.msg.AVP, avp.EventTrigger, vendor) != apnAMBRModificationFailure || uintValue(failure.msg.AVP, avp.CCRequestNumber, 0) != 2 || !worker(32000, 256000) {
		t.Fatal("retained APN-AMBR CCR-U #2 missing", code, update)
	}
	retry := receive(t, credits)
	if retry.msg.Header.EndToEndID != failure.msg.Header.EndToEndID || retry.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 || uintValue(retry.msg.AVP, avp.CCRequestNumber, 0) != 2 {
		t.Fatal("changed CCR-U retry")
	}
	reply := answerCredit(retry, cfg)
	if _, e := reply.WriteTo(retry.conn); e != nil {
		t.Fatal(e)
	}
	converged(32000, 256000)
	send(fail, diam.Success)
	uncertain := rar(0, 1024000)
	send(uncertain, diam.Success)
	access(32000, 1024000, gtpv2.CauseSystemFailure)
	// Uncertain access outcome requires an acknowledged S11 restore.
	access(32000, 256000, gtpv2.CauseRequestAccepted)
	last := receive(t, credits)
	if uintValue(last.msg.AVP, avp.EventTrigger, vendor) != apnAMBRModificationFailure || uintValue(last.msg.AVP, avp.CCRequestNumber, 0) != 3 {
		t.Fatal("lost compensation/failure sequence")
	}
	if _, e := answerCredit(last, cfg).WriteTo(last.conn); e != nil {
		t.Fatal(e)
	}
	converged(32000, 256000)
	// Model a warm PGW-U with the old QER and a recovered Gx intent whose
	// worker has not run yet. Full replay must confirm the new QER without
	// mistaking the old tunnel for proof that its aggregate rate was applied.
	warm := rar(64000, 128000)
	code, release := p.queueRAR(id, warm)
	if code != diam.Success || release == nil {
		t.Fatal("could not stage warm recovery", code)
	}
	if n, e := g.ReconcileAll(ctx); e != nil || n != 1 || !worker(64000, 128000) || store.Snapshot()[0].APNAMBRUplinkBPS != 32000 {
		t.Fatal("failed warm rate replay or premature access commit", n, e)
	}
	release()
	access(64000, 128000, gtpv2.CauseRequestAccepted)
	converged(64000, 128000)
	t.Log("CCA-U and RAR changed shared Sxb QER and S11 default EBI; rejected DL restored both rates and retransmitted CCR-U #2 with trigger 29")
}
func parseRateReport(m *diam.Message) (gateway.APNRate, uint32) {
	q := singleAVP(m.AVP, avp.QoSInformation, vendor)
	if q == nil {
		return gateway.APNRate{}, diam.MissingAVP
	}
	only := diam.NewRequest(diam.ReAuth, application, nil)
	only.AddAVP(q)
	return parseRate(only, false)
}

func probePendingRateEcho(t *testing.T, parent context.Context, local, sgwAddr netip.Addr) {
	t.Helper()
	e, err := gt.Listen(netip.AddrPortFrom(local, 0), nil, gt.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() { defer close(done); e.Serve(ctx) }()
	defer func() { cancel(); e.Close(); <-done }()
	probe, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoRequest}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(0)}}
	answer, err := e.Do(probe, netip.AddrPortFrom(sgwAddr, 2123), req)
	if err != nil || answer.Header.MessageType != gtpv2.MessageEchoResponse {
		t.Fatal("S5 heartbeat blocked by pending rate UBR", err)
	}
	t.Log("S5 Echo completed during the outstanding Update Bearer")
}
