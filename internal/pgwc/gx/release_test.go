package gx

import (
	"context"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type linkedExchange struct {
	request gtpv2.Message
	reply   chan gtpv2.Message
}

func TestPCRFSessionReleaseWithdrawsSxbBeforeLinkedS5(t *testing.T) {
	testPredefinedWire(t, nil, "release")
}

func verifySessionRelease(t *testing.T, ctx context.Context, p *Peer, g *gateway.Gateway, store *session.Store, table *rules.Store, observe func(session.Session, bool), cfg config.GxPeer, conn diam.Conn, credits chan creditReceived, answers chan *diam.Message, requests chan linkedExchange, wait func(func() bool)) {
	t.Helper()
	live := store.Snapshot()[0]
	id := live.GxSessionID
	media := mediaRAR(id, live.UEIPv4.String(), "198.18.167.2", 128000, false)
	def := children(children(media.AVP, avp.ChargingRuleInstall), avp.ChargingRuleDefinition)
	tft, ok := voiceTFT(def, live)
	if !ok {
		t.Fatal("test media filters")
	}
	bearer, e := g.CreateDedicatedBearer(ctx, live.ID, gateway.DedicatedBearerPlan{PolicyID: ruleID(id, []byte("media")), EBI: 6, QCI: 1, ARP: 8, UplinkGBR: 64000, DownlinkGBR: 64000, UplinkMBR: 128000, DownlinkMBR: 128000, TFT: tft})
	if e != nil {
		t.Fatal("dedicated setup", e)
	}
	if _, present := table.LookupUplink(bearer.PGWUser.TEID); !present {
		t.Fatal("dedicated PGW-U rules not active before release")
	}
	rar := func(cause int) *diam.Message {
		m := diam.NewRequest(diam.ReAuth, application, nil)
		m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost))
		m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm))
		m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
		m.AddAVP(policyAVP(sessionReleaseCause, datatype.Enumerated(cause)))
		return m
	}
	send := func(m *diam.Message, code uint32) {
		t.Helper()
		if _, err := m.WriteTo(conn); err != nil {
			t.Fatal(err)
		}
		a := receive(t, answers)
		if a.Header.EndToEndID != m.Header.EndToEndID || uintValue(a.AVP, avp.ResultCode, 0) != int64(code) {
			t.Fatalf("release RAA %d want %d", uintValue(a.AVP, avp.ResultCode, 0), code)
		}
	}
	send(rar(3), diam.InvalidAVPValue)
	mixed := rar(0)
	mixed.AddAVP(policyGroup(avp.ChargingRuleRemove, named("internet.default")))
	send(mixed, diam.AVPUnsupported)
	m := rar(1)
	send(m, diam.Success)
	send(m, diam.Success)
	collision := rar(2)
	collision.Header.EndToEndID = m.Header.EndToEndID
	send(collision, diam.InvalidAVPValue)
	settled := func() bool { _, ok := table.FindByCPSEID(live.PFCPControlSEID); return !ok }
	checkRequest := func() linkedExchange {
		t.Helper()
		r := receive(t, requests)
		l := gtpv2.FindAllIEs(r.request.IEs, gtpv2.IEEBI, 0)
		if r.request.Header.TEID != live.SGWControl.TEID || len(l) != 1 || len(gtpv2.FindAllIEs(r.request.IEs, gtpv2.IEEBI, 1)) != 0 {
			t.Fatal("S5 did not request the linked PDN")
		}
		v, err := l[0].EBI()
		if err != nil || v != live.EBI {
			t.Fatal("wrong linked EBI")
		}
		if _, present := table.LookupUplink(bearer.PGWUser.TEID); present {
			t.Fatal("dedicated PCC rules survived session release")
		}
		if !settled() || store.Count() != 1 {
			t.Fatal("Sxb must be withdrawn while the local reservation awaits S5")
		}
		return r
	}
	answer := func(r linkedExchange, cause uint8) {
		l, _ := gtpv2.NewEBIIE(live.EBI, 0)
		r.reply <- gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: live.PGWControl.TEID}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(cause, 0), l}}
	}
	first := checkRequest()
	if n, err := g.ReconcileAll(ctx); n != 0 || err != nil || !settled() {
		t.Fatal("reconcile restored withdrawn rules", n, err)
	}
	observe(live, false)
	answer(first, gtpv2.CauseSystemFailure)
	second := checkRequest()
	select {
	case <-credits:
		t.Fatal("premature CCR-T")
	default:
	}
	answer(second, gtpv2.CauseRequestAccepted)
	term := receive(t, credits)
	if store.Count() != 0 || !settled() || uintValue(term.msg.AVP, avp.CCRequestType, 0) != creditTerminate || uintValue(term.msg.AVP, avp.CCRequestNumber, 0) != 2 || uintValue(term.msg.AVP, avp.TerminationCause, 0) != 4 || string(singleValue(term.msg.AVP, avp.SessionID, 0)) != id {
		t.Fatal("wrong CCR-T or PDN remained")
	}
	// Lose the CCA-T. The retry uses the original end-to-end identifier.
	retry := receive(t, credits)
	if term.msg.Header.EndToEndID != retry.msg.Header.EndToEndID || retry.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 || uintValue(retry.msg.AVP, avp.CCRequestNumber, 0) != 2 {
		t.Fatal("changed CCR-T retry")
	}
	if _, err := answerCredit(retry, cfg).WriteTo(retry.conn); err != nil {
		t.Fatal(err)
	}
	wait(func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		w := p.bindings[id].Release
		return w != nil && w.Expires > time.Now().Unix()
	})
	send(m, diam.Success)
	t.Log("verified release RAA, withdrawal, linked S5 retry, local cleanup, numbered CCR-T retry and duplicate RAA")
}

// Exercise each side of the two journals' independent commit boundaries.
// Only the Gx intent needs new storage. The PGW session WAL is authoritative
// for deciding whether local teardown has already committed.
func TestReleaseJournalRestartAndDrain(t *testing.T) {
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.1:3868", AsyncRuleReports: true, SessionRelease: true}
	dir := t.TempDir()
	path := dir + "/gx"
	const id = "pgw.test;01234567890123456789012345678901"
	const keep = "pgw.test;01234567890123456789012345678902"
	live := session.Session{ID: 17, APN: "internet", GxSessionID: id, State: session.StateActive}
	surviving := session.Session{ID: 18, APN: "ims", GxSessionID: keep, State: session.StateActive}
	open := func(cfg config.GxPeer, active ...session.Session) *Peer {
		t.Helper()
		p, e := Open(cfg, path, 1<<20, 16, []byte("test"), active)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	closePeer := func(p *Peer) {
		t.Helper()
		if e := p.Close(); e != nil {
			t.Fatal(e)
		}
	}
	p := open(cfg)
	for _, b := range []binding{{ID: id, APN: "internet"}, {ID: keep, APN: "ims", Number: 2}} {
		if e := p.write(b); e != nil {
			t.Fatal(e)
		}
	}
	p.lookup = func(s string) (session.Session, bool) { return live, s == id }
	p.jobs[id] = true
	if code, _ := p.queueRelease(id, 10, 1); code != diam.TooBusy {
		t.Fatal("conflicting rule worker was not fenced")
	}
	delete(p.jobs, id)
	code, ack := p.queueRelease(id, 10, 1)
	if code != diam.Success || ack == nil || !p.ReleasePending(id) {
		t.Fatal("release not committed")
	}
	closePeer(p) // crash before RAA callback / first remote operation
	off := cfg
	off.SessionRelease = false
	if wrong, e := Open(off, path, 1<<20, 16, []byte("test"), []session.Session{live, surviving}); e == nil {
		wrong.Close()
		t.Fatal("feature disable accepted undrained release")
	}
	p = open(cfg, live, surviving)
	if busy, ok := p.jobs[id]; !ok || busy || !p.ReleasePending(id) {
		t.Fatal("acknowledged release was not scheduled on warm start")
	}
	p.lookup = func(key string) (session.Session, bool) { return live, key == id }
	calls := 0
	p.releasePDN = func(_ context.Context, n uint64, key string) error {
		calls++
		if n != live.ID || key != id {
			t.Fatal("wrong recovered owner")
		}
		return context.DeadlineExceeded
	}
	if p.processRelease(context.Background(), p.bindings[id]) || p.bindings[id].Release.Sent || calls != 1 {
		t.Fatal("reported incomplete S5 release")
	}
	closePeer(p)
	p = open(cfg, surviving) // crash after local deletion, before CCR-T
	p.lookup = func(string) (session.Session, bool) { return session.Session{}, false }
	p.releasePDN = func(context.Context, uint64, string) error {
		t.Fatal("repeated already committed teardown")
		return nil
	}
	if p.processRelease(context.Background(), p.bindings[id]) || !p.bindings[id].Release.Sent {
		t.Fatal("missing termination intent after local teardown")
	}
	end := p.bindings[id].Release.CreditEnd
	closePeer(p)
	if wrong, e := Open(cfg, path, 1<<20, 16, []byte("test"), []session.Session{live, surviving}); e == nil {
		wrong.Close()
		t.Fatal("resurrected local PDN after durable CCR-T")
	}
	p = open(cfg, surviving)
	b := p.bindings[id]
	if total, closing := p.BindingCounts(); total != 2 || closing != 1 {
		t.Fatalf("recovered administrative release %d/%d", total, closing)
	}
	if b.Release.CreditEnd != end || !b.Release.Sent || b.Release.End != 10 || !p.closing[id] {
		t.Fatal("CCR-T retry identity or recovery state lost")
	}
	// Advance only the synthetic receipt expiry, avoiding a four-minute test.
	b.Release = &releaseWork{End: 10, Cause: 1, CreditEnd: end, Sent: true, Expires: time.Now().Unix() - 1}
	if e := p.write(b); e != nil {
		t.Fatal(e)
	}
	delete(p.jobs, id)
	p.drain(context.Background())
	if total, closing := p.BindingCounts(); total != 1 || closing != 0 {
		t.Fatalf("expired administrative receipt %d/%d", total, closing)
	}
	if _, ok := p.bindings[id]; ok || p.releases != 0 || p.bindings[keep].Number != 2 {
		t.Fatal("drain removed another session or retained completed work")
	}
	closePeer(p)
	p = open(off, surviving)
	if b := p.bindings[keep]; b.Number != 2 || len(p.bindings) != 1 {
		t.Fatal("pre-existing rule report progress lost at rollback")
	}
	closePeer(p)
}

func TestSessionReleaseCommandScope(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 4} {
		m := diam.NewRequest(diam.ReAuth, application, nil)
		m.AddAVP(policyAVP(sessionReleaseCause, datatype.Enumerated(n)))
		cause, found, rc := releaseCause(m)
		if !found || (n <= 2 && (rc != diam.Success || int(cause) != n)) || (n > 2 && rc != diam.InvalidAVPValue) {
			t.Fatalf("cause %d -> %d", n, rc)
		}
	}
	m := diam.NewRequest(diam.CreditControl, application, nil)
	m.NewAVP(sessionReleaseCause, avp.Vbit, vendor, datatype.Enumerated(0))
	if reportAcknowledged(m) {
		t.Fatal("interpreted an unimplemented CCA-U release as a bare acknowledgment")
	}
}
