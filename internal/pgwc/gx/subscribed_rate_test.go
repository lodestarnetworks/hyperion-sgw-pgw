package gx

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"slices"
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

func TestSubscribedRateWireRecovery(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{AsyncRuleReports: true, UpdateAPNAMBR: true, OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String()}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "controlled PCRF"})
	wire := make(chan creditReceived, 16)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { wire <- creditReceived{c, m} }))
	go diam.Serve(l, server)
	const id = "pgw.test;01234567890123456789012345678001"
	identity := []byte("subscribed-rate-fixture")
	path := filepath.Join(t.TempDir(), "pcef.wal")
	prior := gateway.APNRate{Uplink: 4_000_000, Downlink: 10_000_000}
	request := gateway.APNRate{Uplink: 4_200_000_000, Downlink: 8_000_000}
	grant := gateway.APNRate{Uplink: 4_100_000_000, Downlink: 8_000_000}
	live := session.Session{ID: 17, APN: "ims", State: session.StateActive, GxSessionID: id, APNAMBRUplinkBPS: prior.Uplink, APNAMBRDownlinkBPS: prior.Downlink}
	start := func(first bool) (*Peer, func()) {
		t.Helper()
		var active []session.Session
		if !first {
			active = []session.Session{live}
		}
		p, e := Open(cfg, path, 1<<20, 4, identity, active)
		if e != nil {
			t.Fatal(e)
		}
		if first {
			if e := p.write(binding{ID: id, APN: live.APN}); e != nil {
				t.Fatal(e)
			}
		}
		p.lookup = func(key string) (session.Session, bool) { return live, key == id }
		ctx, cancel := context.WithCancel(context.Background())
		stopped := make(chan struct{})
		go func() { defer close(stopped); p.transport.run(ctx) }()
		until := time.Now().Add(4 * time.Second)
		for !p.Ready() && time.Now().Before(until) {
			time.Sleep(time.Millisecond)
		}
		if !p.Ready() {
			cancel()
			<-stopped
			p.Close()
			t.Fatal("capabilities exchange failed")
		}
		return p, func() {
			cancel()
			<-stopped
			if e := p.Close(); e != nil {
				t.Fatal(e)
			}
		}
	}
	p, stop := start(true)
	defer func() { stop() }()
	type outcome struct {
		rate gateway.APNRate
		err  error
	}
	begin := func(ctx context.Context, cmd string) <-chan outcome {
		peer := p
		result := make(chan outcome, 1)
		go func() { r, e := peer.AuthorizeSubscribedAPNRate(ctx, id, cmd, request, prior); result <- outcome{r, e} }()
		return result
	}
	observe := func(n uint32, event int, rate gateway.APNRate, retry bool) creditReceived {
		t.Helper()
		r := receive(t, wire)
		got, code := parseRateReport(r.msg)
		if !creditAnswerMatches(r.msg, id, creditUpdate, n) || code != diam.Success || got != rate || uintValue(r.msg.AVP, avp.EventTrigger, vendor) != int64(event) ||
			(r.msg.Header.CommandFlags&diam.RetransmittedFlag != 0) != retry {
			t.Fatalf("wrong CCR-U number/event/rate/retransmission expected %d/%d/%v/%v, got %d/%d/%v", n, event, rate, retry, uintValue(r.msg.AVP, avp.CCRequestNumber, 0), uintValue(r.msg.AVP, avp.EventTrigger, vendor), got)
		}
		return r
	}
	write := func(r creditReceived, a *diam.Message) {
		t.Helper()
		a.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		if _, e := a.WriteTo(r.conn); e != nil {
			t.Fatal(e)
		}
	}
	ctx := context.Background()
	// A genuine timeout withholds CCA after the PCRF received the first CCR-U.
	short, timeout := context.WithTimeout(ctx, 120*time.Millisecond)
	defer timeout()
	failedPersist := errors.New("fixture journal failure")
	if reserved, e := p.ReserveSubscribedAPNRate(id, func() error { return failedPersist }); !reserved || !errors.Is(e, failedPersist) {
		t.Fatal("failed PGW persistence was not propagated")
	}
	done := begin(short, "subscription-1")
	first := observe(1, 1, request, false)
	if reserved, e := p.ReserveSubscribedAPNRate(id, func() error { t.Fatal("overlapping reservation persisted"); return nil }); e != nil || reserved {
		t.Fatal("overlapping new command reserved")
	}
	if _, e := p.AuthorizeSubscribedAPNRate(ctx, id, "other", request, prior); e == nil || errors.Is(e, gateway.ErrSubscribedRateDenied) {
		t.Fatal("concurrent second command received a decision")
	}
	if r := receive(t, done); !errors.Is(r.err, context.DeadlineExceeded) || r.rate != (gateway.APNRate{}) {
		t.Fatal("timeout fabricated policy", r)
	}
	stop()
	disabled := cfg
	disabled.UpdateAPNAMBR = false
	if old, e := Open(disabled, path, 1<<20, 4, identity, []session.Session{live}); e == nil {
		old.Close()
		t.Fatal("disabled profile opened pending authorization")
	}
	p, stop = start(false)
	done = begin(ctx, "subscription-1")
	second := observe(1, 1, request, true)
	if first.msg.Header.EndToEndID != second.msg.Header.EndToEndID || first.msg.Header.HopByHopID == second.msg.Header.HopByHopID {
		t.Fatal("logical retry or transport correlation lost")
	}
	bad := answerCredit(second, cfg)
	singleAVP(bad.AVP, avp.CCRequestNumber, 0).Data = datatype.Unsigned32(8)
	write(second, bad)
	if r := receive(t, done); r.err == nil || errors.Is(r.err, gateway.ErrSubscribedRateDenied) {
		t.Fatal("wrong CC number created a decision")
	}
	done = begin(ctx, "subscription-1")
	second = observe(1, 1, request, true)
	a := answerCredit(second, cfg)
	a.AddAVP(policyGroup(avp.QoSInformation, appendRate(nil, 1041, 2849, grant.Uplink)...))
	write(second, a)
	if r := receive(t, done); r.err != nil || r.rate != grant {
		t.Fatal("explicit uplink grant or omitted direction was lost", r)
	}
	stop()
	p, stop = start(false)
	if r, e := p.AuthorizeSubscribedAPNRate(ctx, id, "subscription-1", request, prior); e != nil || r != grant {
		t.Fatal("lost durable grant across restart", r, e)
	}
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-1", grant, true); e == nil {
		t.Fatal("premature success before retained PGW rate converged")
	}
	q := diam.NewRequest(diam.ReAuth, application, nil)
	q.AddAVP(policyGroup(avp.QoSInformation, appendRate(nil, 1041, 2849, grant.Uplink)...))
	if c, _ := p.queueRate(id, q); c != diam.TooBusy {
		t.Fatal("competing RAR overtook the pending policy", c)
	}
	live.APNAMBRUplinkBPS, live.APNAMBRDownlinkBPS = grant.Uplink, grant.Downlink
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-1", grant, true); e != nil {
		t.Fatal(e)
	}
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-1", grant, true); e != nil {
		t.Fatal(e)
	}
	prior = grant
	request = gateway.APNRate{Uplink: 4_200_000_000, Downlink: 8_100_000}
	done = begin(ctx, "subscription-2")
	denial := observe(2, 1, request, false)
	a = answerCredit(denial, cfg)
	singleAVP(a.AVP, avp.ResultCode, 0).Data = datatype.Unsigned32(diam.AuthorizationRejected)
	write(denial, a)
	if r := receive(t, done); !errors.Is(r.err, gateway.ErrSubscribedRateDenied) {
		t.Fatal("explicit refusal lost", r)
	}
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-2", prior, false); e != nil {
		t.Fatal(e)
	}
	// An explicit refusal generated no failure report. A subsequent accepted
	// update with no QoS override retains the previous authorized ceiling.
	done = begin(ctx, "subscription-3")
	accepted := observe(3, 1, request, false)
	write(accepted, answerCredit(accepted, cfg))
	if r := receive(t, done); r.rate != prior || r.err != nil {
		t.Fatal("omitted QoS authorized an increase", r)
	}
	report := func(c context.Context) <-chan error {
		ans := make(chan error, 1)
		peer := p
		go func() { ans <- peer.CompleteSubscribedAPNRate(c, id, "subscription-3", prior, false) }()
		return ans
	}
	short, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	ack := report(short)
	failure := observe(4, 29, prior, false)
	if e := receive(t, ack); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	stop()
	p, stop = start(false)
	ack = report(ctx)
	retry := observe(4, 29, prior, true)
	if retry.msg.Header.EndToEndID != failure.msg.Header.EndToEndID {
		t.Fatal("regenerated the APN failure report after restart")
	}
	write(retry, answerCredit(retry, cfg))
	if e := receive(t, ack); e != nil {
		t.Fatal(e)
	}
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-3", prior, false); e != nil {
		t.Fatal(e)
	}
	if e := p.CompleteSubscribedAPNRate(ctx, id, "subscription-3", prior, true); e == nil {
		t.Fatal("contradictory duplicate completion")
	}
	if r, e := p.AuthorizeSubscribedAPNRate(ctx, id, "subscription-2", request, prior); r != (gateway.APNRate{}) || !errors.Is(e, gateway.ErrSubscribedRateDenied) {
		t.Fatal("older denial was not retained")
	}
	stop()
	p, stop = start(false)
	p.Release(id)
	drained := make(chan bool, 1)
	go func() { p.drain(ctx); drained <- true }()
	term := receive(t, wire)
	if !creditAnswerMatches(term.msg, id, creditTerminate, 5) {
		t.Fatal("wrong final credit sequence")
	}
	write(term, answerCredit(term, cfg))
	receive(t, drained)
	stop()
	stop = func() {}
	legacy, e := Open(disabled, path, 1<<20, 4, identity, nil)
	if e != nil {
		t.Fatal("drained journal was not reversible", e)
	}
	legacy.Close()
	t.Log("real TCP CCR-U events 1 / 29, CC IDs 1–4, retained/denied outcomes, two timeout replays, three warm reopens, CCR-T #5, drained feature-off reopen")
}

func TestSubscribedRateAnswersAndRecordValidation(t *testing.T) {
	prior := gateway.APNRate{Uplink: 100000, Downlink: 200000}
	request := gateway.APNRate{Uplink: 50000, Downlink: 300000}
	a := diam.NewRequest(diam.CreditControl, application, nil)
	a.AddAVP(policyGroup(avp.QoSInformation, appendRate(appendRate(nil, 1041, 2849, 100000), 1040, 2848, 400000)...))
	if r, ok := subscribedGrant(a, session.Session{}, request, prior); !ok || r != request {
		t.Fatal("overlarge grant exceeded subscription or was lost", r, ok)
	}
	a.AddAVP(policyGroup(avp.ChargingRuleInstall, named("more-policy")))
	if _, ok := subscribedGrant(a, session.Session{}, request, prior); ok {
		t.Fatal("unapplied mixed policy accepted")
	}
	if boundedRate(gateway.APNRate{Uplink: 5_000_000_000, Downlink: 1000}) {
		t.Fatal("unnegotiated extended request")
	}
	ext := diam.NewRequest(diam.CreditControl, application, nil)
	ext.AddAVP(policyGroup(avp.QoSInformation, appendRate(nil, 1041, 2849, 5_000_000_000)...))
	if _, ok := subscribedGrant(ext, session.Session{}, request, prior); ok {
		t.Fatal("unnegotiated extended grant")
	}
	opt := diam.NewRequest(diam.CreditControl, application, nil)
	opt.NewAVP(1067, avp.Vbit, vendor, &diam.GroupedAVP{})
	if _, ok := subscribedGrant(opt, session.Session{}, request, prior); ok {
		t.Fatal("unsupported optional policy silently accepted")
	}
	w := subscribedWork{Key: make([]byte, 32), Requested: request, Before: prior, Stage: subApproved, Granted: request}
	b := binding{ID: "pgw.test;01234567890123456789012345678001", APN: "ims", Number: 1, Subscribed: &w}
	data, e := b.encode()
	if e != nil {
		t.Fatal(e)
	}
	if got, advanced, e := readBinding(data); e != nil || !advanced || got.Subscribed == nil || got.Subscribed.Granted != request {
		t.Fatal("invalid durable roundtrip")
	}
	base := extendedBinding{} // A predecessor sees only the missing legacy ID.
	unaware, _, e := readBaseBinding(data, base)
	if e == nil && validID("pgw.test", unaware.ID) {
		t.Fatal("legacy accepted new intent")
	}
	w.Granted.Downlink = 1000000
	data, _ = b.encode()
	if _, _, e := readBinding(data); e == nil {
		t.Fatal("persisted impossible grant")
	}
	w.Granted = request
	w.Stage, w.Expires = subApplied, 1
	b.Subscribed = nil
	b.SubscribedReceipts = slices.Repeat([]subscribedWork{w}, 2)
	data, _ = b.encode()
	if _, _, e := readBinding(data); e == nil {
		t.Fatal("ambiguous duplicate command receipt")
	}
}
