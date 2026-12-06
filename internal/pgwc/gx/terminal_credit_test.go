package gx

import (
	"context"
	"net"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestOrdinaryTerminationKeepsIdentityAcrossLostAnswerAndRestart(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: listener.Addr().String(), AsyncRuleReports: true}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "PCRF"})
	wire := make(chan creditReceived, 8)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { wire <- creditReceived{c, m} }))
	go diam.Serve(listener, server)
	path := filepath.Join(t.TempDir(), "policy")
	id := "pgw.test;01234567890123456789012345678901"
	keep := "pgw.test;01234567890123456789012345678902"
	sibling := session.Session{ID: 2, APN: "internet", GxSessionID: keep, State: session.StateActive}
	open := func(active ...session.Session) *Peer {
		t.Helper()
		p, err := Open(cfg, path, 4<<20, 16, []byte("strong-test"), active)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	start := func(p *Peer) func() {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); p.transport.run(ctx) }()
		deadline := time.Now().Add(4 * time.Second)
		for !p.Ready() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !p.Ready() {
			cancel()
			<-done
			t.Fatal("failed initial Diameter admission")
		}
		return func() {
			cancel()
			<-done
			if err := p.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	checkCounts := func(p *Peer, wantTotal, wantClosing int64) {
		t.Helper()
		if total, closing := p.BindingCounts(); total != wantTotal || closing != wantClosing {
			t.Fatalf("Gx bindings total/closing = %d/%d, want %d/%d", total, closing, wantTotal, wantClosing)
		}
	}
	p := open()
	checkCounts(p, 0, 0)
	if err := p.write(binding{ID: id, APN: "ims", Number: 7}); err != nil {
		t.Fatal(err)
	}
	if err := p.write(binding{ID: keep, APN: "internet", Number: 4}); err != nil {
		t.Fatal(err)
	}
	stop := start(p)
	checkCounts(p, 2, 0)
	p.Release(id)
	checkCounts(p, 2, 1)
	send := func(p *Peer) (creditReceived, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); p.drain(ctx) }()
		v := receive(t, wire)
		if string(singleValue(v.msg.AVP, avp.SessionID, 0)) != id || uintValue(v.msg.AVP, avp.CCRequestType, 0) != creditTerminate || uintValue(v.msg.AVP, avp.CCRequestNumber, 0) != 8 || uintValue(v.msg.AVP, avp.TerminationCause, 0) != 1 {
			t.Fatal("incorrect terminal request body")
		}
		return v, func() { cancel(); <-done }
	}
	first, finish := send(p)
	if first.msg.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal("fresh terminal request marked retransmitted")
	}
	// A second local release cannot launch a concurrent terminal exchange.
	p.Release(id)
	p.drain(context.Background())
	select {
	case <-wire:
		t.Fatal("duplicate terminal request outstanding")
	default:
	}
	finish() // The PCRF received it and its answer was lost.
	checkCounts(p, 2, 1)
	retry, finish := send(p)
	if retry.msg.Header.EndToEndID != first.msg.Header.EndToEndID || retry.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		finish()
		stop()
		t.Fatal("lost terminal answer changed the duplicate identity or omitted T")
	}
	answer := answerCredit(retry, cfg)
	singleAVP(answer.AVP, avp.CCRequestNumber, 0).Data = datatype.Unsigned32(6)
	if _, err := answer.WriteTo(retry.conn); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		_, busy := p.jobs[id]
		p.mu.Unlock()
		if !busy {
			break
		}
		time.Sleep(time.Millisecond)
	}
	finish()
	stop()
	if wrong, err := Open(cfg, path, 4<<20, 16, []byte("strong-test"), []session.Session{sibling, {ID: 1, APN: "ims", GxSessionID: id, State: session.StateActive}}); err == nil {
		wrong.Close()
		t.Fatal("serving PDN was allowed to reclaim a durable CCR-T")
	}
	p = open(sibling)
	checkCounts(p, 2, 1)
	stop = start(p)
	defer stop()
	second, finish := send(p)
	if first.msg.Header.EndToEndID != second.msg.Header.EndToEndID || second.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 {
		finish()
		t.Fatal("lost terminal answer changed the duplicate identity or omitted the retransmission flag after restart")
	}
	if second.msg.Header.HopByHopID == first.msg.Header.HopByHopID {
		t.Fatal("retry reused hop transaction")
	}
	if _, err := answerCredit(second, cfg).WriteTo(second.conn); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		_, held := p.bindings[id]
		p.mu.Unlock()
		if !held {
			break
		}
		time.Sleep(time.Millisecond)
	}
	finish()
	checkCounts(p, 1, 0)
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, held := p.bindings[id]; held || len(p.bindings) != 1 || p.bindings[keep].Number != 4 {
		t.Fatal("failed confirmation or changed unrelated policy")
	}
}

func TestUnpersistedOrdinaryTerminationNeverReachesAdmittedPeer(t *testing.T) {
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.1:3868"}
	path := filepath.Join(t.TempDir(), "policy")
	p, err := Open(cfg, path, 1<<20, 4, []byte("storage"), nil)
	if err != nil {
		t.Fatal(err)
	}
	const id = "pgw.test;01234567890123456789012345678901"
	if err := p.write(binding{ID: id, APN: "internet"}); err != nil {
		t.Fatal(err)
	}
	p.Release(id)
	p.conn = &watchdogTestConn{closed: make(chan struct{}), sent: func(*diam.Message) { t.Fatal("sent an unjournaled CCR-T") }}
	if err := p.journal.Close(); err != nil {
		t.Fatal(err)
	} // no writer can accept the reservation
	p.drain(context.Background())
	if _, ok := p.bindings[id]; !ok || p.bindings[id].Terminal != nil {
		t.Fatal("lost the unresolved close before publication")
	}
}

func TestOrdinaryTerminationRetainsLastPolicySnapshot(t *testing.T) {
	const id = "pgw.test;01234567890123456789012345678901"
	end := uint32(0) // all 32 bits are usable
	for _, number := range []uint32{0, 7} {
		b := binding{ID: id, APN: "internet", Number: number, Terminal: &end}
		if number > 0 {
			b.Receipts = []rarReceipt{{End: 31, Digest: make([]byte, 32), Expires: 500}}
		}
		raw, err := b.encode()
		if err != nil {
			t.Fatal(err)
		}
		got, advanced, err := readBinding(raw)
		if err != nil || !advanced || got.Terminal == nil || *got.Terminal != end || got.Number != b.Number || got.APN != b.APN || got.ID != b.ID || !reflect.DeepEqual(got.Receipts, b.Receipts) {
			t.Fatal("changed a closing policy binding", err)
		}
	}
}
