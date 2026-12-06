package diameter

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
)

const creditControlApp = 4 // RFC 4006

type fakePeer struct {
	listener net.Listener
	mu       sync.Mutex
	conns    []diam.Conn
	ccrs     atomic.Int32
	dwrs     atomic.Int32
}

func startPeer(t *testing.T, host string) *fakePeer {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	peer := &fakePeer{listener: l}
	server := sm.New(&sm.Settings{OriginHost: datatype.DiameterIdentity(host), OriginRealm: "test", ProductName: "fake OCS",
		OnDWR: func(diam.Conn, *diam.Message) { peer.dwrs.Add(1) }})
	server.HandleIdx(diam.CommandIndex{AppID: creditControlApp, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		peer.ccrs.Add(1)
		peer.mu.Lock()
		peer.conns = append(peer.conns, c)
		peer.mu.Unlock()
		answer := m.Answer(diam.Success)
		answer.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(string(SingleValue(m.AVP, avp.SessionID, 0))))
		answer.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(host))
		answer.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		answer.WriteTo(c)
	}))
	go diam.Serve(l, server)
	return peer
}

func (p *fakePeer) dropAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.Close()
	}
	p.conns = nil
}

func testConfig(peer *fakePeer, peerHost string) Config {
	return Config{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: peerHost, PeerRealm: "test",
		BindIP: "127.0.0.1", PeerAddress: peer.listener.Addr().String(), ProductName: "test PGW-C",
		ApplicationID: creditControlApp, WatchdogInterval: func() time.Duration { return 50 * time.Millisecond }}
}

func ccr(t *Transport) *diam.Message {
	m := diam.NewRequest(diam.CreditControl, creditControlApp, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw.test;1"))
	t.AddOrigin(m)
	return m
}

func waitReady(t *testing.T, transport *Transport, want bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for transport.Ready() != want {
		if time.Now().After(deadline) {
			t.Fatalf("ready never became %v", want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// RFC 6733 section 5.3 and RFC 4006: the CEA must come from the configured
// peer and list the Credit-Control application.
func TestTransportExchangesCreditControlWithTheConfiguredPeer(t *testing.T) {
	peer := startPeer(t, "ocs.test")
	transport := New(testConfig(peer, "ocs.test"), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { transport.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitReady(t, transport, true)
	answer, err := transport.Exchange(ctx, ccr(transport))
	if err != nil {
		t.Fatal(err)
	}
	if code, vendor, err := Result(answer); err != nil || code != diam.Success || vendor != 0 {
		t.Fatalf("result %d/%d %v", code, vendor, err)
	}
	// Watchdog probes flow on the idle association.
	deadline := time.Now().Add(2 * time.Second)
	for peer.dwrs.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if peer.dwrs.Load() < 2 {
		t.Fatalf("watchdog requests = %d", peer.dwrs.Load())
	}
}

func TestTransportRefusesAnotherPeerIdentity(t *testing.T) {
	peer := startPeer(t, "impostor.test")
	transport := New(testConfig(peer, "ocs.test"), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { transport.Run(ctx); close(done) }()
	time.Sleep(300 * time.Millisecond)
	if transport.Ready() {
		t.Fatal("published an association with the wrong peer")
	}
	if _, err := transport.Exchange(ctx, ccr(transport)); err != ErrUnavailable {
		t.Fatalf("exchange without a peer: %v", err)
	}
	cancel()
	<-done
}

// RFC 3539 section 3.4.1: a replacement connection proves itself with
// three watchdog answers before it carries requests again.
func TestTransportReopensOnlyAfterThreeWatchdogAnswers(t *testing.T) {
	peer := startPeer(t, "ocs.test")
	cfg := testConfig(peer, "ocs.test")
	cfg.WatchdogInterval = func() time.Duration { return 100 * time.Millisecond }
	transport := New(cfg, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { transport.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitReady(t, transport, true)
	if _, err := transport.Exchange(ctx, ccr(transport)); err != nil {
		t.Fatal(err)
	}
	peer.dropAll()
	waitReady(t, transport, false)
	before := peer.dwrs.Load()
	waitReady(t, transport, true)
	if got := peer.dwrs.Load() - before; got < 3 {
		t.Fatalf("reopened after %d watchdog answers", got)
	}
	if _, err := transport.Exchange(ctx, ccr(transport)); err != nil {
		t.Fatal(err)
	}
}

// The peer's own requests (RAR, ASR) reach their handler, which can tell
// the admitted association from any other connection.
func TestTransportDispatchesPeerRequests(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	serverConns := make(chan diam.Conn, 1)
	server := sm.New(&sm.Settings{OriginHost: "ocs.test", OriginRealm: "test", ProductName: "fake OCS"})
	server.HandleIdx(diam.CommandIndex{AppID: creditControlApp, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		answer := m.Answer(diam.Success)
		answer.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
		answer.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		answer.WriteTo(c)
		serverConns <- c
	}))
	raa := make(chan *diam.Message, 1)
	server.HandleIdx(diam.CommandIndex{AppID: creditControlApp, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) {
		raa <- m
	}))
	go diam.Serve(l, server)
	trusted := make(chan bool, 1)
	var transport *Transport
	transport = New(Config{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "ocs.test", PeerRealm: "test", BindIP: "127.0.0.1",
		PeerAddress: l.Addr().String(), ApplicationID: creditControlApp}, map[uint32]Handler{
		diam.ReAuth: func(conn diam.Conn, m *diam.Message) {
			trusted <- transport.Trusted(conn) && transport.FromPeer(m)
			answer := m.Answer(diam.LimitedSuccess)
			transport.AddOrigin(answer)
			answer.WriteTo(conn)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { transport.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	waitReady(t, transport, true)
	if _, err := transport.Exchange(ctx, ccr(transport)); err != nil {
		t.Fatal(err)
	}
	conn := <-serverConns
	rar := diam.NewRequest(diam.ReAuth, creditControlApp, nil)
	rar.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw.test;1"))
	rar.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("ocs.test"))
	rar.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	rar.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity("pgw.test"))
	rar.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	if _, err := rar.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-trusted:
		if !ok {
			t.Fatal("the admitted peer's request was not trusted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the RAR handler did not run")
	}
	select {
	case m := <-raa:
		if code, _, _ := Result(m); code != diam.LimitedSuccess {
			t.Fatalf("RAA result %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no RAA")
	}
}
