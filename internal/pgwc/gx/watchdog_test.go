package gx

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// Deliver the peer's answer synchronously inside the request write.
type watchdogTestConn struct {
	diam.Conn
	sent   func(*diam.Message)
	closed chan struct{}
	once   sync.Once
}

func (c *watchdogTestConn) CloseNotify() <-chan struct{} { return c.closed }
func (c *watchdogTestConn) Close()                       { c.once.Do(func() { close(c.closed) }) }
func (c *watchdogTestConn) Write(b []byte) (int, error) {
	m, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
	if err != nil {
		return 0, err
	}
	c.sent(m)
	return len(b), nil
}

func TestWatchdogTracksEachAnswerThroughImmediateAndDelayedTraffic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test"}
		remote := config.GxPeer{OriginHost: cfg.PeerHost, OriginRealm: cfg.PeerRealm}
		w := peerWatchdog{cfg: cfg, interval: func() time.Duration { return 10 * time.Second }}
		c := &watchdogTestConn{closed: make(chan struct{})}
		requests := make(chan *diam.Message, 4)
		var writes int
		pending := func() bool { w.mu.Lock(); defer w.mu.Unlock(); return w.outstanding != nil }
		c.sent = func(m *diam.Message) {
			writes++
			if writes == 1 {
				ans := m.Answer(diam.Success)
				addOrigin(ans, remote)
				w.activity(c, ans)
			}
			requests <- m
		}
		go w.run(t.Context(), c)
		synctest.Wait()
		time.Sleep(7 * time.Second)
		cca := diam.NewRequest(diam.CreditControl, application, nil).Answer(diam.Success)
		addOrigin(cca, remote)
		w.received(func(diam.Conn, *diam.Message) {})(c, cca)
		time.Sleep(9 * time.Second)
		synctest.Wait()
		if len(requests) != 0 {
			t.Fatal("active association was probed")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		first := <-requests
		if pending() {
			t.Fatal("lost DWA inside write")
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		second := <-requests
		if !pending() {
			t.Fatal("missing next outstanding probe")
		}

		stale := first.Answer(diam.Success)
		addOrigin(stale, remote)
		w.activity(c, stale)
		makeAnswer := func() *diam.Message {
			m := second.Answer(diam.Success)
			addOrigin(m, remote)
			return m
		}
		w.activity(&watchdogTestConn{}, makeAnswer())
		m := makeAnswer()
		m.Header.EndToEndID++
		w.activity(c, m)
		m = makeAnswer()
		m.Header.HopByHopID++
		w.activity(c, m)
		m = makeAnswer()
		m.Header.ApplicationID = application
		w.activity(c, m)
		m = makeAnswer()
		m.Header.CommandFlags |= diam.ErrorFlag
		w.activity(c, m)
		m = second.Answer(diam.TooBusy)
		addOrigin(m, remote)
		w.activity(c, m)
		m = second.Answer(diam.Success)
		addOrigin(m, cfg)
		w.activity(c, m)
		if !pending() {
			t.Fatal("unrelated or unsuccessful DWA satisfied probe")
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		select {
		case <-c.closed:
		default:
			t.Fatal("silent association survived the watchdog interval")
		}
		if len(requests) != 0 {
			t.Fatal("repeated a pending watchdog request on TCP")
		}
	})
}

func TestWatchdogStopsOnContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		w := peerWatchdog{interval: func() time.Duration { return time.Hour }}
		c := &watchdogTestConn{closed: make(chan struct{})}
		go func() { w.run(ctx, c); close(done) }()
		synctest.Wait()
		cancel()
		<-done
	})
}

type probeLog struct {
	mu     sync.Mutex
	probes []*diam.Message
}

func (l *probeLog) write(m *diam.Message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.probes = append(l.probes, m)
}

func (l *probeLog) snapshot() []*diam.Message {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*diam.Message(nil), l.probes...)
}

func TestWatchdogReopenRequiresThreeSpacedConfirmedProbes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test"}
		remote := config.GxPeer{OriginHost: cfg.PeerHost, OriginRealm: cfg.PeerRealm}
		tr := transport{cfg: cfg, pending: make(map[uint32]pending)}
		w := peerWatchdog{cfg: cfg, interval: func() time.Duration { return 10 * time.Second }}
		w.admit = func(c diam.Conn) {
			if !tr.publish(ctx, c) {
				t.Error("failed to admit proven active connection")
			}
		}
		var sent probeLog
		c := &watchdogTestConn{closed: make(chan struct{})}
		c.sent = sent.write
		done := make(chan struct{})
		go func() { w.run(ctx, c); close(done) }()
		synctest.Wait()
		response := func(m *diam.Message) *diam.Message { a := m.Answer(diam.Success); addOrigin(a, remote); return a }
		dispatched := 0
		rar := diam.NewRequest(diam.ReAuth, application, nil)
		addOrigin(rar, remote)
		app := w.received(func(diam.Conn, *diam.Message) { dispatched++ })
		dwr := diam.NewRequest(diam.DeviceWatchdog, 0, nil)
		addOrigin(dwr, remote)
		for i := 0; i < 3; i++ {
			if len(sent.snapshot()) != i+1 || tr.conn != nil {
				t.Fatalf("probe %d: writes %d, admitted %v", i+1, len(sent.snapshot()), tr.conn != nil)
			}
			if _, err := tr.exchange(ctx, diam.NewRequest(diam.CreditControl, application, nil)); err == nil {
				t.Fatal("provisional association routed CCR")
			}
			app(c, rar)
			w.activity(c, dwr) // a simultaneous peer watchdog must not extend the recovery deadline
			if dispatched != 0 {
				t.Fatal("provisional association dispatched incoming policy")
			}
			if i > 0 {
				w.activity(c, response(sent.snapshot()[i-1]))
			}
			w.activity(&watchdogTestConn{}, response(sent.snapshot()[i]))
			if tr.conn != nil {
				t.Fatal("unrelated answer admitted PCRF")
			}
			w.activity(c, response(sent.snapshot()[i]))
			if i < 2 {
				time.Sleep(9 * time.Second)
				synctest.Wait()
				if len(sent.snapshot()) != i+1 || tr.conn != nil {
					t.Fatal("early probe or traffic before interval boundary")
				}
				time.Sleep(time.Second)
				synctest.Wait()
			}
		}
		if tr.conn != c {
			t.Fatal("third DWA did not admit the capability-checked peer")
		}
		app(c, rar)
		if dispatched != 1 {
			t.Fatal("eligible application traffic remained blocked")
		}
		cancel()
		<-done
	})
}

func TestWatchdogReopenSilenceAndLateAnswers(t *testing.T) {
	for _, late := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var approved bool
			cfg := config.GxPeer{PeerHost: "pcrf.test", PeerRealm: "test"}
			w := peerWatchdog{cfg: cfg, interval: func() time.Duration { return time.Second }, admit: func(diam.Conn) { approved = true }}
			var sent probeLog
			c := &watchdogTestConn{closed: make(chan struct{}), sent: sent.write}
			done := make(chan struct{})
			go func() { w.run(ctx, c); close(done) }()
			synctest.Wait()
			if len(sent.snapshot()) != 1 {
				t.Fatal("no immediate reopening probe")
			}
			reply := func(m *diam.Message) {
				a := m.Answer(diam.Success)
				addOrigin(a, config.GxPeer{OriginHost: cfg.PeerHost, OriginRealm: cfg.PeerRealm})
				w.activity(c, a)
			}
			time.Sleep(time.Second)
			synctest.Wait()
			if len(sent.snapshot()) != 1 || approved {
				t.Fatal("retransmitted or admitted after first timeout")
			}
			if !late {
				time.Sleep(time.Second)
				<-done
				reply(sent.snapshot()[0])
				if approved || len(sent.snapshot()) != 1 {
					t.Fatal("silent or retired socket was admitted")
				}
				return
			}
			reply(sent.snapshot()[0])
			for i := 1; i <= 3; i++ {
				time.Sleep(time.Second)
				synctest.Wait()
				if len(sent.snapshot()) != i+1 || approved {
					t.Fatal("late DWA substituted for a healthy interval")
				}
				reply(sent.snapshot()[i])
			}
			if !approved {
				t.Fatal("peer did not recover after three new timely probes")
			}
			cancel()
			<-done
		})
	}
}

func TestCanceledReopenCannotPublishLateConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cfg := config.GxPeer{PeerHost: "pcrf.test", PeerRealm: "test"}
		tr := transport{cfg: cfg}
		w := peerWatchdog{cfg: cfg, interval: func() time.Duration { return time.Hour }, admit: func(c diam.Conn) { tr.publish(ctx, c) }}
		req := make(chan *diam.Message, 1)
		c := &watchdogTestConn{closed: make(chan struct{}), sent: func(m *diam.Message) { req <- m }}
		done := make(chan struct{})
		go func() { w.run(ctx, c); close(done) }()
		m := <-req
		cancel()
		<-done
		a := m.Answer(diam.Success)
		addOrigin(a, config.GxPeer{OriginHost: cfg.PeerHost, OriginRealm: cfg.PeerRealm})
		w.activity(c, a)
		if tr.publish(ctx, c) || tr.conn != nil || w.answers != 0 {
			t.Fatal("retired association published a late response")
		}
	})
}
