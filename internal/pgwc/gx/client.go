// Package gx implements the EPC PCEF side of a private Gx association.
package gx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

const application uint32 = 16777238
const vendor uint32 = 10415

type RuleHandler func(context.Context, string, *diam.Message) uint32
type pending struct {
	conn   diam.Conn
	end    uint32
	answer chan *diam.Message
}
type transport struct {
	cfg     config.GxPeer
	mu      sync.Mutex
	conn    diam.Conn
	pending map[uint32]pending
	handler RuleHandler
	queue   func(string, *diam.Message) (uint32, func())
	rules   chan struct{}
	// observe sees every message from the configured PCRF on the watched
	// connection (Origin-State-Id); interval spaces watchdogs (tests shorten it).
	observe  func(*diam.Message)
	interval func() time.Duration

	// label names the peer in errors; empty is the PCRF. open dials another
	// Diameter application on the same plumbing (see Association); nil
	// dials Gx.
	label string
	open  func(context.Context, *peerWatchdog) (diam.Conn, error)
}

func (t *transport) peerLabel() string {
	if t.label == "" {
		return "gx: PCRF"
	}
	return t.label
}

// Diameter dispatches watchdogs, answers and credit requests on one TCP stream.
// A failed write can leave a partial Diameter frame, so retire the association.
type peerStream struct {
	net.Conn
	writeMu sync.Mutex
	timeout time.Duration
}

func (s *peerStream) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if err := s.Conn.SetWriteDeadline(time.Now().Add(s.timeout)); err != nil {
		s.Conn.Close()
		return 0, err
	}
	n, err := s.Conn.Write(b)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	if err != nil {
		s.Conn.Close()
	}
	return n, err
}

func (t *transport) run(ctx context.Context) {
	previouslyOpen := false
	for ctx.Err() == nil {
		interval := t.interval
		if interval == nil {
			interval = watchdogInterval
		}
		watchdog := &peerWatchdog{cfg: t.cfg, interval: interval, observe: t.observe}
		if previouslyOpen {
			watchdog.admit = func(conn diam.Conn) { t.publish(ctx, conn) }
		}
		dial := t.dial
		if t.open != nil {
			dial = t.open
		}
		conn, err := dial(ctx, watchdog)
		if err == nil {
			if !previouslyOpen {
				previouslyOpen = t.publish(ctx, conn)
			}
			watchdog.run(ctx, conn)
			t.mu.Lock()
			t.conn = nil
			t.mu.Unlock()
			conn.Close()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (t *transport) publish(ctx context.Context, conn diam.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-conn.(diam.CloseNotifier).CloseNotify():
		return false
	default:
		t.conn = conn
		return true
	}
}

func (t *transport) dial(ctx context.Context, watchdog *peerWatchdog) (diam.Conn, error) {
	return dialPeer(ctx, t.cfg, application, watchdog, func(mux *sm.StateMachine) {
		mux.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: false}, watchdog.received(t.answer))
		mux.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.ReAuth, Request: true}, watchdog.received(t.reauth))
	})
}

// dialPeer opens one Diameter association for the 3GPP application app:
// TCP from cfg.BindIP to cfg.PeerAddress, CER/CEA (RFC 6733 clause 5.3)
// advertising app, and a check that the peer is cfg's peer and supports app.
// handle registers the application's commands; peerWatchdog keeps the
// association alive (RFC 3539).
func dialPeer(ctx context.Context, cfg config.GxPeer, app uint32, watchdog *peerWatchdog, handle func(*sm.StateMachine)) (diam.Conn, error) {
	mux := sm.New(&sm.Settings{OriginHost: datatype.DiameterIdentity(cfg.OriginHost), OriginRealm: datatype.DiameterIdentity(cfg.OriginRealm),
		OnDWR: watchdog.activity, ProductName: "Hyperion PGW-C", HostIPAddresses: []datatype.Address{datatype.Address(net.ParseIP(cfg.BindIP).To4())}})
	handle(mux)
	mux.HandleIdx(diam.CommandIndex{Code: diam.DeviceWatchdog}, diam.HandlerFunc(watchdog.activity))
	cli := sm.Client{Handler: mux, MaxRetransmits: 2, RetransmitInterval: time.Second,
		SupportedVendorID: []*diam.AVP{diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(vendor))},
		VendorSpecificApplicationID: []*diam.AVP{diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor)), diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(app))}})}}
	dialer := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(cfg.BindIP)}}
	raw, err := dialer.DialContext(ctx, "tcp4", cfg.PeerAddress)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn, err := cli.NewConn(&peerStream{Conn: raw, timeout: 2 * time.Second}, cfg.PeerAddress)
	if err != nil {
		raw.Close()
		return nil, err
	}
	meta, ok := smpeer.FromContext(conn.Context())
	if !ok || !strings.EqualFold(string(meta.OriginHost), cfg.PeerHost) || !strings.EqualFold(string(meta.OriginRealm), cfg.PeerRealm) || !slices.Contains(meta.Applications, app) {
		conn.Close()
		return nil, errors.New("diameter: peer capabilities or identity do not match")
	}
	return conn, nil
}

func (t *transport) answer(conn diam.Conn, m *diam.Message) {
	t.mu.Lock()
	p, ok := t.pending[m.Header.HopByHopID]
	t.mu.Unlock()
	if ok && p.conn == conn && p.end == m.Header.EndToEndID {
		select {
		case p.answer <- m:
		default:
		}
	}
}

func (t *transport) exchange(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	t.mu.Lock()
	conn := t.conn
	if conn == nil {
		t.mu.Unlock()
		return nil, errors.New(t.peerLabel() + " unavailable")
	}
	if _, exists := t.pending[m.Header.HopByHopID]; exists {
		t.mu.Unlock()
		return nil, errors.New(t.peerLabel() + ": duplicate transaction identifier")
	}
	p := pending{conn: conn, end: m.Header.EndToEndID, answer: make(chan *diam.Message, 1)}
	t.pending[m.Header.HopByHopID] = p
	t.mu.Unlock()
	defer func() { t.mu.Lock(); delete(t.pending, m.Header.HopByHopID); t.mu.Unlock() }()
	if _, err := m.WriteTo(conn); err != nil {
		return nil, errors.New(t.peerLabel() + " write failed")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-conn.(diam.CloseNotifier).CloseNotify():
		return nil, errors.New(t.peerLabel() + " disconnected")
	case m := <-p.answer:
		if !sameIdentity(m.AVP, avp.OriginHost, t.cfg.PeerHost) || !sameIdentity(m.AVP, avp.OriginRealm, t.cfg.PeerRealm) {
			return nil, errors.New(t.peerLabel() + ": answer origin mismatch")
		}
		return m, nil
	}
}

func (t *transport) reauth(conn diam.Conn, m *diam.Message) {
	t.mu.Lock()
	trusted := t.conn == conn
	t.mu.Unlock()
	sid := string(singleValue(m.AVP, avp.SessionID, 0))
	result := uint32(diam.AuthorizationRejected)
	var released func()
	if trusted && sid != "" && sameIdentity(m.AVP, avp.OriginHost, t.cfg.PeerHost) && sameIdentity(m.AVP, avp.OriginRealm, t.cfg.PeerRealm) &&
		sameIdentity(m.AVP, avp.DestinationHost, t.cfg.OriginHost) && sameIdentity(m.AVP, avp.DestinationRealm, t.cfg.OriginRealm) &&
		uintValue(m.AVP, avp.AuthApplicationID, 0) == int64(application) && uintValue(m.AVP, avp.ReAuthRequestType, 0) == 0 {
		select {
		case t.rules <- struct{}{}:
			if t.cfg.AsyncRuleReports {
				result, released = t.queue(sid, m)
			} else {
				ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				result = t.handler(ctx, sid, m)
				cancel()
			}
			<-t.rules
		default:
			result = diam.TooBusy
		}
	}
	ans := m.Answer(result)
	ans.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sid))
	addOrigin(ans, t.cfg)
	ans.WriteTo(conn)
	if released != nil {
		released()
	}
}

func sameIdentity(v []*diam.AVP, code uint32, name string) bool {
	return strings.EqualFold(string(singleValue(v, code, 0)), name)
}
func addOrigin(m *diam.Message, c config.GxPeer) {
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(c.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.OriginRealm))
}
func isIMSI(s string) bool {
	if len(s) < 5 || len(s) > 15 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
func usablePrefix(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().IsGlobalUnicast() && p.Bits() == 64 && p == p.Masked()
}
