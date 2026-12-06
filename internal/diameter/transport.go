// Package diameter is the PGW-C's client side of an operator-private Diameter
// association: one TCP connection to one configured peer, capabilities
// exchange (RFC 6733 section 5.3), the RFC 3539 watchdog, request/answer
// correlation and dispatch of the peer's own requests.
//
// It is the Gx association's plumbing (internal/pgwc/gx client.go and
// watchdog.go, see deploy/release/gx-watchdog.txt) made independent of the
// application, so Gy (TS 32.299) reuses it. The behaviour is the same:
//   - the peer's Origin-Host and Origin-Realm in the CEA must be the
//     configured ones, and the CEA must list the application;
//   - one outstanding Device-Watchdog-Request at a time, a 10 s interval with
//     up to 2 s of jitter either way, traffic from the peer refreshes it, and
//     an unanswered probe closes the connection;
//   - after an established connection was lost, the replacement must answer
//     three watchdogs before it carries requests again (RFC 3539 section
//     3.4.1 and Appendix A);
//   - a failed write retires the connection, as it may leave a partial frame.
package diameter

import (
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/fiorix/go-diameter/v4/diam/sm/smpeer"
)

// Vendor3GPP is the 3GPP vendor identifier.
const Vendor3GPP uint32 = 10415

// Config identifies both ends of one association.
type Config struct {
	OriginHost, OriginRealm string
	PeerHost, PeerRealm     string
	// BindIP is the local address; PeerAddress the peer's IP and port.
	BindIP, PeerAddress string
	ProductName         string
	// ApplicationID is advertised in the CER and must be in the CEA.
	ApplicationID uint32
	// VendorSpecific advertises it as a 3GPP Vendor-Specific-Application-Id
	// (Gx); otherwise as a plain Auth-Application-Id (Gy: 4, RFC 4006).
	VendorSpecific bool
	// WatchdogInterval overrides the RFC 3539 timer, for tests.
	WatchdogInterval func() time.Duration
	// ReopenAnswers is the number of watchdog answers a replacement
	// connection must give before carrying requests; zero means three.
	ReopenAnswers int
}

// Handler serves one request the peer sent (such as RAR or ASR) and writes
// its answer on conn.
type Handler func(conn diam.Conn, m *diam.Message)

type pending struct {
	conn   diam.Conn
	end    uint32
	answer chan *diam.Message
}

// Transport keeps one association open while Run runs.
type Transport struct {
	cfg      Config
	handlers map[uint32]Handler

	mu      sync.Mutex
	conn    diam.Conn
	pending map[uint32]pending
	ready   chan struct{}
}

// New prepares a transport. handlers maps the command codes of requests the
// peer may send on the application to their handlers.
func New(cfg Config, handlers map[uint32]Handler) *Transport {
	if cfg.WatchdogInterval == nil {
		cfg.WatchdogInterval = defaultInterval
	}
	if cfg.ReopenAnswers <= 0 {
		cfg.ReopenAnswers = 3
	}
	return &Transport{cfg: cfg, handlers: handlers, pending: make(map[uint32]pending), ready: make(chan struct{})}
}

// Config returns the association's identities.
func (t *Transport) Config() Config { return t.cfg }

// peerStream serializes writes and closes the connection after a failed one.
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

// Run dials, supervises and redials the association until ctx ends.
func (t *Transport) Run(ctx context.Context) {
	previouslyOpen := false
	for ctx.Err() == nil {
		w := &watchdog{transport: t, interval: t.cfg.WatchdogInterval}
		if previouslyOpen {
			w.admit = func(conn diam.Conn) { t.publish(ctx, conn) }
		}
		conn, err := t.dial(ctx, w)
		if err == nil {
			if !previouslyOpen {
				previouslyOpen = t.publish(ctx, conn)
			}
			w.run(ctx, conn)
			t.mu.Lock()
			if t.conn == conn {
				t.conn = nil
				t.ready = make(chan struct{})
			}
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

func (t *Transport) publish(ctx context.Context, conn diam.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	select {
	case <-ctx.Done():
		return false
	case <-conn.(diam.CloseNotifier).CloseNotify():
		return false
	default:
		if t.conn == nil {
			close(t.ready)
		}
		t.conn = conn
		return true
	}
}

func (t *Transport) dial(ctx context.Context, w *watchdog) (diam.Conn, error) {
	cfg := t.cfg
	settings := &sm.Settings{OriginHost: datatype.DiameterIdentity(cfg.OriginHost), OriginRealm: datatype.DiameterIdentity(cfg.OriginRealm),
		OnDWR: w.activity, ProductName: datatype.UTF8String(cfg.ProductName)}
	if ip := net.ParseIP(cfg.BindIP); ip != nil {
		settings.HostIPAddresses = []datatype.Address{datatype.Address(ip.To4())}
	}
	mux := sm.New(settings)
	for code, handler := range t.handlers {
		mux.HandleIdx(diam.CommandIndex{AppID: cfg.ApplicationID, Code: code, Request: true}, w.received(diam.HandlerFunc(handler)))
	}
	// Gx and Gy send Credit-Control-Requests (RFC 4006 section 3.1).
	mux.HandleIdx(diam.CommandIndex{AppID: cfg.ApplicationID, Code: diam.CreditControl, Request: false}, w.received(t.answer))
	mux.HandleIdx(diam.CommandIndex{Code: diam.DeviceWatchdog}, diam.HandlerFunc(w.activity))
	client := sm.Client{Handler: mux, MaxRetransmits: 2, RetransmitInterval: time.Second,
		SupportedVendorID: []*diam.AVP{diam.NewAVP(avp.SupportedVendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP))}}
	if cfg.VendorSpecific {
		client.VendorSpecificApplicationID = []*diam.AVP{diam.NewAVP(avp.VendorSpecificApplicationID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor3GPP)), diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(cfg.ApplicationID))}})}
	} else {
		client.AuthApplicationID = []*diam.AVP{diam.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(cfg.ApplicationID))}
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	if ip := net.ParseIP(cfg.BindIP); ip != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: ip}
	}
	raw, err := dialer.DialContext(ctx, "tcp", cfg.PeerAddress)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	conn, err := client.NewConn(&peerStream{Conn: raw, timeout: 2 * time.Second}, cfg.PeerAddress)
	if err != nil {
		raw.Close()
		return nil, err
	}
	meta, ok := smpeer.FromContext(conn.Context())
	if !ok || !strings.EqualFold(string(meta.OriginHost), cfg.PeerHost) || !strings.EqualFold(string(meta.OriginRealm), cfg.PeerRealm) ||
		!slices.Contains(meta.Applications, cfg.ApplicationID) {
		conn.Close()
		return nil, errors.New("diameter: peer capabilities or identity do not match")
	}
	return conn, nil
}

func (t *Transport) answer(conn diam.Conn, m *diam.Message) {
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

// Ready reports whether the association carries requests.
func (t *Transport) Ready() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn != nil
}

// WaitReady waits for an admitted association within the caller's deadline.
// It also covers the CER/CEA handshake on startup.
func (t *Transport) WaitReady(ctx context.Context) error {
	t.mu.Lock()
	ready := t.ready
	t.mu.Unlock()
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Trusted reports whether conn is the published association, so that a
// handler serves only requests from the configured, admitted peer.
func (t *Transport) Trusted(conn diam.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.conn != nil && t.conn == conn
}

// ErrUnavailable means no association is admitted to carry requests.
var ErrUnavailable = errors.New("diameter: peer unavailable")

// Exchange sends a request and waits for its correlated answer from the
// configured peer, until ctx ends or the connection closes.
func (t *Transport) Exchange(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	t.mu.Lock()
	conn := t.conn
	if conn == nil {
		t.mu.Unlock()
		return nil, ErrUnavailable
	}
	if _, exists := t.pending[m.Header.HopByHopID]; exists {
		t.mu.Unlock()
		return nil, errors.New("diameter: duplicate transaction identifier")
	}
	p := pending{conn: conn, end: m.Header.EndToEndID, answer: make(chan *diam.Message, 1)}
	t.pending[m.Header.HopByHopID] = p
	t.mu.Unlock()
	defer func() { t.mu.Lock(); delete(t.pending, m.Header.HopByHopID); t.mu.Unlock() }()
	if _, err := m.WriteTo(conn); err != nil {
		return nil, errors.New("diameter: peer write failed")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-conn.(diam.CloseNotifier).CloseNotify():
		return nil, errors.New("diameter: peer disconnected")
	case answer := <-p.answer:
		if !SameIdentity(answer.AVP, avp.OriginHost, t.cfg.PeerHost) || !SameIdentity(answer.AVP, avp.OriginRealm, t.cfg.PeerRealm) {
			return nil, errors.New("diameter: answer origin mismatch")
		}
		return answer, nil
	}
}

// FromPeer reports whether a request names the configured peer as its
// origin and this node as its destination.
func (t *Transport) FromPeer(m *diam.Message) bool {
	return SameIdentity(m.AVP, avp.OriginHost, t.cfg.PeerHost) && SameIdentity(m.AVP, avp.OriginRealm, t.cfg.PeerRealm) &&
		SameIdentity(m.AVP, avp.DestinationHost, t.cfg.OriginHost) && SameIdentity(m.AVP, avp.DestinationRealm, t.cfg.OriginRealm)
}

// AddOrigin appends this node's Origin-Host and Origin-Realm.
func (t *Transport) AddOrigin(m *diam.Message) {
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(t.cfg.OriginHost))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(t.cfg.OriginRealm))
}

// SameIdentity compares a single base AVP with a Diameter identity, ignoring case.
func SameIdentity(v []*diam.AVP, code uint32, name string) bool {
	return strings.EqualFold(string(SingleValue(v, code, 0)), name)
}

// SingleAVP returns the only AVP with code and vendor, or nil when there is
// none or more than one.
func SingleAVP(v []*diam.AVP, code, vendor uint32) *diam.AVP {
	var found *diam.AVP
	for _, a := range v {
		if a.Code == code && a.VendorID == vendor {
			if found != nil {
				return nil
			}
			found = a
		}
	}
	return found
}

// SingleValue returns the serialized value of SingleAVP.
func SingleValue(v []*diam.AVP, code, vendor uint32) []byte {
	if a := SingleAVP(v, code, vendor); a != nil && a.Data != nil {
		return a.Data.Serialize()
	}
	return nil
}

// Unsigned returns a single Unsigned32 or Enumerated value, or -1.
func Unsigned(v []*diam.AVP, code, vendor uint32) int64 {
	b := SingleValue(v, code, vendor)
	if len(b) != 4 {
		return -1
	}
	return int64(uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]))
}

// Unsigned64 returns a single Unsigned64 value.
func Unsigned64(v []*diam.AVP, code, vendor uint32) (uint64, bool) {
	b := SingleValue(v, code, vendor)
	if len(b) != 8 {
		return 0, false
	}
	var out uint64
	for _, octet := range b {
		out = out<<8 | uint64(octet)
	}
	return out, true
}

// Grouped returns the children of a single grouped AVP.
func Grouped(v []*diam.AVP, code, vendor uint32) []*diam.AVP {
	if a := SingleAVP(v, code, vendor); a != nil {
		if g, ok := a.Data.(*diam.GroupedAVP); ok {
			return g.AVP
		}
	}
	return nil
}

// All returns every AVP with code and vendor.
func All(v []*diam.AVP, code, vendor uint32) []*diam.AVP {
	var out []*diam.AVP
	for _, a := range v {
		if a.Code == code && a.VendorID == vendor {
			out = append(out, a)
		}
	}
	return out
}

// Result returns the single base Result-Code or Experimental-Result of an
// answer (RFC 6733 section 7.1): the code and its vendor, zero for base.
func Result(m *diam.Message) (code, vendor int64, err error) {
	return ResultOf(m.AVP)
}

// ResultOf reads a Result-Code or Experimental-Result among v.
func ResultOf(v []*diam.AVP) (code, vendor int64, err error) {
	count := 0
	for _, a := range v {
		if a.VendorID == 0 && (a.Code == avp.ResultCode || a.Code == avp.ExperimentalResult) {
			count++
		}
	}
	if count == 1 {
		if rc := Unsigned(v, avp.ResultCode, 0); rc >= 0 {
			return rc, 0, nil
		}
		if group := Grouped(v, avp.ExperimentalResult, 0); group != nil {
			issuer := Unsigned(group, avp.VendorID, 0)
			rc := Unsigned(group, avp.ExperimentalResultCode, 0)
			if issuer > 0 && rc >= 0 {
				return rc, issuer, nil
			}
		}
	}
	return 0, 0, errors.New("diameter: invalid result")
}
