// Package gxtest is a fake PCRF for Gx tests (3GPP TS 29.212). It answers
// capabilities exchange and watchdogs, keeps the Gx sessions it authorised,
// answers Credit-Control requests through a programmable responder, sends
// Re-Auth requests and can restart with a new Origin-State-Id. It is a test
// fixture: no production binary imports it.
package gxtest

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
)

const (
	// Application is the Gx application identifier (TS 29.212 clause 5.1).
	Application uint32 = 16777238
	// Vendor is the 3GPP vendor identifier.
	Vendor uint32 = 10415

	CreditInitial   uint32 = 1
	CreditUpdate    uint32 = 2
	CreditTerminate uint32 = 3
)

// Request is one Credit-Control-Request the PCRF received.
type Request struct {
	Conn      diam.Conn
	Msg       *diam.Message
	SessionID string
	Type      uint32
	Number    uint32
	Known     bool // the PCRF holds this Gx session (it authorised it since its last restart)
}

// Responder builds the answer to a CCR. Returning nil sends no answer, which
// the PCEF sees as a timeout.
type Responder func(*PCRF, Request) *diam.Message

// Config names both ends of the Gx association.
type Config struct {
	Host, Realm         string // the PCRF's Diameter identity
	PeerHost, PeerRealm string // the PCEF (PGW-C) identity, used as RAR destination
	OriginState         uint32 // Origin-State-Id in DWA, CCA and RAR; 0 omits it
	// WatchdogWithoutOriginState answers DWR without Origin-State-Id, as a
	// go-diameter v4.3.0 server does: its DWA handler adds the AVP to the
	// request instead of the answer.
	WatchdogWithoutOriginState bool
}

// PCRF is a running fake PCRF.
type PCRF struct {
	cfg  Config
	addr string

	mu        sync.Mutex
	listener  net.Listener
	conns     []net.Conn
	diamConn  diam.Conn
	sessions  map[string]bool
	requests  []Request
	notify    chan struct{}
	raas      map[uint32]chan *diam.Message
	responder Responder
	closed    bool
}

// Start listens on a loopback port. Stop it with Close.
func Start(cfg Config) (*PCRF, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	p := &PCRF{cfg: cfg, addr: l.Addr().String(), sessions: make(map[string]bool), notify: make(chan struct{}), raas: make(map[uint32]chan *diam.Message), responder: DefaultResponder}
	p.serve(l)
	return p, nil
}

// Addr is the PCRF's listening address, host:port.
func (p *PCRF) Addr() string { return p.addr }

// SetResponder replaces the CCR responder. nil restores DefaultResponder.
func (p *PCRF) SetResponder(r Responder) {
	if r == nil {
		r = DefaultResponder
	}
	p.mu.Lock()
	p.responder = r
	p.mu.Unlock()
}

type trackingListener struct {
	net.Listener
	p *PCRF
}

func (l trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.p.mu.Lock()
		l.p.conns = append(l.p.conns, c)
		l.p.mu.Unlock()
	}
	return c, err
}

func (p *PCRF) serve(l net.Listener) {
	settings := &sm.Settings{OriginHost: datatype.DiameterIdentity(p.cfg.Host), OriginRealm: datatype.DiameterIdentity(p.cfg.Realm), VendorID: datatype.Unsigned32(Vendor), ProductName: "gxtest PCRF"}
	if p.cfg.OriginState != 0 {
		settings.OriginStateID = datatype.Unsigned32(p.cfg.OriginState)
	}
	mux := sm.New(settings)
	mux.HandleIdx(diam.CommandIndex{AppID: Application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(p.credit))
	mux.HandleIdx(diam.CommandIndex{AppID: Application, Code: diam.ReAuth, Request: false}, diam.HandlerFunc(p.reauthAnswer))
	p.mu.Lock()
	p.listener = l
	p.mu.Unlock()
	go diam.Serve(trackingListener{l, p}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		if m.Header.CommandCode == diam.DeviceWatchdog && m.Header.CommandFlags&diam.RequestFlag != 0 && !p.cfg.WatchdogWithoutOriginState {
			p.watchdog(c, m)
			return
		}
		mux.ServeDIAM(c, m)
	}))
}

// watchdog answers DWR as RFC 6733 clause 5.5.2 describes, with the
// PCRF's Origin-State-Id when it has one.
func (p *PCRF) watchdog(c diam.Conn, m *diam.Message) {
	a := m.Answer(diam.Success)
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Host))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Realm))
	p.mu.Lock()
	state := p.cfg.OriginState
	p.mu.Unlock()
	if state != 0 {
		a.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(state))
	}
	a.WriteTo(c)
}

func (p *PCRF) credit(c diam.Conn, m *diam.Message) {
	r := Request{Conn: c, Msg: m, SessionID: string(value(m.AVP, avp.SessionID, 0)), Type: uint32(number(m.AVP, avp.CCRequestType, 0)), Number: uint32(number(m.AVP, avp.CCRequestNumber, 0))}
	p.mu.Lock()
	p.diamConn = c
	r.Known = p.sessions[r.SessionID]
	responder := p.responder
	p.mu.Unlock()
	answer := responder(p, r)
	p.mu.Lock()
	if answer != nil && Result(answer) == diam.Success {
		switch r.Type {
		case CreditInitial:
			p.sessions[r.SessionID] = true
		case CreditTerminate:
			delete(p.sessions, r.SessionID)
		}
	}
	p.requests = append(p.requests, r)
	close(p.notify)
	p.notify = make(chan struct{})
	p.mu.Unlock()
	if answer != nil {
		answer.WriteTo(c)
	}
}

func (p *PCRF) reauthAnswer(_ diam.Conn, m *diam.Message) {
	p.mu.Lock()
	ch := p.raas[m.Header.HopByHopID]
	p.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

// DefaultResponder authorises every CCR-I with the default-bearer QoS and
// APN-AMBR the PCEF requested, acknowledges CCR-U and CCR-T for known
// sessions, and answers DIAMETER_UNKNOWN_SESSION_ID (5002) for sessions it
// does not hold, as a restarted PCRF does (TS 23.007 clause 24.1.0).
func DefaultResponder(p *PCRF, r Request) *diam.Message {
	if r.Type != CreditInitial && !r.Known {
		return p.Answer(r, diam.UnknownSessionID)
	}
	a := p.Answer(r, diam.Success)
	if r.Type == CreditInitial {
		CopyGrant(a, r.Msg)
	}
	return a
}

// CopyGrant echoes the requested Default-EPS-Bearer-QoS (1049) and the
// APN-AMBR in QoS-Information (1016) into answer a.
func CopyGrant(a, request *diam.Message) {
	for _, code := range []uint32{1049, avp.QoSInformation} {
		if found := single(request.AVP, code, Vendor); found != nil {
			a.AddAVP(found)
		}
	}
}

// Answer builds a CCA for r with a base Result-Code.
func (p *PCRF) Answer(r Request, result uint32) *diam.Message {
	a := r.Msg.Answer(result)
	p.header(a, r)
	return a
}

// ExperimentalAnswer builds a CCA for r with a 3GPP Experimental-Result-Code.
func (p *PCRF) ExperimentalAnswer(r Request, code uint32) *diam.Message {
	a := r.Msg.Answer(0) // no Result-Code: RFC 6733 clause 7.1 allows one result AVP
	a.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(Vendor)),
		diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(code)),
	}})
	p.header(a, r)
	return a
}

func (p *PCRF) header(a *diam.Message, r Request) {
	a.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(r.SessionID))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Host))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Realm))
	a.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(Application))
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(r.Type))
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(r.Number))
	p.mu.Lock()
	state := p.cfg.OriginState
	p.mu.Unlock()
	if state != 0 {
		a.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(state))
	}
}

// Requests returns the CCRs received so far.
func (p *PCRF) Requests() []Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.requests)
}

// Wait returns the first CCR at or after index from that satisfies match.
func (p *PCRF) Wait(ctx context.Context, from int, match func(Request) bool) (Request, int, error) {
	for {
		p.mu.Lock()
		for i := from; i < len(p.requests); i++ {
			if match == nil || match(p.requests[i]) {
				r := p.requests[i]
				p.mu.Unlock()
				return r, i, nil
			}
		}
		from = max(from, len(p.requests))
		notify := p.notify
		p.mu.Unlock()
		select {
		case <-ctx.Done():
			return Request{}, from, ctx.Err()
		case <-notify:
		}
	}
}

// Known reports whether the PCRF holds Gx session id.
func (p *PCRF) Known(id string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sessions[id]
}

// SendRAR sends a Re-Auth-Request for Gx session id with the given policy
// AVPs on the latest PCEF connection and returns the RAA.
func (p *PCRF) SendRAR(ctx context.Context, id string, avps ...*diam.AVP) (*diam.Message, error) {
	p.mu.Lock()
	c := p.diamConn
	state := p.cfg.OriginState
	p.mu.Unlock()
	if c == nil {
		return nil, errors.New("gxtest: no PCEF connection")
	}
	m := diam.NewRequest(diam.ReAuth, Application, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Host))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.Realm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.PeerRealm))
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.PeerHost))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(Application))
	m.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
	if state != 0 {
		m.NewAVP(avp.OriginStateID, avp.Mbit, 0, datatype.Unsigned32(state))
	}
	for _, a := range avps {
		m.AddAVP(a)
	}
	ch := make(chan *diam.Message, 1)
	p.mu.Lock()
	p.raas[m.Header.HopByHopID] = ch
	p.mu.Unlock()
	defer func() { p.mu.Lock(); delete(p.raas, m.Header.HopByHopID); p.mu.Unlock() }()
	if _, err := m.WriteTo(c); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case a := <-ch:
		return a, nil
	}
}

// Restart drops every connection and Gx session, as a PCRF that lost its
// state, and listens again on the same address with a new Origin-State-Id.
func (p *PCRF) Restart(originState uint32) error { return p.relisten(originState, false) }

// Failover drops every connection but keeps the Gx sessions, as the other
// host of a PCRF pair sharing one database takes over, and listens again
// with that host's Origin-State-Id.
func (p *PCRF) Failover(originState uint32) error { return p.relisten(originState, true) }

func (p *PCRF) relisten(originState uint32, keepSessions bool) error {
	p.mu.Lock()
	l, conns := p.listener, p.conns
	p.conns, p.diamConn = nil, nil
	if !keepSessions {
		p.sessions = make(map[string]bool)
	}
	p.cfg.OriginState = originState
	p.mu.Unlock()
	l.Close()
	for _, c := range conns {
		c.Close()
	}
	var err error
	for range 50 {
		var next net.Listener
		if next, err = net.Listen("tcp4", p.addr); err == nil {
			p.serve(next)
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return err
}

// Disconnect drops the PCEF connections but keeps state, as a PCRF pair
// failover or a network fault does.
func (p *PCRF) Disconnect() {
	p.mu.Lock()
	conns := p.conns
	p.conns, p.diamConn = nil, nil
	p.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

// Close stops the PCRF.
func (p *PCRF) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	l, conns := p.listener, p.conns
	p.mu.Unlock()
	l.Close()
	for _, c := range conns {
		c.Close()
	}
}

// Result returns the base Result-Code of answer m, or the 3GPP
// Experimental-Result-Code when that is present instead.
func Result(m *diam.Message) uint32 {
	if v := number(m.AVP, avp.ResultCode, 0); v >= 0 {
		return uint32(v)
	}
	if g := single(m.AVP, avp.ExperimentalResult, 0); g != nil {
		if grouped, ok := g.Data.(*diam.GroupedAVP); ok {
			return uint32(max(number(grouped.AVP, avp.ExperimentalResultCode, 0), 0))
		}
	}
	return 0
}

// Value returns the single AVP code/vendor in list as bytes.
func Value(list []*diam.AVP, code, vendor uint32) []byte { return value(list, code, vendor) }

// Number returns the single four-octet AVP code/vendor in list, or -1.
func Number(list []*diam.AVP, code, vendor uint32) int64 { return number(list, code, vendor) }

// All returns every AVP code/vendor at the top of list.
func All(list []*diam.AVP, code, vendor uint32) []*diam.AVP {
	var out []*diam.AVP
	for _, a := range list {
		if a.Code == code && a.VendorID == vendor {
			out = append(out, a)
		}
	}
	return out
}

// Single returns the only AVP code/vendor at the top of list, or nil.
func Single(list []*diam.AVP, code, vendor uint32) *diam.AVP { return single(list, code, vendor) }

// Children returns the members of the single grouped AVP code/vendor.
func Children(list []*diam.AVP, code, vendor uint32) []*diam.AVP {
	if a := single(list, code, vendor); a != nil {
		if g, ok := a.Data.(*diam.GroupedAVP); ok {
			return g.AVP
		}
	}
	return nil
}

// Policy builds a 3GPP vendor AVP with the V and M flags.
func Policy(code uint32, v datatype.Type) *diam.AVP {
	return diam.NewAVP(code, avp.Vbit|avp.Mbit, Vendor, v)
}

// Group builds a grouped 3GPP vendor AVP with the V and M flags.
func Group(code uint32, members ...*diam.AVP) *diam.AVP {
	return Policy(code, &diam.GroupedAVP{AVP: members})
}

func single(list []*diam.AVP, code, vendor uint32) *diam.AVP {
	var found *diam.AVP
	for _, a := range list {
		if a.Code == code && a.VendorID == vendor {
			if found != nil {
				return nil
			}
			found = a
		}
	}
	return found
}

func value(list []*diam.AVP, code, vendor uint32) []byte {
	if a := single(list, code, vendor); a != nil && a.Data != nil {
		return a.Data.Serialize()
	}
	return nil
}

func number(list []*diam.AVP, code, vendor uint32) int64 {
	b := value(list, code, vendor)
	if len(b) != 4 {
		return -1
	}
	return int64(binary.BigEndian.Uint32(b))
}
