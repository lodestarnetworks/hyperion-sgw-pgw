package gx

import (
	"context"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// Association is the Diameter plumbing of this package for another 3GPP
// application, such as S6b (TS 29.273): one TCP association to one peer at
// a time, CER/CEA with the peer's identity and application checked, the
// RFC 3539 watchdog with its REOPEN admission, reconnection, and answers
// correlated by hop-by-hop and end-to-end identifier. cfg supplies only the
// Diameter identities and addresses; the Gx options in it are unused.
type Association struct {
	transport
	app uint32
}

// RequestHandler serves one request the peer sends. It runs on the
// association's read loop; it must answer quickly and do any slow work
// elsewhere.
type RequestHandler func(*Association, diam.Conn, *diam.Message)

// NewAssociation prepares an association for app. answers lists the command
// codes of answers to correlate; requests serves the peer's requests by
// command code. label names the peer in errors.
func NewAssociation(cfg config.GxPeer, app uint32, label string, answers []uint32, requests map[uint32]RequestHandler) *Association {
	a := &Association{transport: transport{cfg: cfg, pending: make(map[uint32]pending), label: label}, app: app}
	a.open = func(ctx context.Context, watchdog *peerWatchdog) (diam.Conn, error) {
		return dialPeer(ctx, cfg, app, watchdog, func(mux *sm.StateMachine) {
			for _, code := range answers {
				mux.HandleIdx(diam.CommandIndex{AppID: app, Code: code, Request: false}, watchdog.received(a.answer))
			}
			for code, handle := range requests {
				mux.HandleIdx(diam.CommandIndex{AppID: app, Code: code, Request: true}, watchdog.received(func(conn diam.Conn, m *diam.Message) {
					handle(a, conn, m)
				}))
			}
		})
	}
	return a
}

// Run keeps the association up until ctx ends.
func (a *Association) Run(ctx context.Context) { a.run(ctx) }

// Ready reports whether an association is open and admitted.
func (a *Association) Ready() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.conn != nil
}

// Exchange sends a request on the open association and returns its answer.
func (a *Association) Exchange(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	return a.exchange(ctx, m)
}

// Trusted reports whether a request came on the open association from the
// configured peer and was addressed to this node.
func (a *Association) Trusted(conn diam.Conn, m *diam.Message) bool {
	a.mu.Lock()
	open := a.conn == conn
	a.mu.Unlock()
	return open && sameIdentity(m.AVP, avp.OriginHost, a.cfg.PeerHost) && sameIdentity(m.AVP, avp.OriginRealm, a.cfg.PeerRealm) &&
		sameIdentity(m.AVP, avp.DestinationRealm, a.cfg.OriginRealm) &&
		(singleAVP(m.AVP, avp.DestinationHost, 0) == nil || sameIdentity(m.AVP, avp.DestinationHost, a.cfg.OriginHost)) &&
		uintValue(m.AVP, avp.AuthApplicationID, 0) == int64(a.app)
}

// NewRequest builds a request of the application with this node's origin and
// the peer as destination (RFC 6733 clause 6.1).
func (a *Association) NewRequest(code uint32) *diam.Message {
	m := diam.NewRequest(code, a.app, nil)
	addOrigin(m, a.cfg)
	return m
}

// Answer builds an answer with this node's origin.
func (a *Association) Answer(m *diam.Message, result uint32) *diam.Message {
	answer := m.Answer(result)
	addOrigin(answer, a.cfg)
	return answer
}

// Identity is the Diameter identity of this node and its peer.
func (a *Association) Identity() config.GxPeer { return a.cfg }
