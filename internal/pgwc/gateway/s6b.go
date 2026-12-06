package gateway

import (
	"context"
	"errors"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// S6b (TS 29.273 clause 9): for every PDN connection over S2a or S2b, and
// optionally over S5, the PGW registers itself with the 3GPP AAA server for
// the UE's APN, so the HSS keeps the PGW identity the other access needs for
// a handover (TS 23.402 clauses 7.2.4 and 16.2.1). The AAA server may also
// refuse the PDN connection, re-authorize it, or abort it.

// AccessAuthorizer is the S6b client.
type AccessAuthorizer interface {
	// Authorize registers this PGW for a PDN connection with an AA-Request
	// and returns the S6b Diameter session. ErrAccessDenied is the AAA
	// server's refusal; any other error means it could not be asked.
	Authorize(context.Context, AccessAuthorization) (string, error)
	// Terminate ends an S6b session with a Session-Termination-Request
	// once its PDN connection is released. It never waits for the server.
	Terminate(sessionID string, cause AccessTerminationCause)
}

// AccessTerminationCause follows TS 29.273 table 9.1.2.3.1/1 and RFC 6733.
type AccessTerminationCause uint32

const (
	AccessLogout         AccessTerminationCause = 1
	AccessAdministrative AccessTerminationCause = 4
	AccessUserMoved      AccessTerminationCause = 7
)

// AccessAuthorization lives for one AA-Request only. The IMSI goes to the
// configured AAA server. Only the private encrypted S6b binding journal
// retains its NAI for reauthorization and teardown after a restart.
type AccessAuthorization struct {
	// ExistingSession requests a new authorization on the retained PDN binding.
	ExistingSession string
	IMSI            string
	APN             string
	Access          session.Access
	// PGW is this PGW's GTP-C address, its identity for the APN.
	PGW netip.Addr
}

// ErrAccessDenied is the 3GPP AAA server's refusal of a PDN connection.
var ErrAccessDenied = errors.New("pgwc: 3GPP AAA server refused the PDN connection")

// registerAccess runs S6b authorization for a new PDN connection, or for one
// handed over to WLAN without an S6b session. For S2a and S2b the AAA server
// decides: a refusal gets cause #93 and an unreachable server #72. For S5 the
// registration is advisory (S6b is optional there, TS 29.273 clause 9.1.2):
// a failure leaves the PDN connection without an S6b session.
func (g *Gateway) registerAccess(parent context.Context, peer netip.AddrPort, parsed createRequest, existing string) (sessionID string, cause uint8, ok bool) {
	authorizer := g.config.AccessAuthorizer
	if authorizer == nil || !parsed.access.NonThreeGPP() && !g.config.S6bThreeGPPAccess {
		return "", 0, true
	}
	ctx, cancel := g.operationContext(parent)
	id, err := authorizer.Authorize(ctx, AccessAuthorization{ExistingSession: existing, IMSI: parsed.imsi, APN: parsed.apn, Access: parsed.access, PGW: g.config.S5Advertise})
	cancel()
	if err == nil && id != "" && (existing == "" || existing == id) {
		g.counters.s6bRegistrations.Add(1)
		return id, 0, true
	}
	denied := errors.Is(err, ErrAccessDenied)
	if denied {
		g.counters.s6bRefusals.Add(1)
	} else {
		g.counters.s6bFailures.Add(1)
	}
	if !parsed.access.NonThreeGPP() {
		g.emit(Event{Severity: "warning", Procedure: "s6b", Peer: peer, Message: "S6b registration failed; the E-UTRAN PDN connection continues without it"})
		return "", 0, true
	}
	if denied {
		return "", gtpv2.CauseAPNAccessDenied, false
	}
	return "", gtpv2.CauseSystemFailure, false
}

// KnownAAASession reports whether an S6b session belongs to a PDN
// connection this PGW serves.
func (g *Gateway) KnownAAASession(sessionID string) bool {
	_, ok := g.store.FindByAAASessionID(sessionID)
	return ok
}

// ReleaseAAASession releases the PDN connection of an S6b session for the
// AAA server: its Abort-Session-Request (TS 29.273 clause 9.1.2.4), or a
// refused re-authorization (clause 9.1.2.5). The access peer gets a Delete
// Bearer Request for the default bearer, which releases the whole PDN
// connection there; the PDN connection is then withdrawn here as after a
// peer restart, which ends its Gx and S6b sessions and frees its address.
func (g *Gateway) ReleaseAAASession(ctx context.Context, sessionID string) {
	s, ok := g.store.FindByAAASessionID(sessionID)
	if !ok {
		return
	}
	defer g.policyReleases.Lock(s.ID)()
	defer g.bearerProcedures.Lock(s.ID)()
	hold := g.holdState(s)
	defer hold.unlock()
	s, ok = hold.refreshActive()
	if !ok || s.AAASessionID != sessionID {
		return
	}
	hold.unlock()
	if err := g.releaseLinkedBearer(ctx, s); err != nil {
		// The AAA server decides; the access peer learns of the release from
		// its next request (#64) or from path management.
		g.emit(Event{Severity: "warning", Procedure: "s6b", Peer: bearerPeer(s), Subscriber: s.SubscriberKey, Message: "access peer did not confirm the release the AAA server asked for: " + err.Error()})
	}
	hold.relock()
	current, ok := hold.refresh()
	if !ok || current.AAASessionID != sessionID || current.State == session.StateDeleting {
		return
	}
	if _, err := g.store.Update(current.ID, current.Revision, func(n *session.Session) error { n.State = session.StateDeleting; return nil }); err != nil {
		g.emit(Event{Severity: "error", Procedure: "s6b", Subscriber: current.SubscriberKey, Message: "could not mark the PDN connection for release: " + err.Error()})
		return
	}
	g.withdrawals[current.PGWUser.IP].Store(current.ID, struct{}{})
	g.counters.s6bReleases.Add(1)
	g.emit(Event{Severity: "info", Procedure: "s6b", Subscriber: current.SubscriberKey, Message: "PDN connection released at the 3GPP AAA server's request"})
}
