package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.274 section 7.2.11.3. A cause-only failure indication has its own
// sequence and no bearer ID. Use the accepted DDN episode to recover its
// exact session and bearer under the current owner and access epoch.
func (g *Gateway) handlePagingFailure(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) {
	if !request.Header.HasTEID || request.Header.TEID == 0 || peer.Port() != gtpControlPort {
		return
	}
	causes := gtpv2.FindAllIEs(request.IEs, gtpv2.IECause, 0)
	if len(causes) != 1 {
		return
	}
	cause, err := causes[0].Cause()
	if err != nil {
		return
	}
	switch cause.Value {
	case gtpv2.CauseUENotResponding, gtpv2.CauseServiceDenied, gtpv2.CausePagingRestricted:
	default:
		return
	}
	ue := request.Header.TEID
	owner, mme, ok := g.store.S11Owner(ue)
	if !ok || mme.IP.Unmap() != peer.Addr().Unmap() {
		return
	}
	unlock := g.subscriberLocks.lock(subscriberLockKey(owner))
	defer unlock()
	ids := g.store.SessionIDsByS11TEID(ue)
	unlockSessions := g.locks.lockMany(ids)
	defer unlockSessions()
	candidates := g.store.FindAllByS11TEID(ue)
	for _, current := range candidates {
		if current.SubscriberKey != owner || current.MMEControl != mme || !whollyIdlePDN(current) {
			return
		}
	}
	key, ok := g.ddn.consumeFailure(ue, request.Header.SequenceNumber, time.Now())
	if !ok || !g.paging.awaiting(key) {
		return
	}
	current, ok := g.store.Find(key.sessionID)
	if !ok || current.S11Control.TEID != ue || current.MMEControl != mme || current.SubscriberKey != owner || !whollyIdlePDN(current) {
		return
	}
	if cause.Value == gtpv2.CausePagingRestricted {
		// TS 23.401 5.3.4.3 step 5a. The UE remains reachable. Its MME
		// may exempt voice or particular PDNs from further restrictions.
		// End this page without applying a blanket PDN-wide DROBU.
		g.paging.cancel(key.sessionID, key.ebi)
		g.emit(Event{Severity: "info", Procedure: "ddn", Peer: peer, Message: "UE rejected this page; future downlink can trigger paging"})
		return
	}
	operationCtx, cancel := g.operationContext(ctx)
	defer cancel()
	if err := g.up.DropBufferedPackets(operationCtx, pfcpSession(current)); err != nil {
		g.paging.cancel(key.sessionID, key.ebi)
		g.emit(Event{Severity: "warning", Procedure: "ddn", Peer: peer, Message: "SGW-U buffer discard was not confirmed: " + err.Error()})
		return
	}
	g.paging.purgeSession(current.ID)
	g.emit(Event{Severity: "info", Procedure: "ddn", Peer: peer, Message: fmt.Sprintf("Paging ended with cause %d and SGW-U confirmed the buffer discard", cause.Value)})
}

// DROBU covers all buffered bearers in a PFCP session.
func whollyIdlePDN(current session.Session) bool {
	if current.State != session.StateIdle || len(current.Bearers) == 0 {
		return false
	}
	for _, bearer := range current.Bearers {
		if bearer.State != session.BearerIdle || bearer.ENBUser.TEID != 0 {
			return false
		}
	}
	return true
}
