package gateway

import (
	"context"
	"net/netip"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Suspend and resume (TS 23.272 clauses 6.3 and 6.5, TS 23.216 for SRVCC;
// TS 29.274 clauses 7.4.3 to 7.4.6). A UE that falls back to a GERAN or UTRAN
// cell without dual transfer mode cannot use its EPS bearers. The MME suspends
// them with Suspend Notification and resumes them with Resume Notification, or
// with Modify Bearer when the UE returns to E-UTRAN. The SGW forwards both to
// every PGW of the UE. While the UE is suspended this SGW does not page it:
// downlink data is discarded at the SGW-U, since the UE cannot receive it.
//
// The suspension is runtime state, keyed by the UE's S11 TEID. After an SGW-C
// restart a suspended UE is paged again, and the MME refuses the page.

type suspendedUEs struct {
	mu  sync.Mutex
	ues map[uint32]struct{}
}

func (s *suspendedUEs) set(s11 uint32, suspended bool) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, was := s.ues[s11]
	switch {
	case suspended && !was:
		if s.ues == nil {
			s.ues = make(map[uint32]struct{})
		}
		s.ues[s11] = struct{}{}
	case !suspended && was:
		delete(s.ues, s11)
	default:
		return false
	}
	return true
}

func (s *suspendedUEs) has(s11 uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.ues[s11]
	return ok
}

func (s *suspendedUEs) count() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.ues))
}

// suspendNotification answers Suspend Notification and Resume Notification
// from the MME.
func (g *Gateway) suspendNotification(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	suspend := request.Header.MessageType == gtpv2.MessageSuspendNotification
	responseType := gtpv2.MessageResumeAcknowledge
	if suspend {
		responseType = gtpv2.MessageSuspendAcknowledge
	}
	if !g.config.SuspendNotification {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true)
	}
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		g.reject("suspend", peer, "unknown S11 TEID")
		return failureResponse(responseType, 0, gtpv2.CauseContextNotFound, 0)
	}
	control := contexts[len(contexts)-1]
	if peer.Addr().Unmap() != control.MMEControl.IP.Unmap() {
		g.reject("suspend", peer, "MME does not own S11 context")
		return failureResponse(responseType, control.MMEControl.TEID, gtpv2.CauseContextNotFound, 0)
	}
	g.suspended.set(request.Header.TEID, suspend)
	if suspend {
		g.counters.suspends.Add(1)
	} else {
		g.counters.resumes.Add(1)
	}
	g.tellPGWs(parent, contexts, request.Header.MessageType)
	return successResponse(responseType, control.MMEControl.TEID, 0)
}

// resumeOnReturn ends a suspension when the MME modifies the UE's bearers on
// its return to E-UTRAN (TS 23.272 clause 6.5) and tells each PGW.
func (g *Gateway) resumeOnReturn(s11 uint32) {
	if !g.config.SuspendNotification || !g.suspended.set(s11, false) {
		return
	}
	g.counters.resumes.Add(1)
	contexts := g.store.FindAllByS11TEID(s11)
	go g.tellPGWs(context.Background(), contexts, gtpv2.MessageResumeNotification)
}

// tellPGWs forwards a suspension or resumption to the PGW of each PDN
// connection, naming it by its default bearer (Linked EPS Bearer ID). A PGW
// that refuses or does not answer is counted; the SGW-side state stands.
func (g *Gateway) tellPGWs(parent context.Context, contexts []session.Session, messageType uint8) {
	for _, pdn := range contexts {
		lbi, err := gtpv2.NewEBIIE(defaultBearer(pdn).EBI, 0)
		if err != nil || pdn.PGWControl.TEID == 0 {
			g.counters.suspendRelayFailures.Add(1)
			continue
		}
		forward := gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: pdn.PGWControl.TEID},
			IEs:    []gtpv2.IE{lbi},
		}
		opCtx, cancel := g.operationContext(parent)
		response, err := g.s5.Do(opCtx, g.pgwControlForAPN(pdn.APN), forward)
		cancel()
		if cause, causeErr := messageCause(response); err != nil || causeErr != nil || cause != gtpv2.CauseRequestAccepted {
			g.counters.suspendRelayFailures.Add(1)
			g.emit(Event{Severity: "warning", Procedure: "suspend", Subscriber: pdn.SubscriberKey, Message: "PGW did not accept the suspension change"})
		}
	}
}

// discardForSuspendedUE drops the downlink buffered for a suspended UE
// instead of paging it. The caller holds the session lock.
func (g *Gateway) discardForSuspendedUE(ctx context.Context, current session.Session) (bool, error) {
	if !g.config.SuspendNotification || !g.suspended.has(current.S11Control.TEID) {
		return false, nil
	}
	g.counters.suspendedDrops.Add(1)
	opCtx, cancel := g.operationContext(ctx)
	defer cancel()
	return true, g.up.DropBufferedPackets(opCtx, pfcpSession(current))
}
