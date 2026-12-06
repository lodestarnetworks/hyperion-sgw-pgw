package gateway

import (
	"context"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// changeNotification relays Change Notification Request from the MME to the
// PGW of each PDN connection it concerns, and the answer back (TS 29.274
// clauses 7.3.14 and 7.3.15, TS 23.401 clause 5.9.2). The MME sends it when
// the UE's location, CSG or RAT changes and a PGW asked for such reports. A
// Linked EPS Bearer ID selects one PDN connection; without it every PDN
// connection of the UE is told. The answer carries the first accepting PGW's
// Change Reporting Action and the worst cause.
func (g *Gateway) changeNotification(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	const responseType = gtpv2.MessageChangeNotificationResponse
	if !g.config.ChangeNotification {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true)
	}
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		g.reject("change-notification", peer, "unknown S11 TEID")
		return failureResponse(responseType, 0, gtpv2.CauseContextNotFound, 0)
	}
	control := contexts[len(contexts)-1]
	mmeTEID := control.MMEControl.TEID
	if peer.Addr().Unmap() != control.MMEControl.IP.Unmap() {
		g.reject("change-notification", peer, "MME does not own S11 context")
		return failureResponse(responseType, mmeTEID, gtpv2.CauseContextNotFound, 0)
	}
	if _, ok := request.Find(gtpv2.IERATType, 0); !ok {
		g.reject("change-notification", peer, "RAT Type missing")
		return failureResponse(responseType, mmeTEID, gtpv2.CauseMandatoryIEMissing, 0)
	}
	targets := contexts
	if lbi, ok := request.Find(gtpv2.IEEBI, 0); ok {
		ebi, err := lbi.EBI()
		if err != nil {
			g.reject("change-notification", peer, "invalid Linked EPS Bearer ID")
			return failureResponse(responseType, mmeTEID, gtpv2.CauseMandatoryIEIncorrect, 0)
		}
		targets = nil
		for _, current := range contexts {
			if defaultBearer(current).EBI == ebi {
				targets = append(targets, current)
			}
		}
		if len(targets) == 0 {
			g.reject("change-notification", peer, "no PDN connection for the Linked EPS Bearer ID")
			return failureResponse(responseType, mmeTEID, gtpv2.CauseContextNotFound, 0)
		}
	}
	// The PGW address IE only addresses the PDN connection on S11/S4.
	ies := gtpv2.RemoveIE(relayedIEs(request.IEs), gtpv2.IEIPAddress, 0)
	cause := gtpv2.CauseRequestAccepted
	var answer *gtpv2.Message
	for _, pdn := range targets {
		cause, answer = g.relayChangeNotification(parent, pdn, ies, cause, answer)
	}
	out := &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: responseType, TEID: mmeTEID}}
	if answer != nil && cause == gtpv2.CauseRequestAccepted {
		out.IEs = relayedIEs(answer.IEs)
	}
	out.IEs = gtpv2.UpsertIE(out.IEs, gtpv2.NewCauseIE(cause, 0))
	if cause == gtpv2.CauseRequestAccepted {
		g.counters.changeNotifications.Add(1)
	} else {
		g.counters.changeNotifyFailures.Add(1)
	}
	return out
}

func (g *Gateway) relayChangeNotification(parent context.Context, pdn session.Session, ies []gtpv2.IE, cause uint8, answer *gtpv2.Message) (uint8, *gtpv2.Message) {
	forward := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: pdn.PGWControl.TEID},
		IEs:    append([]gtpv2.IE(nil), ies...),
	}
	opCtx, cancel := g.operationContext(parent)
	response, err := g.s5.Do(opCtx, g.pgwControlForAPN(pdn.APN), forward)
	cancel()
	result := gtpv2.CauseRequestAccepted
	if err != nil {
		result = transportCause(err)
	} else if result, err = messageCause(response); err != nil {
		result = gtpv2.CauseInvalidReplyFromPeer
	}
	if result != gtpv2.CauseRequestAccepted {
		if cause == gtpv2.CauseRequestAccepted {
			cause = result
		}
		return cause, answer
	}
	if answer == nil {
		answer = &response
	}
	return cause, answer
}
