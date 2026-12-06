package gateway

import (
	"context"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// UE-requested bearer resource modification (TS 23.401 clause 5.4.5, TS
// 29.274 clauses 7.2.5 and 7.2.6, backlog G4). The MME sends Bearer Resource
// Command for a UE's NAS Bearer Resource Allocation or Modification Request.
// The PGW, with the PCRF, either refuses with Bearer Resource Failure
// Indication or answers with a Create, Update or Delete Bearer Request that
// carries the command's sequence number and PTI. This SGW relays the command,
// and carries a triggered request to the MME as its own triggered request on
// the MME's sequence number, running the ordinary SGW bearer procedure in
// between.
//
// Duplicate commands are fenced by the transport's request cache only: unlike
// Delete Bearer Command (backlog G6) there is no durable command ledger, so a
// command retransmitted across an SGW-C restart reaches the PGW again, and the
// PCRF decides it again.

// triggeredS11 makes the next S11 Create, Update or Delete Bearer of a bearer
// procedure the triggered request answering an MME command (TS 29.274 7.6).
type triggeredS11 struct {
	peer      netip.AddrPort
	sequence  uint32
	attempted bool
}

type triggeredS11Key struct{}

func withTriggeredS11(ctx context.Context, t *triggeredS11) context.Context {
	return context.WithValue(ctx, triggeredS11Key{}, t)
}

func triggeredS11From(ctx context.Context) *triggeredS11 {
	t, _ := ctx.Value(triggeredS11Key{}).(*triggeredS11)
	return t
}

// IEs of Bearer Resource Command, TS 29.274 table 7.2.5-1.
const (
	ieFlowQoS uint8 = 81
	ieTAD     uint8 = 85
)

func resourceFailure(request gtpv2.Message, teid uint32, cause uint8) *gtpv2.Message {
	ies := []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}
	// Table 7.2.6-1: the LBI and PTI of the command identify the refusal.
	for _, kind := range []uint8{gtpv2.IEEBI, gtpv2.IEPTI} {
		if ie, ok := request.Find(kind, 0); ok {
			ies = append(ies, ie)
		}
	}
	return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageBearerResourceFailureIndication, TEID: teid}, IEs: ies}
}

func (g *Gateway) bearerResourceCommand(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	if !g.config.BearerResourceCommand {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true)
	}
	g.counters.resourceCommands.Add(1)
	_, mme, owned := g.store.S11Owner(request.Header.TEID)
	if !request.Header.HasTEID || !owned || mme.IP.Unmap() != peer.Addr().Unmap() {
		g.counters.resourceCommandFailures.Add(1)
		return resourceFailure(request, 0, gtpv2.CauseContextNotFound)
	}
	refuse := func(cause uint8) *gtpv2.Message {
		g.counters.resourceCommandFailures.Add(1)
		return resourceFailure(request, mme.TEID, cause)
	}
	if request.Header.SequenceNumber < 1<<23 {
		return refuse(gtpv2.CauseMandatoryIEIncorrect)
	}
	lbiIE, hasLBI := request.Find(gtpv2.IEEBI, 0)
	_, hasPTI := request.Find(gtpv2.IEPTI, 0)
	_, hasTAD := request.Find(ieTAD, 0)
	if !hasLBI || !hasPTI || !hasTAD {
		return refuse(gtpv2.CauseMandatoryIEMissing)
	}
	lbi, err := lbiIE.EBI()
	if err != nil {
		return refuse(gtpv2.CauseMandatoryIEIncorrect)
	}
	current, ok := g.store.FindByS11TEIDAndEBI(request.Header.TEID, lbi)
	if !ok || current.MMEControl != mme || !current.Bearers[lbi].Default {
		return refuse(gtpv2.CauseContextNotFound)
	}
	pgw := g.pgwControlForAPN(current.APN)
	out := request.Clone()
	out.Header.TEID = current.PGWControl.TEID
	out.IEs = relayedIEs(out.IEs)
	op, cancel := g.bearerOperationContext(ctx)
	trigger, err := g.s5.ExchangeBearerResourceCommand(op, pgw, out)
	cancel()
	if err != nil {
		return refuse(transportCause(err))
	}
	if trigger.Header.MessageType == gtpv2.MessageBearerResourceFailureIndication {
		cause, err := messageCause(trigger)
		if err != nil || cause < 64 || trigger.Header.TEID != current.S5Control.TEID && trigger.Header.TEID != 0 {
			return refuse(gtpv2.CauseInvalidReplyFromPeer)
		}
		g.counters.resourceCommandFailures.Add(1)
		return relayResponse(trigger, gtpv2.MessageBearerResourceFailureIndication, mme.TEID)
	}
	return g.triggeredBearerProcedure(ctx, peer, request, current, pgw, trigger)
}

// triggeredBearerProcedure runs the SGW part of the bearer procedure the PGW
// triggered, sending its S11 request as the MME command's triggered request,
// and answers the PGW. It returns the Bearer Resource Failure Indication for
// the MME when the procedure failed before anything reached the MME.
func (g *Gateway) triggeredBearerProcedure(ctx context.Context, mmePeer netip.AddrPort, command gtpv2.Message, current session.Session, pgw netip.AddrPort, trigger gtpv2.Message) *gtpv2.Message {
	t := &triggeredS11{peer: mmePeer, sequence: command.Header.SequenceNumber}
	triggered := withTriggeredS11(ctx, t)
	var response *gtpv2.Message
	var reply func(netip.AddrPort, gtpv2.Message, gtpv2.Message) error
	switch trigger.Header.MessageType {
	case gtpv2.MessageCreateBearerRequest:
		g.counters.createBearerRequests.Add(1)
		response, reply = g.createBearer(triggered, pgw, trigger), g.s5.ReplyCreateTrigger
	case gtpv2.MessageUpdateBearerRequest:
		g.counters.updateBearerRequests.Add(1)
		response, reply = g.updateBearer(triggered, pgw, trigger), g.s5.ReplyUpdateTrigger
	case gtpv2.MessageDeleteBearerRequest:
		g.counters.deleteBearerRequests.Add(1)
		response, reply = g.deleteBearer(triggered, pgw, trigger), g.s5.ReplyDeleteTrigger
	default:
		g.counters.resourceCommandFailures.Add(1)
		return resourceFailure(command, current.MMEControl.TEID, gtpv2.CauseInvalidReplyFromPeer)
	}
	if err := reply(pgw, trigger, *response); err != nil {
		g.reject("bearer-resource-command", pgw, "could not return the triggered bearer response")
	}
	if t.attempted {
		// The triggered request already answered the command on S11.
		return nil
	}
	g.counters.resourceCommandFailures.Add(1)
	cause, err := messageCause(*response)
	if err != nil || cause < 64 {
		cause = gtpv2.CauseSystemFailure
	}
	return resourceFailure(command, current.MMEControl.TEID, cause)
}
