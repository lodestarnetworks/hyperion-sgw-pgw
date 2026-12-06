package gateway

import (
	"context"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type commandOrigin struct {
	key                             commandKey
	pdn                             uint64
	mme, s11, s5, pgw, access, core session.FTEID
	ebi                             uint8
	uncertain                       bool
	attempted                       bool
}

func (c *commandOrigin) matches(p session.Session, b session.Bearer) bool {
	return c.pdn == p.ID && c.mme == p.MMEControl && c.s11 == p.S11Control && c.s5 == p.S5Control && c.pgw == p.PGWControl && c.ebi == b.EBI && !b.Default && c.access == b.SGWUAccess && c.core == b.SGWUCore
}

func commandEBI(m gtpv2.Message) (uint8, uint8) {
	groups := gtpv2.FindAllIEs(m.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) == 0 {
		return 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(groups) != 1 {
		return 0, gtpv2.CauseServiceNotSupported
	}
	children, err := groups[0].Children()
	if err != nil {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	bis := gtpv2.FindAllIEs(children, gtpv2.IEEBI, 0)
	if len(bis) == 0 {
		return 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(bis) != 1 {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	ebi, err := bis[0].EBI()
	if err != nil {
		return 0, gtpv2.CauseMandatoryIEIncorrect
	}
	return ebi, 0
}

func commandFailure(request gtpv2.Message, teid uint32, cause uint8) *gtpv2.Message {
	// Include the EBI from each identifiable bearer context when the PDN exists.
	ies := []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}
	if teid != 0 {
		for _, group := range gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0) {
			children, err := group.Children()
			if err != nil {
				continue
			}
			bi, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
			if !ok {
				continue
			}
			if _, err := bi.EBI(); err != nil {
				continue
			}
			g, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bi, gtpv2.NewCauseIE(cause, 0))
			if err == nil {
				ies = append(ies, g)
			}
		}
	}
	return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageDeleteBearerFailureIndication, HasTEID: true, TEID: teid}, IEs: ies}
}

func (g *Gateway) deleteBearerCommand(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	key := commandKey{Peer: peer, Seq: request.Header.SequenceNumber}
	// Duplicate in the missing-cache window after a restart or eviction.
	// A new exchange could retire a replacement bearer using the same EBI.
	if g.commands.seen(key, time.Now()) {
		return nil
	}
	_, mme, owned := g.store.S11Owner(request.Header.TEID)
	if !request.Header.HasTEID || !owned || mme.IP.Unmap() != peer.Addr() {
		return commandFailure(request, 0, gtpv2.CauseContextNotFound)
	}
	if key.Seq < 1<<23 {
		return commandFailure(request, mme.TEID, gtpv2.CauseMandatoryIEIncorrect)
	}
	ebi, cause := commandEBI(request)
	if cause != 0 {
		return commandFailure(request, mme.TEID, cause)
	}
	current, ok := g.store.FindByS11TEIDAndEBI(request.Header.TEID, ebi)
	if !ok || current.MMEControl != mme {
		return commandFailure(request, mme.TEID, gtpv2.CauseContextNotFound)
	}
	bearer := current.Bearers[ebi]
	if g.commands.withheld(current.ID, bearer) {
		return commandFailure(request, mme.TEID, gtpv2.CauseSystemFailure)
	}
	if bearer.Default {
		return commandFailure(request, mme.TEID, gtpv2.CauseServiceNotSupported)
	}
	origin := commandOrigin{key: key, pdn: current.ID, mme: mme, s11: current.S11Control, s5: current.S5Control, pgw: current.PGWControl, access: bearer.SGWUAccess, core: bearer.SGWUCore, ebi: ebi}
	// Use the existing per-PDN bearer serialization and MME ownership fence
	// across the command round trip. Ordinary S11 Service Request modifications
	// can still acquire the separate session-state lock while the UE is paged.
	defer g.bearerProcedures.Lock(current.ID)()
	defer g.mmeOwnership.RLock(uint64(current.S11Control.TEID))()
	latest, ok := g.store.Find(current.ID)
	if !ok || !origin.matches(latest, latest.Bearers[ebi]) {
		return commandFailure(request, mme.TEID, gtpv2.CauseContextNotFound)
	}
	claimed, err := g.commands.claim(key, time.Now())
	if err != nil {
		g.reject("delete-bearer-command", peer, "could not persist transaction fence")
		return commandFailure(request, mme.TEID, gtpv2.CauseNoResourcesAvailable)
	}
	if !claimed {
		return nil
	}
	pgw := g.pgwControlForAPN(current.APN)
	out := request.Clone()
	out.Header.TEID = current.PGWControl.TEID
	out.IEs = relayedIEs(out.IEs)
	// This LTE-only profile has no secondary-RAT usage reporting. PSCell ID is
	// specified for S11 in table 7.2.17.1-1. Neither belongs on this S5 hop.
	const secondaryRATUsageReport, psCellID = 201, 217
	out.IEs = gtpv2.RemoveIE(gtpv2.RemoveIE(out.IEs, secondaryRATUsageReport, 0), psCellID, 0)
	sender, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, current.S5Control.TEID, current.S5Control.IP))
	if err != nil {
		return commandFailure(request, mme.TEID, gtpv2.CauseSystemFailure)
	}
	out.Upsert(sender)
	op, cancel := g.bearerOperationContext(ctx)
	trigger, err := g.s5.ExchangeDeleteBearerCommand(op, pgw, out)
	cancel()
	if err != nil {
		return commandFailure(request, mme.TEID, transportCause(err))
	}
	if trigger.Header.MessageType == gtpv2.MessageDeleteBearerFailureIndication {
		cause, err := messageCause(trigger)
		if err != nil || cause < 64 || !trigger.Header.HasTEID || (trigger.Header.TEID != current.S5Control.TEID && !(trigger.Header.TEID == 0 && cause == gtpv2.CauseContextNotFound)) {
			return commandFailure(request, mme.TEID, gtpv2.CauseInvalidReplyFromPeer)
		}
		if trigger.Header.TEID != 0 {
			reported, problem := commandEBI(trigger)
			if problem != 0 || reported != ebi {
				return commandFailure(request, mme.TEID, gtpv2.CauseInvalidReplyFromPeer)
			}
			grouped, _ := trigger.Find(gtpv2.IEBearerContext, 0)
			children, _ := grouped.Children()
			ce, ok := gtpv2.FindIE(children, gtpv2.IECause, 0)
			result, err := ce.Cause()
			if !ok || err != nil || result.Value < 64 {
				return commandFailure(request, mme.TEID, gtpv2.CauseInvalidReplyFromPeer)
			}
		}
		return relayResponse(trigger, gtpv2.MessageDeleteBearerFailureIndication, mme.TEID)
	}
	var response *gtpv2.Message
	got, dedicated, err := parseDeleteBearerRequest(trigger)
	if err != nil || !dedicated || got != ebi || !trigger.Header.HasTEID || trigger.Header.TEID != current.S5Control.TEID {
		response = bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	} else {
		g.counters.deleteBearerRequests.Add(1)
		response = g.deleteBearerWithCommand(ctx, pgw, trigger, &origin)
	}
	if origin.uncertain {
		g.reject("delete-bearer-command", peer, "S11 bearer outcome uncertain; withheld from SGW-U replay")
		return nil
	}
	if err := g.s5.ReplyDeleteTrigger(pgw, trigger, *response); err != nil {
		g.reject("delete-bearer-command", pgw, "could not return triggered Delete Bearer Response")
	}
	// The S11 triggered 99 is the sole answer once published. Its retransmits
	// use the MME's original UDP port and sequence.
	if origin.attempted {
		return nil
	}
	cause, err = messageCause(*response)
	if err != nil || cause < 64 {
		cause = gtpv2.CauseSystemFailure
	}
	return commandFailure(request, mme.TEID, cause)
}
