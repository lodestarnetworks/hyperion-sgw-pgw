package gateway

import (
	"context"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// UE-requested bearer resource modification on the PGW (TS 23.401 clause
// 5.4.5, TS 29.274 clauses 7.2.5 and 7.2.6, backlog G4). For a PDN
// connection without a Gx session, where PCC is not deployed, this PGW
// decides by local policy:
//   - a new TFT (TAD "create new TFT") with Flow QoS of a non-GBR QCI (6 to
//     9) creates a dedicated bearer for its packet filters;
//   - "delete existing TFT" for a dedicated bearer, named by its EBI,
//     releases it.
//
// The Create or Delete Bearer Request is the triggered request answering the
// command: on its sequence number, with its PTI (TS 29.274 clause 7.6).
// Guaranteed bit rates, packet filter changes, and every request for a PDN
// connection under Gx are refused. Asking the PCRF (TS 29.212 Event-Trigger
// RESOURCE_MODIFICATION_REQUEST) is not built yet.

// triggeredS5 makes the next S5 bearer request of a dedicated bearer
// operation the triggered request answering a Bearer Resource Command.
type triggeredS5 struct {
	peer      netip.AddrPort
	sequence  uint32
	pti       gtpv2.IE
	attempted bool
}

type triggeredS5Key struct{}

func triggeredS5From(ctx context.Context) *triggeredS5 {
	t, _ := ctx.Value(triggeredS5Key{}).(*triggeredS5)
	return t
}

// IEs of Bearer Resource Command, TS 29.274 table 7.2.5-1.
const (
	ieFlowQoS uint8 = 81
	ieTAD     uint8 = 85

	causeServiceDenied       uint8 = 89
	causeSemanticErrorInTAD  uint8 = 97
	causeSyntacticErrorInTAD uint8 = 98
)

func resourceFailure(request gtpv2.Message, teid uint32, cause uint8) *gtpv2.Message {
	ies := []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}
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
		return g.unsupportedResponse(request)
	}
	g.counters.resourceCommands.Add(1)
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok || current.State != session.StateActive || current.SGWControl.IP.Unmap() != peer.Addr().Unmap() {
		g.counters.resourceRefusals.Add(1)
		return resourceFailure(request, 0, gtpv2.CauseContextNotFound)
	}
	refuse := func(cause uint8) *gtpv2.Message {
		g.counters.resourceRefusals.Add(1)
		return resourceFailure(request, current.SGWControl.TEID, cause)
	}
	lbiIE, hasLBI := request.Find(gtpv2.IEEBI, 0)
	pti, hasPTI := request.Find(gtpv2.IEPTI, 0)
	tadIE, hasTAD := request.Find(ieTAD, 0)
	if !hasLBI || !hasPTI || !hasTAD {
		return refuse(gtpv2.CauseMandatoryIEMissing)
	}
	if lbi, err := lbiIE.EBI(); err != nil || lbi != current.EBI || request.Header.SequenceNumber < 1<<23 {
		return refuse(gtpv2.CauseMandatoryIEIncorrect)
	}
	if current.GxSessionID != "" {
		// PCC is deployed: the PCRF would decide (TS 23.401 5.4.5 step 2).
		return refuse(gtpv2.CauseServiceNotSupported)
	}
	tad, err := gtpv2.ParseBearerTFT(tadIE.Value)
	if err != nil {
		return refuse(causeSyntacticErrorInTAD)
	}
	t := &triggeredS5{peer: peer, sequence: request.Header.SequenceNumber, pti: pti}
	triggered := context.WithValue(ctx, triggeredS5Key{}, t)
	switch tad.Operation {
	case gtpv2.TFTOperationCreate:
		qos, ok := request.Find(ieFlowQoS, 0)
		if !ok || len(qos.Value) != 21 {
			return refuse(gtpv2.CauseConditionalIEMissing)
		}
		if qci := qos.Value[0]; qci < 6 || qci > 9 || len(tad.Filters) == 0 {
			// Local policy grants no guaranteed bit rate.
			return refuse(causeServiceDenied)
		}
		tft := tad
		tft.Operation = gtpv2.TFTOperationCreate
		_, err = g.CreateDedicatedBearer(triggered, current.ID, DedicatedBearerPlan{
			QCI: qos.Value[0], ARP: current.ARP, PreemptionVulnerable: true, TFT: tft,
		})
	case gtpv2.TFTOperationDelete:
		ebiIE, ok := request.Find(gtpv2.IEEBI, 1)
		ebi, ebiErr := ebiIE.EBI()
		if !ok || ebiErr != nil {
			return refuse(gtpv2.CauseConditionalIEMissing)
		}
		if _, dedicated := current.DedicatedBearers[ebi]; !dedicated {
			return refuse(causeSemanticErrorInTAD)
		}
		err = g.DeleteDedicatedBearer(triggered, current.ID, ebi)
	default:
		return refuse(causeServiceDenied)
	}
	if t.attempted {
		// The triggered request answered the command, whatever the outcome.
		return nil
	}
	if err != nil {
		return refuse(gtpv2.CauseNoResourcesAvailable)
	}
	return refuse(gtpv2.CauseSystemFailure)
}
