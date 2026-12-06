package gateway

import (
	"context"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// APNRate contains the unconditional aggregate non-GBR rates in bit/s.
type APNRate struct{ Uplink, Downlink uint64 }

func SessionAPNRate(s session.Session) APNRate {
	return APNRate{s.APNAMBRUplinkBPS, s.APNAMBRDownlinkBPS}
}

type APNRateResult uint8

const (
	APNRateApplied APNRateResult = iota
	APNRateRetry
	APNRatePlaneFailure // Never sent an S5 modification in this attempt.
	APNRateAccessDenied // A correlated explicit rejection from the access.
	APNRateUncertain    // The access may have applied the request.
	APNRateGone
)

// TS 29.212 4.5.5.7/8. Set the shared PGW-U QER independently of the
// default bearer's MBR. TS 29.274 table 7.2.15-1 requires one context
// containing the default EBI and the command-level APN-AMBR for this case.
func (g *Gateway) SetPolicyAPNRate(ctx context.Context, id uint64, policy string, rate APNRate, access bool) APNRateResult {
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok || policy == "" || s.GxSessionID != policy {
		return APNRateGone
	}
	hold := g.holdState(s)
	s, ok = hold.refreshActive()
	hold.unlock()
	if !ok || s.GxSessionID != policy {
		return APNRateGone
	}
	if s.Switch != nil || s.RateCommand != nil {
		return APNRateRetry
	}
	release, ready := g.admitOwner(s)
	if !ready {
		return APNRateRetry
	}
	defer release()
	plane, ok := g.plane(s).(ratePlane)
	if !ok || s.APNAMBRUplinkBPS == 0 || s.APNAMBRDownlinkBPS == 0 {
		return APNRatePlaneFailure
	}
	up := userPlaneSession(s)
	op, cancel := g.operationContext(ctx)
	err := plane.SetAPNRate(op, &up, rate.Uplink, rate.Downlink)
	cancel()
	if err != nil {
		return APNRatePlaneFailure
	}
	if access {
		ambr, err := gtpv2.NewAMBRIE(0, rate.Uplink, rate.Downlink)
		if err != nil {
			return APNRatePlaneFailure
		}
		ebi, _ := gtpv2.NewEBIIE(s.EBI, 0)
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
		// This job outlives the Gx answer. Allow the original S5 transaction
		// to receive the MME outcome before starting any compensation.
		accessCtx, stop := context.WithTimeout(ctx, gtptransport.DefaultRateS5Window)
		reply, err := g.s5.DoPatient(accessCtx, bearerPeer(s), gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: s.SGWControl.TEID}, IEs: []gtpv2.IE{group, ambr}})
		stop()
		if err != nil {
			return APNRateUncertain
		}
		causes := gtpv2.FindAllIEs(reply.IEs, gtpv2.IECause, 0)
		if reply.Header.MessageType != gtpv2.MessageUpdateBearerResponse || !reply.Header.HasTEID || reply.Header.TEID != s.PGWControl.TEID || len(causes) != 1 {
			return APNRateUncertain
		}
		cause, err := causes[0].Cause()
		if err != nil {
			return APNRateUncertain
		}
		if cause.Value != gtpv2.CauseRequestAccepted {
			switch cause.Value {
			case gtpv2.CauseContextNotFound, gtpv2.CauseRequestRejected, gtpv2.CauseServiceNotSupported:
				return APNRateAccessDenied
			}
			return APNRateUncertain
		}
		if parseBearerResponse(reply, s.PGWControl.TEID, s.EBI) != nil {
			return APNRateUncertain
		}
	}
	hold.relock()
	defer hold.unlock()
	current, ok := hold.refreshActive()
	if !ok || current.GxSessionID != policy {
		return APNRateGone
	}
	if current.SGWControl != s.SGWControl || current.PFCPUserSEID != s.PFCPUserSEID {
		return APNRateRetry
	}
	if SessionAPNRate(current) == rate {
		return APNRateApplied
	}
	updated, err := g.store.Update(id, current.Revision, func(next *session.Session) error {
		next.APNAMBRUplinkBPS = rate.Uplink
		next.APNAMBRDownlinkBPS = rate.Downlink
		return nil
	})
	if err != nil {
		return APNRateRetry
	}
	// TS 32.251 clause 5.1.2.2.1: an APN-AMBR change is a QoS change.
	g.notifyQoS(updated)
	return APNRateApplied
}

type policyRatePeer interface{ ReplayAPNRate(string) (APNRate, bool) }

func (g *Gateway) pendingAPNRate(id string) (APNRate, bool) {
	if p, ok := g.config.PolicyPeer.(policyRatePeer); ok {
		return p.ReplayAPNRate(id)
	}
	return APNRate{}, false
}

// With a warm PGW-U the aggregate QER can be ahead of the PGW-C commit.
// Align that single QER before the ordinary full replay, which checks every
// rule. A worker that lost the session is rebuilt by the full establishment.
func (g *Gateway) prepareRateReplay(ctx context.Context, s session.Session) {
	if _, ok := g.pendingAPNRate(s.GxSessionID); !ok {
		return
	}
	defer g.bearerProcedures.Lock(s.ID)()
	live, ok := g.store.Find(s.ID)
	if !ok || live.Switch != nil || live.State != session.StateActive || live.GxSessionID != s.GxSessionID {
		return
	}
	rate, ok := g.pendingAPNRate(live.GxSessionID)
	if !ok {
		return
	}
	plane, ok := g.plane(live).(ratePlane)
	if !ok {
		return
	}
	up := userPlaneSession(live)
	op, cancel := g.operationContext(ctx)
	defer cancel()
	_ = plane.SetAPNRate(op, &up, rate.Uplink, rate.Downlink)
}

type ratePlane interface {
	SetAPNRate(context.Context, *pfcpclient.Session, uint64, uint64) error
}
