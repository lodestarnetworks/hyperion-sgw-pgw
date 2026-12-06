package gateway

import (
	"context"
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func (g *Gateway) releasingPolicy(s session.Session) bool {
	peer, ok := g.config.PolicyPeer.(interface{ ReleasePending(string) bool })
	return ok && peer.ReleasePending(s.GxSessionID)
}

func (g *Gateway) removePolicyPlane(ctx context.Context, s session.Session) error {
	plane, ok := g.plane(s).(interface {
		DeleteIfPresent(context.Context, pfcpclient.Session) error
	})
	if !ok {
		return errors.New("pgwc: PGW-U cannot confirm release")
	}
	op, cancel := g.operationContext(ctx)
	defer cancel()
	return plane.DeleteIfPresent(op, userPlaneDeletion(&s))
}

// TS 29.212 4.5.9 withdraws all PCC rules first. TS 29.274 7.2.9.2
// terminates the entire PDN with the default linked EBI, including dedicated
// bearers. Retain identifier and address reservations until S5 confirms.
func (g *Gateway) ReleasePolicyPDN(ctx context.Context, id uint64, policy string) error {
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok || s.GxSessionID != policy {
		return nil
	}
	// Wait for a pre-existing S5 ownership change or replacement to finish.
	hold := g.holdState(s)
	s, ok = hold.refresh()
	hold.unlock()
	if !ok || s.GxSessionID != policy {
		return nil
	}
	if s.Switch != nil || s.RateCommand != nil {
		return errSwitchPending
	}
	if policy == "" || !g.releasingPolicy(s) {
		return errors.New("pgwc: missing durable policy release")
	}
	release, ready := g.admitOwner(s)
	if !ready {
		return errors.New("pgwc: policy release owner recovering")
	}
	defer release()
	if err := g.removePolicyPlane(ctx, s); err != nil {
		return err
	}
	s, ok = g.store.Find(id)
	if !ok || s.GxSessionID != policy {
		return nil
	}
	if s.State != session.StateDeleting {
		if err := g.releaseLinkedBearer(ctx, s); err != nil {
			return err
		}
	}
	state := g.holdState(s)
	defer state.unlock()
	live, ok := state.refresh()
	if !ok || live.GxSessionID != policy {
		return nil
	}
	if live.SGWControl != s.SGWControl || live.PFCPUserSEID != s.PFCPUserSEID {
		return errors.New("pgwc: release owner changed")
	}
	if err := g.store.Delete(live.ID, live.Revision); err != nil {
		return err
	}
	g.releaseResources(live)
	g.emit(Event{Severity: "info", Procedure: "policy-release", Message: "PDN policy and user-plane resources released"})
	return nil
}

func (g *Gateway) releaseLinkedBearer(ctx context.Context, s session.Session) error {
	linked, err := gtpv2.NewEBIIE(s.EBI, 0)
	if err != nil {
		return err
	}
	reply, err := g.doBearerRequest(ctx, s, gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: s.SGWControl.TEID}, IEs: []gtpv2.IE{linked}})
	if err != nil {
		return err
	}
	if !confirmedLinkedRelease(reply, s) {
		return errors.New("pgwc: unconfirmed SGW linked bearer release")
	}
	return nil
}

// A correlated cause 64 with TEID zero means the S5 tunnel itself no longer
// exists (e.g. the accepted response was lost). A relayed remote rejection
// with the PGW tunnel's TEID does not prove that the SGW removed its PDN.
func confirmedLinkedRelease(m gtpv2.Message, s session.Session) bool {
	if !m.Header.HasTEID || m.Header.MessageType != gtpv2.MessageDeleteBearerResponse {
		return false
	}
	causes := gtpv2.FindAllIEs(m.IEs, gtpv2.IECause, 0)
	if len(causes) != 1 {
		return false
	}
	cause, err := causes[0].Cause()
	if err != nil {
		return false
	}
	if m.Header.TEID == 0 {
		return cause.Value == gtpv2.CauseContextNotFound
	}
	linked := gtpv2.FindAllIEs(m.IEs, gtpv2.IEEBI, 0)
	if m.Header.TEID != s.PGWControl.TEID || cause.Value != gtpv2.CauseRequestAccepted || len(linked) != 1 || len(gtpv2.FindAllIEs(m.IEs, gtpv2.IEBearerContext, 0)) != 0 {
		return false
	}
	ebi, err := linked[0].EBI()
	return err == nil && ebi == s.EBI
}
