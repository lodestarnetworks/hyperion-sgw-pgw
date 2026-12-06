package gateway

import (
	"context"
	"errors"
)

// ErrPolicyRestartBusy means another procedure owns the PDN; retry later.
var ErrPolicyRestartBusy = errors.New("pgwc: PDN busy, policy restart release deferred")

// ReleaseForPolicyRestart releases PDN connection id, whose Gx session policy
// the PCRF lost when it restarted, so that the UE reconnects and a new Gx
// session is established (TS 29.212 clause 4.5.21, TS 23.007 clause
// 17.1A.2): Delete Bearer Request for the default bearer with cause #8
// "Reactivation requested". Once the SGW confirms, the PDN is withdrawn as
// after an SGW restart: the Gx session ends, the PGW-U session is removed and
// the UE address freed. It returns nil without action when the PDN is gone or
// now belongs to another Gx session.
func (g *Gateway) ReleaseForPolicyRestart(ctx context.Context, id uint64, policy string) error {
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok || policy == "" || s.GxSessionID != policy {
		return nil
	}
	hold := g.holdState(s)
	s, ok = hold.refreshActive()
	hold.unlock()
	if !ok || s.GxSessionID != policy {
		return nil
	}
	if s.Switch != nil || s.RateCommand != nil {
		return ErrPolicyRestartBusy
	}
	release, ready := g.admitOwner(s)
	if !ready {
		return ErrPolicyRestartBusy
	}
	defer release()
	if !g.releaseForReactivation(ctx, s, hold) {
		return errors.New("pgwc: SGW did not confirm the release for reactivation")
	}
	g.emit(Event{Severity: "warning", Procedure: "pcrf-restart", Peer: bearerPeer(s), Message: "PDN connection released for reactivation: the PCRF lost its Gx session"})
	return nil
}
