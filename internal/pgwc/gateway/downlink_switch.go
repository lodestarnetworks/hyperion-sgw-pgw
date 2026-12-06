package gateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type downlinkSwitcher interface {
	RestoreGates(context.Context, pfcpclient.Session, pfcpclient.Establishment) error
	SupportsEndMarkers() bool
	SwitchDownlinks(context.Context, pfcpclient.Session, []pfcpclient.DownlinkMove) error
}

var errSwitchPending = errors.New("pgwc: SGW downlink switch pending")

// TS 23.401 5.5.1.1.3 and TS 29.244 5.3.2. The two exact PDN procedure
// locks serialize policy, restart withdrawal and retries. No striped lock is
// held over Sxb. An unconfirmed earlier send can never be undone on a guess.
func (g *Gateway) switchBearer(ctx context.Context, peer netip.AddrPort, seen session.Session, target session.FTEID, proof gtpv2.FTEID, updates []modifyBearerUpdate) *gtpv2.Message {
	failure := func(cause uint8, reason error) *gtpv2.Message {
		g.reject("modify-bearer", peer, reason.Error())
		return failureResponse(gtpv2.MessageModifyBearerResponse, target.TEID, cause, seen.EBI)
	}
	defer g.policyReleases.Lock(seen.ID)()
	defer g.bearerProcedures.Lock(seen.ID)()
	unlock := g.locks.lock(seen.ID)
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	current, ok := g.store.Find(seen.ID)
	if !ok || current.State != session.StateActive {
		return failure(gtpv2.CauseContextNotFound, session.ErrNotFound)
	}
	invalid := uint8(gtpv2.CauseRequestRejected)
	if current.Switch != nil {
		invalid = gtpv2.CauseSystemFailure
	}
	if target.IP != peer.Addr() || target.TEID == 0 || len(updates) != 1+len(current.DedicatedBearers) {
		return failure(invalid, errSwitchPending)
	}
	if current.BearerCommand != nil || current.RateCommand != nil {
		return failure(gtpv2.CauseSystemFailure, errors.New("dedicated bearer command in progress"))
	}
	intent := &session.DownlinkSwitch{SGWCommandSender: proof, Control: target, Bearers: make(map[uint8]session.FTEID, len(updates))}
	ebis := make([]uint8, 0, len(updates))
	for _, u := range updates {
		_, dedicated := current.DedicatedBearers[u.ebi]
		if !u.hasRemote || u.remote.TEID == 0 || (u.ebi != current.EBI && !dedicated) {
			return failure(invalid, errors.New("incomplete relocation target"))
		}
		intent.Bearers[u.ebi] = tunnelFTEID(u.remote)
		ebis = append(ebis, u.ebi)
	}
	if g.switchPeerMarking(current.SGWControl.IP, target.IP) {
		return failure(gtpv2.CauseSystemFailure, errors.New("SGW restart withdrawal in progress"))
	}
	fresh := current.Switch == nil
	_, pendingRate := g.pendingAPNRate(current.GxSessionID)
	switch {
	case !fresh:
		if current.Switch.SGWCommandSender != proof || current.Switch.Control != target || !maps.Equal(current.Switch.Bearers, intent.Bearers) {
			return failure(gtpv2.CauseSystemFailure, errSwitchPending)
		}
	case current.SGWControl == target:
		if current.SGWCommandSender != proof {
			return failure(gtpv2.CauseSystemFailure, errSwitchPending)
		}
		for ebi, want := range intent.Bearers {
			if downlinkRemote(current, ebi) != want {
				return failure(gtpv2.CauseSystemFailure, errSwitchPending)
			}
		}
		g.counters.modifyAccepted.Add(1)
		return modifyBearerSuccess(target.TEID, ebis, current, true)
	case current.SGWControl != seen.SGWControl || target.IP == current.SGWControl.IP:
		return failure(gtpv2.CauseSystemFailure, errSwitchPending)
	case pendingRate || g.releasingPolicy(current) || current.DefaultRule.Pending:
		return failure(gtpv2.CauseSystemFailure, errors.New("pending policy operation"))
	}
	release, ready := g.admitOwner(current)
	if !ready {
		return failure(gtpv2.CauseSystemFailure, errors.New("relocation worker is reconciling"))
	}
	defer release()
	plane, available := g.plane(current).(downlinkSwitcher)
	if !available || !plane.SupportsEndMarkers() {
		if fresh {
			return failure(gtpv2.CauseServiceNotSupported, pfcpclient.ErrEndMarkersUnavailable)
		}
		return failure(gtpv2.CauseSystemFailure, pfcpclient.ErrEndMarkersUnavailable)
	}
	if fresh {
		var err error
		current, err = g.store.Update(current.ID, current.Revision, func(s *session.Session) error { s.Switch = intent; return nil })
		if err != nil {
			return failure(gtpv2.CauseSystemFailure, err)
		}
	}
	unlock()
	unlock = nil
	next, definite, err := g.resolveDownlinkSwitch(ctx, current, plane, fresh)
	if err != nil {
		if definite {
			return failure(gtpv2.CauseRequestRejected, err)
		}
		return failure(gtpv2.CauseSystemFailure, err)
	}
	g.counters.modifyAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "modify-bearer", Peer: peer, Message: fmt.Sprintf("confirmed inter-SGW switch for %d bearers", len(ebis))})
	return modifyBearerSuccess(target.TEID, ebis, next, true)
}

func (g *Gateway) switchPeerMarking(source, target netip.Addr) bool {
	for _, addr := range []netip.Addr{source, target} {
		if gate := g.peers[addr]; gate != nil && gate.unfinished.Load() {
			return true
		}
	}
	return false
}

func downlinkRemote(s session.Session, ebi uint8) session.FTEID {
	if ebi == s.EBI {
		return s.SGWUser
	}
	return s.DedicatedBearers[ebi].SGWUser
}

func applySwitchTarget(s *session.Session) {
	intent := s.Switch
	for ebi, remote := range intent.Bearers {
		if ebi == s.EBI {
			s.SGWUser = remote
			continue
		}
		b := s.DedicatedBearers[ebi]
		b.SGWUser = remote
		s.DedicatedBearers[ebi] = b
	}
	s.SGWControl = intent.Control
	s.SGWCommandSender = intent.SGWCommandSender
	s.Switch = nil
}

// resolveDownlinkSwitch is called under the exact PDN locks. Before a first
// positive rejection only the old path may exist. After a lost response only
// a confirmed absolute target or a positively missing context can settle it.
func (g *Gateway) resolveDownlinkSwitch(ctx context.Context, s session.Session, plane downlinkSwitcher, fresh bool) (session.Session, bool, error) {
	// A positively lost UP context is always first rebuilt with closed gates.
	if s.Switch.Restore == session.SwitchRestoreClosed {
		return g.restoreSwitch(ctx, s, plane)
	}
	up := userPlaneSession(s)
	ebis := append([]uint8{s.EBI}, sortedDedicatedEBIs(s)...)
	moves := make([]pfcpclient.DownlinkMove, 0, len(ebis))
	for _, ebi := range ebis {
		dest := s.Switch.Bearers[ebi]
		if dest == downlinkRemote(s, ebi) {
			continue
		}
		far := up.DefaultRules.DownlinkFAR
		if ebi != s.EBI {
			far = s.DedicatedBearers[ebi].Rules.DownlinkFAR
		}
		moves = append(moves, pfcpclient.DownlinkMove{FAR: far, Remote: pfcpclient.Tunnel{TEID: dest.TEID, IP: dest.IP}})
	}
	// A control-only transfer has no changed path and needs no marker. Include
	// one unchanged FAR to confirm/claim the retained session on warm replay.
	if len(moves) == 0 {
		moves = append(moves, pfcpclient.DownlinkMove{FAR: up.DefaultRules.DownlinkFAR, Remote: up.Remote})
	}
	op, cancel := g.operationContext(ctx)
	err := plane.SwitchDownlinks(op, up, moves)
	cancel()
	if err != nil {
		var rejected *pfcpclient.SwitchRejected
		explicit := errors.As(err, &rejected)
		switch {
		case fresh && (explicit || errors.Is(err, pfcpclient.ErrEndMarkersUnavailable)):
			_, rollbackErr := g.store.Update(s.ID, s.Revision, func(n *session.Session) error { n.Switch = nil; return nil })
			return session.Session{}, rollbackErr == nil, errors.Join(err, rollbackErr)
		case !fresh && explicit && rejected.Cause == pfcp.CauseSessionNotFound:
			s, err = g.store.Update(s.ID, s.Revision, func(n *session.Session) error { n.Switch.Restore = session.SwitchRestoreClosed; return nil })
			if err != nil {
				return session.Session{}, false, err
			}
			return g.restoreSwitch(ctx, s, plane)
		default:
			return session.Session{}, false, err
		}
	}
	if s.Switch.Restore == session.SwitchRestoreGates {
		return g.activateSwitch(ctx, s, plane)
	}
	return g.finishSwitch(s)
}
func (g *Gateway) finishSwitch(s session.Session) (session.Session, bool, error) {
	next, err := g.store.Update(s.ID, s.Revision, func(n *session.Session) error { applySwitchTarget(n); return nil })
	return next, false, err
}

// targetPlan uses a private store snapshot. Its bearer maps do not alias
// the source picture or the durable pending intent.
func (g *Gateway) targetPlan(s session.Session) (pfcpclient.Establishment, error) {
	desired, ok := g.store.Find(s.ID)
	if !ok || desired.Revision != s.Revision || desired.Switch == nil {
		return pfcpclient.Establishment{}, session.ErrConflict
	}
	applySwitchTarget(&desired)
	return userPlaneEstablishment(desired)
}
func (g *Gateway) establishClosedTarget(ctx context.Context, s session.Session) (pfcpclient.Session, error) {
	plan, err := g.targetPlan(s)
	if err != nil {
		return pfcpclient.Session{}, err
	}
	plan.Quarantined = true
	// A rebuilt charged session starts with closed quotas (TS 29.244
	// clause 5.2.2.2); the OCS re-authorises it.
	charged := g.chargingRebuild(&plan, s)
	op, cancel := g.operationContext(ctx)
	defer cancel()
	restored, err := g.plane(s).Establish(op, plan)
	if err != nil {
		return pfcpclient.Session{}, &targetRestoreError{err}
	}
	if restored.UPSEID == 0 || restored.CPSEID != s.PFCPControlSEID {
		return pfcpclient.Session{}, errors.New("pgwc: uncorrelated gated target establishment")
	}
	if charged {
		g.config.Credit.Reauthorise(s.PFCPControlSEID)
	}
	return restored, nil
}

// A replay of the closed establishment is absolute. Even after the reply
// is lost, a replacement session cannot forward until we know its UP-SEID.
func (g *Gateway) restoreSwitch(ctx context.Context, s session.Session, plane downlinkSwitcher) (session.Session, bool, error) {
	restored, err := g.establishClosedTarget(ctx, s)
	if err != nil {
		return session.Session{}, false, err
	}
	s, err = g.store.ReconcilePFCPUserSEID(s.ID, s.Revision, restored.UPSEID)
	if err != nil {
		return session.Session{}, false, err
	}
	s, err = g.store.Update(s.ID, s.Revision, func(n *session.Session) error { n.Switch.Restore = session.SwitchRestoreGates; return nil })
	if err != nil {
		return session.Session{}, false, err
	}
	return g.activateSwitch(ctx, s, plane)
}
func (g *Gateway) activateSwitch(ctx context.Context, s session.Session, plane downlinkSwitcher) (session.Session, bool, error) {
	plan, err := g.targetPlan(s)
	if err != nil {
		return session.Session{}, false, err
	}
	op, cancel := g.operationContext(ctx)
	err = plane.RestoreGates(op, userPlaneSession(s), plan)
	cancel()
	if err != nil {
		return session.Session{}, false, err
	}
	return g.finishSwitch(s)
}

// NoAssociation from a target Establish after positive absence can defer this
// PDN to the post-Association-Update round. No other error authorizes that.
type targetRestoreError struct{ error }

func (e *targetRestoreError) Unwrap() error { return e.error }

func (g *Gateway) replaySwitch(ctx context.Context, id uint64, completed bool) (replay.Outcome, error) {
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok {
		return replay.Gone, nil
	}
	if s.State != session.StateActive {
		return replay.Failed, session.ErrConflict
	}
	if s.Switch == nil {
		return replay.Failed, session.ErrConflict
	}
	if g.switchPeerMarking(s.SGWControl.IP, s.Switch.Control.IP) {
		return replay.Failed, errors.New("SGW restart withdrawal in progress")
	}
	plane, available := g.plane(s).(downlinkSwitcher)
	if !available || !plane.SupportsEndMarkers() {
		return replay.Failed, pfcpclient.ErrEndMarkersUnavailable
	}
	_, _, err := g.resolveDownlinkSwitch(ctx, s, plane, false)
	if err == nil {
		return replay.Replayed, nil
	}
	var restoration *targetRestoreError
	if errors.As(err, &restoration) {
		return replay.Classify(restoration.error, completed, nil), err
	}
	return replay.Failed, err
}

// ReconcileAssociation includes the post-update replay of positively absent
// sessions. Independent workers each own a separate round and admission gate.
func (g *Gateway) ReconcileAssociation(ctx context.Context, worker netip.Addr, complete func(context.Context) error) (int, error) {
	hasMarkerProfile := false
	for _, profile := range g.profiles {
		if profile.InterSGWEndMarkers {
			hasMarkerProfile = true
			break
		}
	}
	if !hasMarkerProfile {
		count, err := g.ReconcileWorker(ctx, worker)
		if err != nil {
			return count, err
		}
		op, cancel := g.operationContext(ctx)
		defer cancel()
		return count, complete(op)
	}
	var round replay.Round
	var ids []uint64
	for _, s := range g.store.Snapshot() {
		if !worker.IsValid() || worker == s.PGWUser.IP {
			ids = append(ids, s.ID)
		}
	}
	round.Begin(ids)
	first, err := round.Run(ctx, g.config.ReconcileWorkers, g.replaySession)
	count := first.Present + first.Replayed
	if err != nil {
		return count, err
	}
	op, cancel := g.operationContext(ctx)
	err = complete(op)
	cancel()
	if err != nil {
		return count, err
	}
	round.Complete()
	second, err := round.Run(ctx, g.config.ReconcileWorkers, g.replaySession)
	count += second.Present + second.Replayed
	if err == nil && second.Pending != 0 {
		err = fmt.Errorf("pgwc: %d sessions still pending after association update", second.Pending)
	}
	return count, err
}
