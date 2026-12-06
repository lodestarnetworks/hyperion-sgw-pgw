package gateway

import (
	"context"
	"fmt"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// SGW-U failure without restart (TS 23.007 clause 16.1A.4; a lost Sxa path
// is handled the same way, clause 20.2.9.1). The SGW-C may restore the Sx
// sessions on an alternative SGW-U that takes over the failed one's
// addresses; this deployment has no such address takeover. Instead, once an
// SGW-U's association has stayed lost for UserPlaneFailoverAfter while
// another SGW-U is associated, the SGW-C releases the PDN connections placed
// on it, so each UE reconnects and is placed on an SGW-U that works:
//   - the PDN is removed here first, durably, without PFCP: the SGW-U is
//     unreachable, and the Association Update after it comes back makes it
//     drop what was not replayed;
//   - the PGW gets Delete Session Request, freeing the UE address and the
//     PCRF session;
//   - the MME gets Delete Bearer Request for the default bearer with cause
//     #8 "Reactivation requested" (TS 29.274 clause 7.2.9.2), so the UE
//     re-establishes the PDN connection at once.
//
// Remote requests are sent without the striped locks. Releases are paced,
// and stop as soon as the SGW-U is associated again: its replay loop then
// restores the PDN connections that are left.
const defaultUserPlaneFailoverRate = 20

func (g *Gateway) runUserPlaneFailover(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			g.failOverUserPlanes(ctx, now)
		}
	}
}

// failOverUserPlanes checks every SGW-U once and returns how many lost ones
// it scanned for PDN connections to release. A scan copies the whole session
// store, so a lost SGW-U that a scan has emptied is skipped until it has
// been associated again.
func (g *Gateway) failOverUserPlanes(ctx context.Context, now time.Time) (scanned int) {
	for _, p := range g.planes.list {
		if p.lostFor(now) < g.config.UserPlaneFailoverAfter || p.emptied || !g.planes.anotherAssociated(p) {
			continue
		}
		g.releaseLostUserPlane(ctx, p)
		scanned++
	}
	return scanned
}

func planeAssociated(p *userPlane) bool {
	status, ok := p.Plane.(UserPlaneStatus)
	if !ok {
		return true
	}
	_, associated := status.Association()
	return associated
}

// lostFor returns how long p's association has been lost; zero while
// associated. Only failOverUserPlanes calls it, from the failover loop.
func (p *userPlane) lostFor(now time.Time) time.Duration {
	if planeAssociated(p) {
		p.downSince, p.emptied = time.Time{}, false
		return 0
	}
	if p.downSince.IsZero() {
		p.downSince = now
	}
	return now.Sub(p.downSince) + time.Nanosecond
}

func (u *userPlanes) anotherAssociated(lost *userPlane) bool {
	for _, p := range u.list {
		if p != lost && !p.Drain && planeAssociated(p) {
			return true
		}
	}
	return false
}

func (g *Gateway) releaseLostUserPlane(ctx context.Context, p *userPlane) {
	rate := g.config.UserPlaneFailoverRate
	if rate <= 0 {
		rate = defaultUserPlaneFailoverRate
	}
	pace := time.NewTicker(time.Second / time.Duration(rate))
	defer pace.Stop()
	released, failed, left := 0, 0, 0
	interrupted := false
	for _, current := range g.store.Snapshot() {
		if g.planes.of(current) != p {
			continue
		}
		if planeAssociated(p) {
			interrupted = true
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-pace.C:
		}
		done, err := g.releaseFromLostUserPlane(ctx, current.ID, p)
		switch {
		case err != nil:
			failed++
			p.failoverFailures.Add(1)
			g.emit(Event{Severity: "warning", Procedure: "user-plane-failover", Subscriber: current.SubscriberKey, Message: err.Error()})
		case done:
			released++
		}
		// A failed release, or an SGW relocation in progress, keeps the
		// PDN connection on p for the next scan.
		if still, ok := g.store.Find(current.ID); ok && g.planes.of(still) == p {
			left++
		}
	}
	p.emptied = !interrupted && left == 0
	if released+failed > 0 {
		g.emit(Event{Severity: "warning", Procedure: "user-plane-failover",
			Message: fmt.Sprintf("SGW-U %s lost for %s: released %d PDN connections for reactivation, %d failed, %d left on it", p.Name, g.config.UserPlaneFailoverAfter, released, failed, left)})
	}
}

// releaseFromLostUserPlane releases PDN connection id of lost SGW-U p and
// reports whether it did. It leaves alone a PDN that is gone, no longer on p
// or in a prepared SGW relocation.
func (g *Gateway) releaseFromLostUserPlane(ctx context.Context, id uint64, p *userPlane) (bool, error) {
	current, ok := g.store.Find(id)
	if !ok || g.planes.of(current) != p || current.Relocation == session.RelocationPrepared {
		return false, nil
	}
	hold := g.holdState(current)
	latest, ok := hold.refresh()
	if !ok || g.planes.of(latest) != p || latest.Relocation == session.RelocationPrepared {
		hold.unlock()
		return false, nil
	}
	if err := g.store.DeleteAfterUserPlaneLoss(latest.ID, latest.Revision); err != nil {
		hold.unlock()
		return false, fmt.Errorf("SGW-U %s failover: local release failed: %w", p.Name, err)
	}
	g.paging.purgeSession(latest.ID)
	g.releaseIDs(latest)
	hold.unlock()
	p.failoverReleases.Add(1)
	if err := g.deletePDNAtPGW(ctx, latest); err != nil {
		g.counters.restartNotifyFailures.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "user-plane-failover", Subscriber: latest.SubscriberKey, Message: "PGW was not told about a PDN released after an SGW-U loss: " + err.Error()})
	}
	if err := g.deletePDNAtMME(ctx, latest); err != nil {
		g.counters.restartNotifyFailures.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "user-plane-failover", Subscriber: latest.SubscriberKey, Message: "MME was not told about a PDN released after an SGW-U loss: " + err.Error()})
	}
	return true, nil
}
