package gateway

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// releaseFailedPath releases every PDN connection that depends on a GTP-C path
// that stayed down for PathFailureReleaseAfter (TS 23.007 clause 20). After an
// S11 failure each PDN connection is deleted at its PGW (Delete Session
// Request), so the PGW frees the UE address and Gx session. After an S5
// failure the MME is asked to release each default bearer with cause
// "Reactivation requested" (TS 29.274 clause 7.2.9.2), so the UE
// re-establishes the PDN connection. It reports whether every PDN connection
// was released.
func (g *Gateway) releaseFailedPath(ctx context.Context, key peerKey) bool {
	owns := func(current session.Session) bool {
		if key.side == 0 {
			return current.MMEControl.IP.Unmap() == key.node
		}
		return current.PGWControl.IP.Unmap() == key.node
	}
	purged := make([]session.Session, 0)
	failed := 0
	for _, current := range g.store.Snapshot() {
		if !owns(current) {
			continue
		}
		unlock := g.locks.lock(current.ID)
		latest, found := g.store.Find(current.ID)
		// An inter-MME relocation may have moved the PDN since the snapshot,
		// and a prepared SGW transfer is settled by its own procedure.
		if !found || !owns(latest) || latest.Relocation == session.RelocationPrepared {
			unlock()
			continue
		}
		if err := g.releasePDN(ctx, latest); err != nil {
			failed++
			unlock()
			continue
		}
		unlock()
		purged = append(purged, latest)
	}
	g.counters.pathReleases.Add(1)
	g.counters.pathReleasedPDNs.Add(uint64(len(purged)))
	g.counters.pathReleaseFailures.Add(uint64(failed))
	name := "S11"
	if key.side == 1 {
		name = "S5"
	}
	event := Event{Severity: "warning", Procedure: "path", Peer: netip.AddrPortFrom(key.node, gtpControlPort),
		Message: fmt.Sprintf("%s path still down after %s: released %d PDN connections", name, g.config.PathFailureReleaseAfter, len(purged))}
	if failed > 0 {
		event.Severity = "error"
		event.Message += fmt.Sprintf("; %d could not be released and will be retried", failed)
	}
	g.emit(event)
	g.notifyAfterPeerLoss(ctx, key.side, purged, "a path failure")
	return failed == 0
}
