package gateway

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// releaseFailedPath releases the PDN connections behind an S5 path to an SGW
// that stayed down for PathFailureReleaseAfter (TS 23.007 clause 20). They are
// marked for withdrawal exactly as after an SGW restart, durably in the
// session WAL, and the per-worker withdrawal loop ends each Gx session,
// removes the PGW-U session and frees the UE address. The SGW cannot be told
// over a failed path; it releases its side through its own path failure
// handling, or learns of the loss from cause "Context not found". It reports
// whether every PDN connection was marked.
func (g *Gateway) releaseFailedPath(_ context.Context, sgw netip.Addr) bool {
	gate := g.peers[sgw]
	if gate == nil {
		return true
	}
	// The same exclusive gate as a restart mark: no request from this SGW is
	// admitted half-way through the marking.
	gate.Lock()
	defer gate.Unlock()
	marked, failed := 0, 0
	for _, id := range g.store.IDsForSGW(sgw) {
		unlock := g.locks.lock(id)
		live, ok := g.store.Find(id)
		if ok && live.State != session.StateDeleting && (live.SGWControl.IP == sgw || live.Switch != nil && live.Switch.Control.IP == sgw) {
			if _, err := g.store.Update(live.ID, live.Revision, func(n *session.Session) error { n.State = session.StateDeleting; return nil }); err != nil {
				failed++
			} else {
				g.withdrawals[live.PGWUser.IP].Store(live.ID, struct{}{})
				marked++
			}
		}
		unlock()
	}
	g.counters.pathReleases.Add(1)
	g.counters.pathReleasedPDNs.Add(uint64(marked))
	g.counters.pathReleaseFailures.Add(uint64(failed))
	event := Event{Severity: "warning", Procedure: "path", Peer: netip.AddrPortFrom(sgw, 2123),
		Message: fmt.Sprintf("S5 path still down after %s: withdrawing %d PDN connections", g.config.PathFailureReleaseAfter, marked)}
	if failed > 0 {
		event.Severity = "error"
		event.Message += fmt.Sprintf("; %d could not be marked and will be retried", failed)
	}
	g.emit(event)
	return failed == 0
}
