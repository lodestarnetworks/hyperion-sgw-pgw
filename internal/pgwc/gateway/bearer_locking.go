package gateway

import "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"

// stateHold is a PDN's subscriber and session locks, which a PGW-initiated
// bearer procedure drops while it waits for the SGW, MME and UE.
//
// Those waits last up to the bearer procedure timeout and, for an ECM-IDLE
// UE, include paging. The UE's Service Request then reaches this PGW as a
// Modify Bearer for the same PDN (TS 23.401 clause 5.4.1 step 3), which must
// not queue behind the bearer procedure that caused it. The striped lock sets
// would also stall unrelated subscribers in the same stripe. Bearer
// procedures on one PDN are instead serialised by bearerProcedures, an
// exact-key lock that no other procedure takes.
type stateHold struct {
	g          *Gateway
	subscriber string
	id         uint64
	release    func()
}

func (g *Gateway) holdState(current session.Session) *stateHold {
	return g.holdPDN(current.ID, current.SubscriberKey)
}

func (g *Gateway) holdPDN(id uint64, subscriber string) *stateHold {
	h := &stateHold{g: g, subscriber: subscriber, id: id}
	h.relock()
	return h
}

func (h *stateHold) relock() {
	if h.release != nil {
		return
	}
	unlockSubscriber := h.g.subscriberLocks.lock(subscriberLockKey(h.subscriber))
	unlock := h.g.locks.lock(h.id)
	h.release = func() {
		unlock()
		unlockSubscriber()
	}
}

func (h *stateHold) unlock() {
	if h.release != nil {
		release := h.release
		h.release = nil
		release()
	}
}

// refresh re-reads the PDN after a remote wait. It fails when the PDN was
// deleted (or replaced) meanwhile.
func (h *stateHold) refresh() (session.Session, bool) {
	latest, ok := h.g.store.Find(h.id)
	if !ok || latest.SubscriberKey != h.subscriber {
		return session.Session{}, false
	}
	return latest, true
}

func (h *stateHold) refreshActive() (session.Session, bool) {
	s, ok := h.refresh()
	return s, ok && s.State == session.StateActive
}
