package gateway

import "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"

// stateHold is a PDN's subscriber and session locks, which a PGW-initiated
// bearer procedure drops while it waits for the MME and the UE.
//
// For an ECM-IDLE UE the MME pages before it answers (TS 23.401 clause 5.4.1
// step 3), and the UE's Service Request reaches this SGW as a Modify Bearer
// for the same subscriber. Holding the locks across that wait made the Modify
// Bearer queue behind the very procedure that caused it until the bearer
// procedure timed out, and the striped lock sets stalled unrelated
// subscribers in the same stripe as well. Bearer procedures on one PDN are
// instead serialised by bearerProcedures, an exact-key lock that no other
// procedure takes.
type stateHold struct {
	g          *Gateway
	subscriber string
	id         uint64
	release    func()
}

func (g *Gateway) holdState(current session.Session) *stateHold {
	h := &stateHold{g: g, subscriber: current.SubscriberKey, id: current.ID}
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
