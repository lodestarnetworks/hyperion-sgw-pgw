package gateway

import (
	"sync"
	"time"
)

// ddnHoldTime bounds how long one Downlink Data Notification covers a UE. It
// spans the MME's paging attempts; after it, new downlink data pages again, in
// case the MME gave up without a Downlink Data Notification Failure Indication.
const ddnHoldTime = 10 * time.Second

// ddnGate applies TS 23.401 clause 5.3.4.3 per UE: once the SGW has sent a
// Downlink Data Notification, further downlink data for that UE is buffered
// without a new notification, unless it arrives on a bearer with a higher ARP
// priority (a lower ARP priority level) than the one already notified.
//
// A UE is identified by its SGW S11 TEID, which every PDN connection of the
// UE on this SGW shares.
type ddnGate struct {
	mu      sync.Mutex
	pending map[uint32]ddnNotified
	// A failure and a release use the owning MME's sequence space.
	idle map[uint32]idlePagingWindow
}

type idlePagingWindow struct {
	sequence      uint32
	notifications uint8 // saturates at two: the failure carries no DDN correlation ID
}

type ddnNotified struct {
	target pagingRequestKey
	arp    uint8
	sent   time.Time
}

func newDDNGate() *ddnGate {
	return &ddnGate{pending: make(map[uint32]ddnNotified), idle: make(map[uint32]idlePagingWindow)}
}

// admit reports whether a DDN for a bearer with this ARP priority level may be
// sent now, and records it when it may.
func (g *ddnGate) admit(ue uint32, target pagingRequestKey, arp uint8, now time.Time) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if current, ok := g.pending[ue]; ok && now.Sub(current.sent) < ddnHoldTime && arp >= current.arp {
		return false
	}
	if window, ok := g.idle[ue]; ok && window.notifications < 2 {
		window.notifications++
		g.idle[ue] = window
	}
	g.pending[ue] = ddnNotified{target: target, arp: arp, sent: now}
	g.sweepLocked(now)
	return true
}

// cancel removes only this failed transaction's hold. A higher-priority DDN
// from a sibling PDN can already own the UE-wide gate.
func (g *ddnGate) cancel(ue uint32, sent time.Time) {
	if g == nil {
		return
	}
	g.mu.Lock()
	if current, ok := g.pending[ue]; ok && current.sent.Equal(sent) {
		delete(g.pending, ue)
	}
	g.mu.Unlock()
}

func (g *ddnGate) sweepLocked(now time.Time) {
	if len(g.pending) < 1024 {
		return
	}
	for ue, current := range g.pending {
		if now.Sub(current.sent) >= ddnHoldTime {
			delete(g.pending, ue)
		}
	}
}

// released establishes a fresh boundary for a failure indication. The older
// MME deployed here increments a 24-bit sequence; modern GTPv2 implementations
// reserve the high bit for commands and wrap after 23 bits. Using the low 23
// bits orders either convention when the distance is less than half its range.
func (g *ddnGate) released(ue, sequence uint32) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.pending, ue)
	g.idle[ue] = idlePagingWindow{sequence: sequence}
}

func (g *ddnGate) forget(ue uint32) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.pending, ue)
	delete(g.idle, ue)
}

// consumeFailure processes an indication only during a recent DDN episode
// following a confirmed release, and only once in the MME's sequence space.
func (g *ddnGate) consumeFailure(ue, sequence uint32, now time.Time) (pagingRequestKey, bool) {
	if g == nil {
		return pagingRequestKey{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	window, released := g.idle[ue]
	episode, pending := g.pending[ue]
	distance := (sequence - window.sequence) & 0x7fffff
	if !released || window.notifications != 1 || !pending || now.Sub(episode.sent) >= ddnHoldTime || distance == 0 || distance >= 0x400000 {
		return pagingRequestKey{}, false
	}
	g.idle[ue] = idlePagingWindow{sequence: sequence}
	delete(g.pending, ue)
	return episode.target, true
}
