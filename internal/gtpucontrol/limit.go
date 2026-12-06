// Package gtpucontrol bounds user-plane control work performed on qualified peers.
package gtpucontrol

import (
	"net/netip"
	"sync"
	"time"
)

// PeerLimit is used only after the caller's configured address allowlist.
// Its key space is therefore bounded by configuration, independently of TEIDs.
type PeerLimit struct {
	mu   sync.Mutex
	next map[netip.Addr]time.Time
}

func (l *PeerLimit) Allow(peer netip.Addr, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.next[peer]) {
		return false
	}
	if l.next == nil {
		l.next = make(map[netip.Addr]time.Time)
	}
	l.next[peer] = now.Add(100 * time.Millisecond)
	return true
}
