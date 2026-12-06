package gateway

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"net/netip"
)

// Worker has a dedicated S5-U endpoint, PFCP association and routed address pool.
// Admit holds admission open until the new session is committed to the WAL.
type Worker struct {
	UserIP     netip.Addr
	Plane      UserPlane
	Pool       *ipam.Pool
	PrefixPool *ipam.PrefixPool
	Admit      func() (release func(), ready bool)
}

type pdnLease struct {
	Owner  string
	Addr   netip.Addr
	Prefix netip.Prefix
}

func (w Worker) acquire(owner string, family uint8) (pdnLease, error) {
	l := pdnLease{Owner: owner}
	if family&gtpv2.PDNTypeIPv4 != 0 {
		if w.Pool == nil {
			return pdnLease{}, ipam.ErrExhausted
		}
		v4, err := w.Pool.Acquire(owner)
		if err != nil {
			return pdnLease{}, err
		}
		l.Addr = v4.Addr
	}
	if family&gtpv2.PDNTypeIPv6 != 0 {
		if w.PrefixPool == nil {
			w.release(l)
			return pdnLease{}, ipam.ErrExhausted
		}
		v6, err := w.PrefixPool.Acquire(owner)
		if err != nil {
			w.release(l)
			return pdnLease{}, err
		}
		l.Prefix = v6.Prefix
	}
	return l, nil
}

func (w Worker) release(l pdnLease) {
	if l.Addr.IsValid() {
		_ = w.Pool.Release(l.Owner, l.Addr)
	}
	if l.Prefix.IsValid() {
		_ = w.PrefixPool.Release(l.Owner, l.Prefix)
	}
}

func (g *Gateway) acquireWorker(profile APNProfile, owner string, family uint8) (Worker, pdnLease, func(), error) {
	workers := g.config.Workers
	if len(workers) == 0 {
		w := Worker{UserIP: g.config.PGWUUserIP, Plane: g.up, Pool: profile.Pool, PrefixPool: profile.PrefixPool}
		l, err := w.acquire(owner, family)
		return w, l, func() {}, err
	}
	first := g.nextWorker.Add(1) - 1
	for n := range workers {
		w := workers[(first+uint64(n))%uint64(len(workers))]
		release, ready := w.Admit()
		if !ready {
			continue
		}
		l, err := w.acquire(owner, family)
		if err == nil {
			return w, l, release, nil
		}
		release()
	}
	return Worker{}, pdnLease{}, nil, ipam.ErrExhausted
}

// On restore both the routed address block and the durable S5-U endpoint
// must belong to this worker before PFCP reconciliation may proceed.
func (g *Gateway) ownerPool(profile APNProfile, s session.Session) *Worker {
	w := &Worker{Pool: profile.Pool, PrefixPool: profile.PrefixPool}
	if len(g.byUserIP) > 0 {
		w = g.byUserIP[s.PGWUser.IP]
	}
	if w == nil {
		return nil
	}
	if s.UEIPv4.IsValid() && (w.Pool == nil || !w.Pool.Prefix().Contains(s.UEIPv4)) {
		return nil
	}
	if s.UEIPv6Prefix.IsValid() && (w.PrefixPool == nil || !w.PrefixPool.Prefix().Contains(s.UEIPv6Prefix.Addr())) {
		return nil
	}
	return w
}
func (g *Gateway) plane(s session.Session) UserPlane {
	if len(g.byUserIP) == 0 {
		return g.up
	}
	// Gateway.New validates every restored owner before opening S5.
	return g.byUserIP[s.PGWUser.IP].Plane
}

// Hold ownership until both the peer operation and the local state commit finish.
// Recovery disables admission before reading the authoritative session snapshot.
func (g *Gateway) admitOwner(s session.Session) (func(), bool) {
	if len(g.byUserIP) == 0 {
		return func() {}, true
	}
	return g.byUserIP[s.PGWUser.IP].Admit()
}
