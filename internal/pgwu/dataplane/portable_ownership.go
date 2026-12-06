package dataplane

import (
	"errors"
	"net/netip"
	"slices"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
)

// PortableOwnership is the immutable per-worker S5 and SGi configuration.
// Apply runs both before acknowledging PFCP and before enabling recovered rules.
type PortableOwnership struct {
	IPv4, IPv6     netip.Prefix
	Gateway, Local netip.Addr
	Peers          []netip.Addr
}

func (g PortableOwnership) Apply(_, next *rules.Session) error {
	if next == nil {
		return nil
	}
	if !udpstats.SupportsTransportMarking && next.HasTransportMarking() {
		return errors.New("PGW-U: per-datagram transport marking unavailable on this OS")
	}
	if a := next.UEIPv4; a.IsValid() && (!g.IPv4.Contains(a) || a == g.Gateway || a == g.IPv4.Addr() || !g.IPv4.Contains(a.Next())) {
		return errors.New("PGW-U: IPv4 lease outside the worker's usable pool")
	}
	if p := next.UEIPv6Prefix; p.IsValid() && (!g.IPv6.Contains(p.Addr()) || p.Bits() != 64) {
		return errors.New("PGW-U: delegated /64 outside worker aggregate")
	}
	owned := func(local, remote rules.Tunnel) bool {
		return local.IP == g.Local && slices.Contains(g.Peers, remote.IP)
	}
	if !owned(next.Local, next.Remote) {
		return errors.New("PGW-U: default bearer outside the worker's S5 endpoints")
	}
	for _, b := range next.DedicatedBearers {
		if !owned(b.Local, b.Remote) {
			return errors.New("PGW-U: dedicated bearer outside the worker's S5 endpoints")
		}
	}
	return nil
}
