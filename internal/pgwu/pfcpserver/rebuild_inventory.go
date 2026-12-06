package pfcpserver

import (
	"net/netip"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

// Retain only the immutables used for an in-place Store.Reconcile. Forwarding
// and QoS rules are owned by the controller and can legitimately be newer.
type purgedPath struct {
	ipv4  netip.Addr
	ipv6  netip.Prefix
	local rules.Tunnel
}

func pathOf(session rules.Session) purgedPath {
	return purgedPath{ipv4: session.UEIPv4, ipv6: session.UEIPv6Prefix, local: session.Local}
}

type rebuildInventory struct {
	mu       sync.Mutex
	paths    map[uint64]purgedPath // CP F-SEID to original UE and S5-U receive tunnel
	reserved int
}

// Called under the exclusive recovery lock. Outstanding entitlements survive
// a second outage during reconstruction. Across all configured controllers,
// reserve at most one worker capacity of immutable session identities.
func (s *Server) reserveRebuild(peer netip.Addr, removed int) *rebuildInventory {
	available := s.store.Capacity()
	for other, binding := range s.bindings {
		if other != peer && binding.rebuild != nil {
			available -= binding.rebuild.reserved
		}
	}
	prior := s.bindings[peer].rebuild
	needed := removed
	if prior != nil {
		needed += len(prior.paths)
	}
	if needed == 0 || needed > available {
		return nil
	}
	saved := &rebuildInventory{paths: make(map[uint64]purgedPath, needed), reserved: needed}
	if prior != nil {
		for k, v := range prior.paths {
			saved.paths[k] = v
		}
	}
	return saved
}
