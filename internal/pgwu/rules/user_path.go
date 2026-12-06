package rules

import "net/netip"

// MonitorUserPaths indexes live sessions only on selected SGW-U next hops.
// Configure after WAL restore and before the worker accepts PFCP mutations.
func (s *Store) MonitorUserPaths(peers []netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.monitoredPaths = make(map[netip.Addr]map[uint64]netip.AddrPort, len(peers))
	for _, peer := range peers {
		s.monitoredPaths[peer] = make(map[uint64]netip.AddrPort)
	}
	for _, record := range s.byUP {
		if current := record.current.Load(); current != nil {
			s.indexMonitoredPaths(*current, true)
		}
	}
}

func (s *Store) indexMonitoredPaths(current Session, add bool) {
	if len(s.monitoredPaths) == 0 {
		return
	}
	for _, tunnel := range sessionRemoteTunnels(current) {
		owners := s.monitoredPaths[tunnel.IP]
		if owners == nil {
			continue
		}
		if add {
			owners[current.UPSEID] = current.ControlPeer
		} else {
			delete(owners, current.UPSEID)
		}
	}
}
func (s *Store) WithUserPathOwner(peer netip.Addr, fn func(netip.AddrPort)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, owner := range s.monitoredPaths[peer] {
		if owner.IsValid() {
			fn(owner)
			return
		}
	}
}
