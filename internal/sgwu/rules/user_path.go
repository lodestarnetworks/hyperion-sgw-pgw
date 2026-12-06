package rules

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"net/netip"
)

// UserPath is an outer GTP-U next hop on one local interface.
type UserPath struct {
	Side DestinationInterface
	Peer netip.Addr
}
type PathOwner = echo.Owner

// MonitorUserPaths is configured before workers start. Keep an index only for
// the explicit probes; normal packet lookup does not depend on this index.
func (s *Store) MonitorUserPaths(paths []UserPath) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.monitoredPaths = make(map[UserPath]map[uint64]struct{}, len(paths))
	for _, p := range paths {
		s.monitoredPaths[p] = make(map[uint64]struct{})
	}
	for _, session := range s.byUP {
		s.indexUserPaths(*session, true)
	}
}
func (s *Store) indexUserPaths(session Session, add bool) {
	if len(s.monitoredPaths) == 0 {
		return
	}
	for _, pdr := range session.PDRs {
		far := session.FARs[pdr.FARID]
		if far.OuterHeader == nil || far.ApplyAction&ActionForward == 0 || far.ApplyAction&ActionDrop != 0 {
			continue
		}
		owners := s.monitoredPaths[UserPath{far.DestinationInterface, far.OuterHeader.IP}]
		if owners == nil {
			continue
		}
		if add {
			owners[session.UPSEID] = struct{}{}
		} else {
			delete(owners, session.UPSEID)
		}
	}
}

// WithUserPathSession supplies a session using this path in the supported
// single-controller profile, holding ownership across a short datagram write.
func (s *Store) WithUserPathSession(path UserPath, fn func(uint64)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for seid := range s.monitoredPaths[path] {
		fn(seid)
		return
	}
}
