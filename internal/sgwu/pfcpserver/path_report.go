package pfcpserver

import (
	"context"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/pathreport"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// WithPathOwner holds the association and forwarding rule stable during a
// short operation. The opt-in profile requires one controlling node.
func (s *Server) WithPathOwner(path rules.UserPath, fn func(rules.PathOwner)) {
	if len(s.config.AllowedCP) != 1 {
		return
	}
	s.recoveryMu.RLock()
	defer s.recoveryMu.RUnlock()
	s.associations.WithReconciled(s.config.AllowedCP, func(epoch uint64) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		s.store.WithUserPathSession(path, func(seid uint64) {
			if owner, ok := s.sessionOwner[seid]; ok && owner.Addr() == s.config.AllowedCP[0] {
				fn(rules.PathOwner{Controller: owner, Epoch: epoch})
			}
		})
	})
}
func (s *Server) ReportUserPath(parent context.Context, path rules.UserPath, owner rules.PathOwner, recovered bool, current func(func() error) error) error {
	ctx, cancel := context.WithTimeout(parent, s.config.ReportTimeout)
	defer cancel()
	return pathreport.Send(ctx, s.endpoint, s.associations, s.config.Advertise, path.Peer, owner, recovered, func(fn func(rules.PathOwner)) { s.WithPathOwner(path, fn) }, current)
}
