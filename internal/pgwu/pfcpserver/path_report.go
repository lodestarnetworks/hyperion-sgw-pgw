package pfcpserver

import (
	"context"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/pathreport"
	"net/netip"
)

// The configured Sxb worker owns one controller and obtains the real CP endpoint
// from a rule currently forwarding to this SGW-U. Replay must already be complete.
func (s *Server) WithPathOwner(peer netip.Addr, fn func(echo.Owner)) {
	if len(s.config.AllowedCP) != 1 {
		return
	}
	s.recoveryMu.RLock()
	defer s.recoveryMu.RUnlock()
	s.associations.WithReconciled(s.config.AllowedCP, func(epoch uint64) {
		s.store.WithUserPathOwner(peer, func(owner netip.AddrPort) {
			if owner.Addr() == s.config.AllowedCP[0] {
				fn(echo.Owner{Controller: owner, Epoch: epoch})
			}
		})
	})
}
func (s *Server) ReportUserPath(parent context.Context, peer netip.Addr, owner echo.Owner, recovered bool, current func(func() error) error) error {
	ctx, cancel := context.WithTimeout(parent, tunnelErrorTimeout)
	defer cancel()
	return pathreport.Send(ctx, s.endpoint, s.associations, s.config.Advertise, peer, owner, recovered, func(fn func(echo.Owner)) { s.WithPathOwner(peer, fn) }, current)
}
