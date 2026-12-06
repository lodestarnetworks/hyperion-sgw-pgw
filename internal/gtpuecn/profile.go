// Package gtpuecn contains the portable PGW-U's operator-declared ECN profile.
package gtpuecn

import (
	"fmt"
	"net/netip"
)

type Profile struct {
	Decapsulate     bool         `yaml:"decapsulate" json:"decapsulate"`
	NormalSGWUPeers []netip.Addr `yaml:"normal_sgwu_peers" json:"normal_sgwu_peers"`
}

func (p Profile) Enabled() bool { return p.Decapsulate || len(p.NormalSGWUPeers) > 0 }

func (p Profile) Validate(allowed []netip.Addr) error {
	if len(p.NormalSGWUPeers) == 0 {
		return nil
	}
	if !p.Decapsulate {
		return fmt.Errorf("gtpu_ecn: enable decapsulation before normal-mode encapsulation")
	}
	remaining := make(map[netip.Addr]struct{}, len(allowed))
	for _, peer := range allowed {
		remaining[peer] = struct{}{}
	}
	for _, peer := range p.NormalSGWUPeers {
		_, permitted := remaining[peer]
		if !peer.IsValid() || peer.Is4In6() || peer.Zone() != "" || !permitted {
			return fmt.Errorf("gtpu_ecn: normal_sgwu_peers contains an invalid, duplicate or unlisted SGW-U address %v", peer)
		}
		delete(remaining, peer)
	}
	return nil
}
