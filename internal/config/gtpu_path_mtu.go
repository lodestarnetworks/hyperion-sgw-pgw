package config

import (
	"errors"
	"fmt"
)

// GTPUPathMTU declares the minimum usable outer IP packet size on the relevant
// GTP-U legs. A declaration describes the path budget, not its address binding.
// If both address families are provisioned, the smaller inner budget wins.
type GTPUPathMTU struct {
	IPv4 *uint16 `json:"ipv4,omitempty" yaml:"ipv4,omitempty"`
	IPv6 *uint16 `json:"ipv6,omitempty" yaml:"ipv6,omitempty"`
	// Extra encapsulation or header bytes not already deducted from the path.
	ExtraOverhead uint16 `json:"extraOverhead,omitempty" yaml:"extra_overhead,omitempty"`
}

func (p *GTPUPathMTU) innerMTU(configured, legacyMax uint32) (uint32, error) {
	const minimumInner = 1280 // Shared worker also advertises an IPv6 link MTU.
	const defaultInner = 1400
	maximum := legacyMax
	if p != nil {
		if p.IPv4 == nil && p.IPv6 == nil {
			return 0, errors.New("gtpu_path_mtu requires an IPv4 or IPv6 path size")
		}
		// All qualified PGW-U backends support at most this UE link MTU.
		maximum = min(maximum, 1452)
		for _, path := range []struct {
			mtu      *uint16
			name     string
			overhead int
		}{{p.IPv4, "ipv4", 20 + 8 + 8}, {p.IPv6, "ipv6", 40 + 8 + 8}} {
			if path.mtu == nil {
				continue
			}
			available := int(*path.mtu) - path.overhead - int(p.ExtraOverhead)
			if available < minimumInner {
				return 0, fmt.Errorf("gtpu_path_mtu.%s of %d bytes leaves %d for the UE link after encapsulation; at least %d required", path.name, *path.mtu, available, minimumInner)
			}
			maximum = min(maximum, uint32(available))
		}
	}
	if configured == 0 {
		return min(defaultInner, maximum), nil
	}
	if configured < minimumInner || configured > maximum {
		return 0, fmt.Errorf("configured MTU %d outside permitted range %d..%d", configured, minimumInner, maximum)
	}
	return configured, nil
}

// CheckWorkerMTU validates a separate worker's effective RA/TUN/device MTU
// against this controller's declared path. An unset budget still permits the
// worker's supported range.
func (p *GTPUPathMTU) CheckWorkerMTU(worker uint32) error {
	_, err := p.innerMTU(worker, 1452)
	if err != nil {
		return fmt.Errorf("PGW-U link MTU for the PGW-C path: %w", err)
	}
	return nil
}
