//go:build linux

package xdpdev

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// Attach links an XDP program to a device. Native attachment never falls
// back to generic: a driver without native XDP (or a VLAN device) is an
// error, because generic XDP is slower than the TCX path it would replace.
func Attach(program *ebpf.Program, ifindex int, name, mode string) (link.Link, error) {
	var flags link.XDPAttachFlags
	switch mode {
	case AttachNative:
		flags = link.XDPDriverMode
	case AttachGeneric:
		flags = link.XDPGenericMode
	default:
		return nil, fmt.Errorf("xdpdev: unsupported XDP attachment %q", mode)
	}
	attached, err := link.AttachXDP(link.XDPOptions{Program: program, Interface: ifindex, Flags: flags})
	if err != nil {
		if mode == AttachNative {
			return nil, fmt.Errorf("interface %s has no native XDP (its driver lacks it, or it is a VLAN or other virtual device); use fast_path.mode: tcx, or xdp_attach: generic: %w", name, err)
		}
		return nil, fmt.Errorf("interface %s: generic XDP: %w", name, err)
	}
	return attached, nil
}
