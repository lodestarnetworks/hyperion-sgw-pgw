// Package xdpdev decides which network devices an XDP fast path may redirect
// frames to, and keeps an XDP devmap holding exactly those devices.
//
// A native XDP redirect hands the frame to the target driver's
// ndo_xdp_xmit after the program has returned. A target without it (a VLAN
// device, a driver without XDP, or a veth whose peer has neither an XDP
// program nor GRO) drops the frame where neither the program nor its
// counters can see it. The kernel advertises the capability as
// NETDEV_XDP_ACT_NDO_XMIT in the netdev generic-netlink family (Linux 6.3,
// include/uapi/linux/netdev.h). A veth's flag follows its peer, so the set is
// refreshed while the fast path runs. Generic (skb) XDP transmits through
// the target's ordinary transmit path and can redirect to any device.
package xdpdev

import (
	"errors"
	"fmt"
	"slices"
	"sync"
)

// Attachment modes for fast_path.xdp_attach.
const (
	AttachNative  = "native"
	AttachGeneric = "generic"
)

// Prober reports whether a device can transmit frames redirected by a
// native XDP program.
type Prober interface {
	CanTransmit(ifindex int) (bool, error)
}

// Map is the subset of an eBPF devmap that Ports needs.
type Map interface {
	Put(key, value any) error
	Delete(key any) error
}

// Ports keeps a devmap (key and value: the ifindex) holding the candidate
// devices that can take redirects. With generic attachment every candidate
// qualifies and nothing is probed.
type Ports struct {
	mu         sync.Mutex
	devmap     Map
	prober     Prober
	generic    bool
	candidates []int
	present    map[int]bool
	probeFails uint64
}

// NewPorts returns an empty set; call Refresh to fill the devmap.
func NewPorts(devmap Map, prober Prober, generic bool, candidates []int) (*Ports, error) {
	if devmap == nil || (!generic && prober == nil) {
		return nil, errors.New("xdpdev: devmap and, for native XDP, a prober are required")
	}
	unique := slices.Clone(candidates)
	slices.Sort(unique)
	unique = slices.Compact(unique)
	for _, ifindex := range unique {
		if ifindex <= 0 {
			return nil, fmt.Errorf("xdpdev: invalid ifindex %d", ifindex)
		}
	}
	return &Ports{devmap: devmap, prober: prober, generic: generic, candidates: unique, present: make(map[int]bool, len(unique))}, nil
}

// Refresh inserts every candidate that can take redirects and removes every
// one that no longer can. A device whose probe fails is removed: the
// packets then take the TCX stage instead of risking a silent drop.
func (p *Ports) Refresh() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var errs []error
	for _, ifindex := range p.candidates {
		want := p.generic
		if !want {
			ok, err := p.prober.CanTransmit(ifindex)
			if err != nil {
				p.probeFails++
				errs = append(errs, fmt.Errorf("probe ifindex %d: %w", ifindex, err))
			}
			want = ok && err == nil
		}
		key := uint32(ifindex)
		switch {
		case want && !p.present[ifindex]:
			if err := p.devmap.Put(&key, &key); err != nil {
				errs = append(errs, fmt.Errorf("add ifindex %d: %w", ifindex, err))
				continue
			}
			p.present[ifindex] = true
		case !want && p.present[ifindex]:
			if err := p.devmap.Delete(&key); err != nil {
				errs = append(errs, fmt.Errorf("remove ifindex %d: %w", ifindex, err))
				continue
			}
			delete(p.present, ifindex)
		}
	}
	return errors.Join(errs...)
}

// Targets returns the devices currently in the devmap, in ifindex order.
func (p *Ports) Targets() []int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int, 0, len(p.present))
	for _, ifindex := range p.candidates {
		if p.present[ifindex] {
			out = append(out, ifindex)
		}
	}
	return out
}

// ProbeFailures counts failed capability queries.
func (p *Ports) ProbeFailures() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.probeFails
}
