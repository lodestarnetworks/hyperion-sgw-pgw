// Package fastpath implements the optional SGW-U kernel packet path.
package fastpath

import (
	"net"
	"net/netip"
	"time"
)

// Attachment points for fast_path.mode.
const (
	ModeTCX = "tcx"
	// ModeXDP attaches XDP programs in front of the TCX ones on every
	// fast-path interface. XDP redirects what it fully owns; the TCX
	// programs behind it take everything it passes up.
	ModeXDP = "xdp"
)

// XDPRefreshInterval is how often native XDP mode re-checks which devices
// can take redirected frames (a veth's capability follows its peer).
const XDPRefreshInterval = time.Second

// defaultQERBurst is the portable SGW-U's default qer_burst_duration.
const defaultQERBurst = 100 * time.Millisecond

type Neighbour struct {
	IP  netip.Addr
	MAC net.HardwareAddr
}

type Side struct {
	Interface string
	// Interfaces are further ingress interfaces of this side, for example
	// one veth per PGW-U worker namespace on the core side.
	Interfaces []string
	LocalIP    netip.Addr
	Neighbours []Neighbour
	// AllowedPeers admit outer sources when RouteLookup replaces neighbours.
	AllowedPeers []netip.Addr
}

type Config struct {
	Access      Side
	Core        Side
	MaxSessions int
	MaxRules    int
	// RequireBearerAccessPeer binds each uplink tunnel to the eNB on its
	// bearer's downlink FAR, as the portable path does. The kernel drops any
	// other admitted eNB's packets for that TEID as unauthorized.
	RequireBearerAccessPeer bool
	// RouteLookup resolves the egress device and MACs of every packet with
	// the kernel FIB instead of configured neighbours, so recreated veths
	// and router changes need no configuration.
	RouteLookup bool
	// Mode is ModeTCX (the default) or ModeXDP.
	Mode string
	// XDPAttach is xdpdev.AttachNative (the default) or xdpdev.AttachGeneric
	// in ModeXDP.
	XDPAttach string
	// QCI1EgressDSCP selects the explicitly marked voice class of an egress qdisc.
	QCI1EgressDSCP uint8
	// QERBurst is qer_burst_duration, the burst window of the QER policer
	// (default 100ms), as on the portable path.
	QERBurst time.Duration
}
