// Package fastpath is the PGW-U TCX kernel fast path. It decapsulates uplink
// G-PDUs and encapsulates downlink SGi packets of eligible PDN connections
// (IPv4 and/or an IPv6 /64 inside an IPv4 S5-U tunnel). A kernel FIB lookup
// routes each packet. Every other packet continues unchanged to
// the portable PGW-U, which remains authoritative; see fastpath_bpf.c for the
// complete list of cases it leaves to the portable path.
package fastpath

import (
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
)

// Attachment points for fast_path.mode.
const (
	ModeTCX = "tcx"
	// ModeXDP attaches the XDP program in front of the TCX one on every
	// fast-path interface. XDP redirects what it fully owns; the TCX
	// program behind it takes everything it passes up.
	ModeXDP = "xdp"
)

// XDPRefreshInterval is how often native XDP mode re-checks which devices
// can take redirected frames (a veth's capability follows its peer).
const XDPRefreshInterval = time.Second

// Config selects where the fast path attaches and how it polices.
type Config struct {
	// Interfaces carry S5-U and/or SGi traffic of this PGW-U in its network
	// namespace. The pilot's worker namespaces use one veth for both.
	Interfaces []string
	// LocalIP is the PGW-U S5-U IPv4 address (the outer destination).
	LocalIP     netip.Addr
	MaxSessions int
	// QERBurst is the portable policy engine's token-bucket burst window.
	QERBurst time.Duration
	ECN      gtpuecn.Profile
	// Mode is ModeTCX (the default) or ModeXDP.
	Mode string
	// XDPAttach is xdpdev.AttachNative (the default) or
	// xdpdev.AttachGeneric in ModeXDP.
	XDPAttach string
	// DedicatedBearers enables PFCP SDF filter classification on the fast path.
	DedicatedBearers bool
}
