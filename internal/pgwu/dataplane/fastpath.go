package dataplane

import (
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

// FastPath is an optional kernel accelerator underneath the portable
// forwarder. It forwards only the packets it fully owns and passes every other
// packet unchanged to the portable path, which remains authoritative. It
// follows the same rules.Observer notifications as the portable policy
// engine, and its URR volume is merged into the portable meters so PFCP usage
// reports see one total per bearer.
type FastPath interface {
	ReconcileSession(rules.Session)
	DeleteSession(upSEID uint64)
	Usage() []FastPathUsage
	Counters() FastPathCounters
	Mode() string
	Close() error
}

// sessionUsageFastPath is an optional FastPath that reads one session's URR
// shares without walking every kernel meter.
type sessionUsageFastPath interface {
	SessionUsage(upSEID uint64) []FastPathUsage
}

// FastPathUsage is the kernel's share of one bearer URR.
type FastPathUsage struct {
	UPSEID          uint64
	URRID           uint32
	UplinkPackets   uint64
	DownlinkPackets uint64
	UplinkBytes     uint64
	DownlinkBytes   uint64
	FirstPacket     time.Time
	LastPacket      time.Time
}

// FastPathCounters are cumulative kernel fast-path counters.
type FastPathCounters struct {
	UplinkPackets      uint64
	UplinkBytes        uint64
	DownlinkPackets    uint64
	DownlinkBytes      uint64
	RateDrops          uint64
	FallbackPackets    uint64
	RewriteErrors      uint64
	RouteMisses        uint64
	ECNDecapMarked     uint64
	ECNDecapUnexpected uint64
	MissingState       uint64
	SyncFailures       uint64
	ActiveSessions     uint64
	// XDP mode: packets the XDP stage owned but passed to the TCX stage
	// because their egress device cannot transmit XDP frames, the devices
	// it can redirect to, and failed capability refreshes.
	XDPEgressPasses    uint64
	XDPRedirectTargets uint64
	XDPRefreshFailures uint64
	// Dedicated bearers (TS 23.401 clause 4.7.2.2 steering): packets the
	// kernel forwarded on them, which the totals above include, and the
	// bearers it carries now.
	DedicatedUplinkPackets   uint64
	DedicatedDownlinkPackets uint64
	DedicatedBearers         uint64
}

// SetFastPath installs a kernel accelerator. Call it before the forwarder is
// registered as the rule store's observer: registration replays every
// recovered session, which installs them in the fast path too.
func (f *Forwarder) SetFastPath(fast FastPath) {
	f.fastPath = fast
}
