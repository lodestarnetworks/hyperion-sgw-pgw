//go:build linux

package fastpath

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/xdpdev"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Session flags, matching SESSION_* in fastpath_bpf.c.
const (
	flagHasIPv4       uint32 = 1 << 0
	flagHasIPv6       uint32 = 1 << 1
	flagUplinkGate    uint32 = 1 << 2
	flagDownlinkGate  uint32 = 1 << 3
	flagECNDecap      uint32 = 1 << 4
	flagECNCopy       uint32 = 1 << 5
	flagHasTFT        uint32 = 1 << 6
	configFlagTest    uint32 = 1
	directionUplink   uint32 = 0
	directionDownlink uint32 = 1
)

// Dedicated-bearer flags, matching BEARER_* in fastpath_bpf.c.
const (
	bearerUplinkGate   uint32 = 1 << 0
	bearerDownlinkGate uint32 = 1 << 1
	bearerECNCopy      uint32 = 1 << 2
	bearerAPNAMBR      uint32 = 1 << 3
)

// Packet filter components, matching FILTER_* in fastpath_bpf.c.
const (
	filterLocalAddress uint8 = 1 << iota
	filterRemoteAddress
	filterProtocol
	filterLocalPort
	filterRemotePort
	filterTOS
)

// Classifier sizes, matching MAX_DOWNLINK_FILTERS and MAX_UPLINK_FILTERS in
// fastpath_bpf.c. A PDN whose filters do not fit stays portable.
const (
	maxDownlinkFilters = 16
	maxUplinkFilters   = 8
)

// Counter indexes, matching enum counter_index in fastpath_bpf.c.
const (
	counterUplinkPackets uint32 = iota
	counterUplinkBytes
	counterDownlinkPackets
	counterDownlinkBytes
	counterRateDrops
	counterFallbackPackets
	counterRewriteErrors
	counterRouteMisses
	counterECNDecapMarked
	counterECNDecapUnexpected
	counterMissingState
	counterXDPEgressPasses
	counterDedicatedUplinkPackets
	counterDedicatedDownlinkPackets
)

type installedSession struct {
	revision uint64
	teid     uint32
	ue4      uint32
	hasUE4   bool
	ue6      uint64
	hasUE6   bool
	// slots names each dedicated bearer, by its local TEID, in the bearers
	// map and uplink_tunnels. A bearer keeps its slot across revisions.
	slots map[uint32]uint32
	// meters are the dedicated bearers' MBR buckets.
	meters map[bpfMeterKey]struct{}
}

// Backend owns the loaded objects and the per-session kernel state. Every
// method is safe for concurrent use; session changes arrive serialised from
// the rule store's observer.
type Backend struct {
	objects  bpfObjects
	links    []link.Link
	localIP  netip.Addr
	burst    time.Duration
	ecnDecap bool
	ecnCopy  map[netip.Addr]struct{}
	// localAddresses lists this network namespace's addresses. The program
	// runs before the routing decision, so a session whose UE address or /64
	// holds a local address (such as a probe source taken from the UE pool)
	// would tunnel that address's traffic to the UE; such sessions stay on
	// the portable path, which delivers locally first. Checked whenever the
	// session changes.
	localAddresses func() ([]netip.Addr, error)

	mode      string
	xdpAttach string
	// ports keeps egress_ports in step with the devices that can take XDP
	// redirects (ModeXDP only); netdev answers its capability queries.
	ports  *xdpdev.Ports
	netdev *xdpdev.Netdev
	stop   chan struct{}
	done   chan struct{}

	mu        sync.Mutex
	closed    bool
	installed map[uint64]installedSession
	// maxDedicated bounds the dedicated bearers in the kernel so the
	// per-bearer maps never fill; beyond it a PDN stays portable.
	maxDedicated   int
	dedicatedTotal int
	// URR keys created per session; kept after a session leaves the fast
	// path so its kernel volume still merges until the session is deleted.
	usageKeys map[uint64]map[uint32]struct{}

	syncFailures       atomic.Uint64
	xdpRefreshFailures atomic.Uint64
}

var _ dataplane.FastPath = (*Backend)(nil)

// Open loads the program, sizes its maps for MaxSessions and attaches it
// first in the TCX ingress chain of every configured interface, and in
// ModeXDP also at their XDP hook.
func Open(config Config) (*Backend, error) {
	switch config.Mode {
	case "", ModeTCX:
		config.Mode = ModeTCX
		if config.XDPAttach != "" {
			return nil, errors.New("pgwu fastpath: xdp_attach requires mode xdp")
		}
	case ModeXDP:
		if config.XDPAttach == "" {
			config.XDPAttach = xdpdev.AttachNative
		}
		if config.XDPAttach != xdpdev.AttachNative && config.XDPAttach != xdpdev.AttachGeneric {
			return nil, fmt.Errorf("pgwu fastpath: unsupported xdp_attach %q", config.XDPAttach)
		}
	default:
		return nil, fmt.Errorf("pgwu fastpath: unsupported mode %q", config.Mode)
	}
	if !config.LocalIP.Is4() {
		return nil, errors.New("pgwu fastpath: the S5-U address must be IPv4")
	}
	if len(config.Interfaces) == 0 {
		return nil, errors.New("pgwu fastpath: no interfaces")
	}
	if config.MaxSessions <= 0 || config.MaxSessions > 4_000_000 {
		return nil, errors.New("pgwu fastpath: invalid session capacity")
	}
	spec, err := loadBpf()
	if err != nil {
		return nil, fmt.Errorf("pgwu fastpath load spec: %w", err)
	}
	sessions := uint32(config.MaxSessions)
	dedicated := uint32(maxDedicatedBearers(config))
	// A revision change keeps the old and the new bearers until the flip,
	// and each bearer has a meter per direction.
	for name, entries := range map[string]uint32{
		bpfMapUplinkTunnels: sessions + 2*dedicated, bpfMapUeIpv4: sessions, bpfMapUeIpv6: sessions,
		bpfMapActiveRevisions: sessions, bpfMapSessions: 2 * sessions, bpfMapRateStates: 2 * sessions,
		bpfMapUsageCounters: 2*sessions + 2*dedicated, bpfMapClassifiers: 2 * dedicated,
		bpfMapBearers: 2 * dedicated, bpfMapBearerMeters: 2 * dedicated,
	} {
		spec.Maps[name].MaxEntries = max(1, entries)
		spec.Maps[name].Flags |= unix.BPF_F_NO_PREALLOC
	}
	spec.Maps[bpfMapEgressPorts].MaxEntries = uint32(len(config.Interfaces))
	backend, err := newBackend(spec, config, 0)
	if err != nil {
		return nil, err
	}
	devices := make([]*net.Interface, 0, len(config.Interfaces))
	for _, name := range config.Interfaces {
		device, err := net.InterfaceByName(name)
		if err != nil {
			_ = backend.Close()
			return nil, fmt.Errorf("pgwu fastpath interface %q: %w", name, err)
		}
		devices = append(devices, device)
		attached, err := link.AttachTCX(link.TCXOptions{
			Interface: device.Index, Program: backend.objects.PgwuIngress,
			Attach: ebpf.AttachTCXIngress, Anchor: link.Head(),
		})
		if err != nil {
			_ = backend.Close()
			return nil, fmt.Errorf("pgwu fastpath attach %q: %w", name, err)
		}
		backend.links = append(backend.links, attached)
	}
	if config.Mode == ModeXDP {
		if err := backend.attachXDP(devices); err != nil {
			_ = backend.Close()
			return nil, err
		}
	}
	return backend, nil
}

// attachXDP fills egress_ports and then attaches the XDP program in front
// of the TCX one, so the first redirected packet already has its targets.
func (b *Backend) attachXDP(devices []*net.Interface) error {
	var prober xdpdev.Prober
	if b.xdpAttach == xdpdev.AttachNative {
		netdev, err := xdpdev.OpenNetdev()
		if err != nil {
			return fmt.Errorf("pgwu fastpath XDP: %w", err)
		}
		b.netdev, prober = netdev, netdev
	}
	candidates := make([]int, 0, len(devices))
	for _, device := range devices {
		candidates = append(candidates, device.Index)
	}
	ports, err := xdpdev.NewPorts(b.objects.EgressPorts, prober, b.xdpAttach == xdpdev.AttachGeneric, candidates)
	if err != nil {
		return fmt.Errorf("pgwu fastpath XDP: %w", err)
	}
	if err := ports.Refresh(); err != nil {
		return fmt.Errorf("pgwu fastpath XDP redirect targets: %w", err)
	}
	b.ports = ports
	for _, device := range devices {
		attached, err := xdpdev.Attach(b.objects.PgwuXdp, device.Index, device.Name, b.xdpAttach)
		if err != nil {
			return fmt.Errorf("pgwu fastpath: %w", err)
		}
		b.links = append(b.links, attached)
	}
	if b.netdev != nil {
		b.stop, b.done = make(chan struct{}), make(chan struct{})
		go b.refreshXDPTargets()
	}
	return nil
}

func (b *Backend) refreshXDPTargets() {
	defer close(b.done)
	ticker := time.NewTicker(XDPRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.stop:
			return
		case <-ticker.C:
			if err := b.ports.Refresh(); err != nil {
				b.xdpRefreshFailures.Add(1)
			}
		}
	}
}

func newBackend(spec *ebpf.CollectionSpec, config Config, flags uint32) (*Backend, error) {
	backend := &Backend{
		localIP: config.LocalIP, burst: config.QERBurst, ecnDecap: config.ECN.Decapsulate,
		ecnCopy:   make(map[netip.Addr]struct{}, len(config.ECN.NormalSGWUPeers)),
		installed: make(map[uint64]installedSession), usageKeys: make(map[uint64]map[uint32]struct{}),
		localAddresses: interfaceAddresses, mode: config.Mode, xdpAttach: config.XDPAttach,
		maxDedicated: maxDedicatedBearers(config),
	}
	if backend.burst <= 0 {
		backend.burst = 100 * time.Millisecond
	}
	for _, peer := range config.ECN.NormalSGWUPeers {
		backend.ecnCopy[peer.Unmap()] = struct{}{}
	}
	if err := spec.LoadAndAssign(&backend.objects, nil); err != nil {
		return nil, fmt.Errorf("pgwu fastpath load eBPF objects: %w", err)
	}
	zero := uint32(0)
	value := bpfFastpathConfig{LocalIp: ipv4Native(config.LocalIP), Flags: flags}
	if err := backend.objects.Configuration.Update(&zero, &value, ebpf.UpdateAny); err != nil {
		_ = backend.objects.Close()
		return nil, fmt.Errorf("pgwu fastpath configure: %w", err)
	}
	return backend, nil
}

func (b *Backend) Mode() string {
	switch {
	case b.mode != ModeXDP:
		return "ebpf-tcx"
	case b.xdpAttach == xdpdev.AttachGeneric:
		return "ebpf-xdp-generic"
	default:
		return "ebpf-xdp"
	}
}

// ReconcileSession installs an eligible session under its new revision and
// flips it active atomically, or withdraws it to the portable path. A map
// failure never fails the PFCP transaction: the session is withdrawn and the
// portable path keeps forwarding it.
func (b *Backend) ReconcileSession(session rules.Session) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if err := b.reconcileLocked(session); err != nil {
		b.syncFailures.Add(1)
		_ = b.withdrawLocked(session.UPSEID)
	}
}

// DeleteSession removes every kernel entry of a deleted session.
func (b *Backend) DeleteSession(upSEID uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	if err := b.withdrawLocked(upSEID); err != nil {
		b.syncFailures.Add(1)
	}
	for urrID := range b.usageKeys[upSEID] {
		key := bpfUsageKey{UpSeid: upSEID, UrrId: urrID}
		if err := b.objects.UsageCounters.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			b.syncFailures.Add(1)
		}
	}
	delete(b.usageKeys, upSEID)
}

// maxDedicatedBearers is the kernel's room for dedicated bearers: an eighth
// of the session capacity, at least 16.
func maxDedicatedBearers(config Config) int {
	if !config.DedicatedBearers {
		return 0
	}
	return max(16, config.MaxSessions/8)
}

// Eligible reports whether the kernel can carry the session: IPv4 S5-U
// tunnels on this PGW-U for every bearer, an IPv4 address and/or an IPv6
// /64, and dedicated-bearer filters that fit the classifier.
func (b *Backend) eligible(session rules.Session) bool {
	v6 := session.UEIPv6Prefix.IsValid() && session.UEIPv6Prefix.Addr().Is6() && session.UEIPv6Prefix.Bits() == 64
	return !session.HasQuota() && session.Local.TEID != 0 && session.Local.IP.Unmap() == b.localIP &&
		session.Remote.TEID != 0 && session.Remote.IP.Unmap().Is4() &&
		(session.UEIPv4.Unmap().Is4() || v6) && b.dedicatedEligible(session) && !b.holdsLocalAddress(session)
}

// dedicatedEligible checks a PDN's dedicated bearers (TS 23.401 clause
// 4.7.2.2 steering): each needs IPv4 tunnels on this PGW-U, the downlink
// filters of all of them and each one's uplink filters must fit, and the
// kernel must have room for them.
func (b *Backend) dedicatedEligible(session rules.Session) bool {
	if len(session.DedicatedBearers) == 0 {
		return true
	}
	if b.maxDedicated == 0 || len(rules.DownlinkFilters(session)) > maxDownlinkFilters {
		return false
	}
	for _, bearer := range session.DedicatedBearers {
		if bearer.Local.TEID == 0 || bearer.Local.IP.Unmap() != b.localIP ||
			bearer.Remote.TEID == 0 || !bearer.Remote.IP.Unmap().Is4() || uplinkFilterCount(bearer) > maxUplinkFilters {
			return false
		}
	}
	others := b.dedicatedTotal - len(b.installed[session.UPSEID].slots)
	return others+len(session.DedicatedBearers) <= b.maxDedicated
}

func uplinkFilterCount(bearer rules.Bearer) int {
	count := 0
	for _, filter := range bearer.Filters {
		if filter.Filter.AppliesTo(gtpv2.TFTDirectionUplink) {
			count++
		}
	}
	return count
}

// holdsLocalAddress reports whether the session's UE address or IPv6 /64
// (TS 23.401 clause 5.3.1.2.2: the whole prefix belongs to the PDN
// connection) contains an address of this namespace, or whether that cannot
// be known.
func (b *Backend) holdsLocalAddress(session rules.Session) bool {
	if b.localAddresses == nil {
		return false
	}
	local, err := b.localAddresses()
	if err != nil {
		return true
	}
	ue4, prefix := session.UEIPv4.Unmap(), session.UEIPv6Prefix.Masked()
	for _, address := range local {
		address = address.Unmap()
		if (ue4.IsValid() && address == ue4) || (prefix.IsValid() && prefix.Contains(address)) {
			return true
		}
	}
	return false
}

func interfaceAddresses() ([]netip.Addr, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addresses))
	for _, address := range addresses {
		if network, ok := address.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(network.IP); ok {
				out = append(out, ip.Unmap())
			}
		}
	}
	return out, nil
}

func (b *Backend) sessionValue(session rules.Session) bpfSessionValue {
	value := bpfSessionValue{
		UplinkRates:   [2]uint64{session.MaxUplinkBitsPerSecond, session.APNAMBR.UplinkBPS},
		DownlinkRates: [2]uint64{session.MaxDownlinkBitsPerSecond, session.APNAMBR.DownlinkBPS},
		LocalTeid:     session.Local.TEID, SgwIp: ipv4Native(session.Remote.IP.Unmap()),
		SgwTeid: session.Remote.TEID, UrrId: session.URRID,
		OuterTos: uint32(session.DownlinkMark.Apply(0)),
	}
	for i := range 2 {
		value.UplinkCapacities[i] = rateForDuration(value.UplinkRates[i], b.burst)
		value.DownlinkCapacities[i] = rateForDuration(value.DownlinkRates[i], b.burst)
	}
	if ue := session.UEIPv4.Unmap(); ue.Is4() {
		value.UeIpv4 = ipv4Native(ue)
		value.Flags |= flagHasIPv4
	}
	if prefix := session.UEIPv6Prefix; prefix.IsValid() && prefix.Bits() == 64 && prefix.Addr().Is6() {
		bytes := prefix.Masked().Addr().As16()
		value.UeIpv6Prefix = [2]uint32{binary.NativeEndian.Uint32(bytes[0:4]), binary.NativeEndian.Uint32(bytes[4:8])}
		value.Flags |= flagHasIPv6
	}
	if session.UplinkGateOpen {
		value.Flags |= flagUplinkGate
	}
	if session.DownlinkGateOpen {
		value.Flags |= flagDownlinkGate
	}
	if b.ecnDecap {
		value.Flags |= flagECNDecap
	}
	if _, ok := b.ecnCopy[session.Remote.IP.Unmap()]; ok {
		value.Flags |= flagECNCopy
	}
	if len(session.DedicatedBearers) != 0 {
		value.Flags |= flagHasTFT
	}
	return value
}

// bearerValue encodes one dedicated bearer as rules.compileDedicatedRule
// sees it: its own tunnels, gates, MBR, URR and transport marking, the
// APN-AMBR when it is a non-GBR bearer, and the filters an uplink packet
// must match.
func (b *Backend) bearerValue(bearer rules.Bearer) bpfBearerValue {
	value := bpfBearerValue{
		Rates:     [2]uint64{bearer.MaxUplinkBitsPerSecond, bearer.MaxDownlinkBitsPerSecond},
		LocalTeid: bearer.Local.TEID, SgwIp: ipv4Native(bearer.Remote.IP.Unmap()), SgwTeid: bearer.Remote.TEID,
		UrrId: bearer.URRID, QerId: bearer.QERID, OuterTos: uint32(bearer.DownlinkMark.Apply(0)),
	}
	for i := range 2 {
		value.Capacities[i] = rateForDuration(value.Rates[i], b.burst)
	}
	if bearer.UplinkGateOpen {
		value.Flags |= bearerUplinkGate
	}
	if bearer.DownlinkGateOpen {
		value.Flags |= bearerDownlinkGate
	}
	if bearer.APNAMBRMember {
		value.Flags |= bearerAPNAMBR
	}
	if _, ok := b.ecnCopy[bearer.Remote.IP.Unmap()]; ok {
		value.Flags |= bearerECNCopy
	}
	for _, filter := range bearer.Filters {
		if filter.Filter.AppliesTo(gtpv2.TFTDirectionUplink) {
			value.Filters[value.FilterCount] = encodeFilter(filter.Filter, 0)
			value.FilterCount++
		}
	}
	return value
}

// classifierValue lists the PDN's downlink filters in the portable path's
// order (rules.DownlinkFilters), each naming its bearer's slot.
func classifierValue(session rules.Session, slots map[uint32]uint32) bpfClassifier {
	var value bpfClassifier
	for _, candidate := range rules.DownlinkFilters(session) {
		slot := slots[session.DedicatedBearers[candidate.Bearer].Local.TEID]
		value.Filters[value.Count] = encodeFilter(candidate.Filter.Filter, uint8(slot))
		value.Count++
	}
	return value
}

func encodeFilter(filter gtpv2.IPv4PacketFilter, slot uint8) bpfTftFilter {
	out := bpfTftFilter{Slot: slot}
	if filter.HasLocalAddress {
		out.Flags |= filterLocalAddress
		out.LocalVersion, out.LocalAddress = addressWords(filter.LocalAddress)
		_, out.LocalMask = addressWords(filter.LocalAddressMask)
	}
	if filter.HasRemoteAddress {
		out.Flags |= filterRemoteAddress
		out.RemoteVersion, out.RemoteAddress = addressWords(filter.RemoteAddress)
		_, out.RemoteMask = addressWords(filter.RemoteAddressMask)
	}
	if filter.HasProtocol {
		out.Flags |= filterProtocol
		out.Protocol = filter.Protocol
	}
	if filter.HasLocalPort {
		out.Flags |= filterLocalPort
		out.LocalPortLow, out.LocalPortHigh = filter.LocalPortLow, filter.LocalPortHigh
	}
	if filter.HasRemotePort {
		out.Flags |= filterRemotePort
		out.RemotePortLow, out.RemotePortHigh = filter.RemotePortLow, filter.RemotePortHigh
	}
	if filter.HasTypeOfService {
		out.Flags |= filterTOS
		out.Tos, out.TosMask = filter.TypeOfService, filter.TypeOfServiceMask
	}
	return out
}

// addressWords returns the IP version and the address in network byte
// order, as the program loads it from the packet.
func addressWords(address netip.Addr) (uint8, [4]uint32) {
	if address.Is4() {
		bytes := address.As4()
		return 4, [4]uint32{binary.NativeEndian.Uint32(bytes[:])}
	}
	bytes := address.As16()
	return 6, [4]uint32{binary.NativeEndian.Uint32(bytes[0:4]), binary.NativeEndian.Uint32(bytes[4:8]),
		binary.NativeEndian.Uint32(bytes[8:12]), binary.NativeEndian.Uint32(bytes[12:16])}
}

// assignSlots keeps each surviving bearer's slot and gives new bearers
// slots no bearer used in the previous revision.
func assignSlots(previous map[uint32]uint32, bearers []rules.Bearer) map[uint32]uint32 {
	next := make(map[uint32]uint32, len(bearers))
	used := make(map[uint32]bool, len(previous)+len(bearers))
	for _, slot := range previous {
		used[slot] = true
	}
	for _, bearer := range bearers {
		if slot, ok := previous[bearer.Local.TEID]; ok {
			next[bearer.Local.TEID] = slot
		}
	}
	free := uint32(1)
	for _, bearer := range bearers {
		if _, ok := next[bearer.Local.TEID]; ok {
			continue
		}
		for used[free] {
			free++
		}
		next[bearer.Local.TEID], used[free] = free, true
	}
	return next
}

func (b *Backend) reconcileLocked(session rules.Session) (result error) {
	// End a removed URR's accounting epoch even when the PDN spent the
	// preceding revision on the portable path. A re-used URR ID starts at zero.
	defer func() {
		result = errors.Join(result, b.retireUsageLocked(session))
	}()
	if !b.eligible(session) {
		return b.withdrawLocked(session.UPSEID)
	}
	previous, had := b.installed[session.UPSEID]
	value := b.sessionValue(session)
	next := installedSession{
		revision: session.Revision, teid: session.Local.TEID,
		slots: assignSlots(previous.slots, session.DedicatedBearers), meters: make(map[bpfMeterKey]struct{}),
	}
	if value.Flags&flagHasIPv4 != 0 {
		next.ue4, next.hasUE4 = value.UeIpv4, true
	}
	if value.Flags&flagHasIPv6 != 0 {
		bytes := session.UEIPv6Prefix.Masked().Addr().As16()
		next.ue6, next.hasUE6 = binary.NativeEndian.Uint64(bytes[0:8]), true
	}
	// Until the flip, installed only describes the old revision. If a map
	// fills partway through, deactivate first and reclaim the staged keys
	// as well. Keep usage counters for the PDN's surviving URRs.
	activated := false
	defer func() {
		if result != nil && !activated {
			result = errors.Join(result, b.withdrawLocked(session.UPSEID), b.removeRulesLocked(session.UPSEID, next))
		}
	}()
	// Meters exist before the revision that uses them is activated.
	urrIDs := []uint32{session.URRID}
	for _, bearer := range session.DedicatedBearers {
		urrIDs = append(urrIDs, bearer.URRID)
	}
	for _, urrID := range urrIDs {
		if urrID == 0 {
			continue
		}
		key := bpfUsageKey{UpSeid: session.UPSEID, UrrId: urrID}
		zero := bpfUsageValue{}
		if err := b.objects.UsageCounters.Update(&key, &zero, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			return fmt.Errorf("usage meter: %w", err)
		}
		if b.usageKeys[session.UPSEID] == nil {
			b.usageKeys[session.UPSEID] = make(map[uint32]struct{}, len(urrIDs))
		}
		b.usageKeys[session.UPSEID][urrID] = struct{}{}
	}
	for direction, rates := range [2][2]uint64{value.UplinkRates, value.DownlinkRates} {
		key := bpfRateKey{UpSeid: session.UPSEID, Direction: uint32(direction)}
		if rates == [2]uint64{} && len(session.DedicatedBearers) == 0 {
			if err := b.objects.RateStates.Delete(&key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
				return fmt.Errorf("rate meter: %w", err)
			}
			continue
		}
		// Tokens survive FAR and unrelated updates, as on the portable path;
		// the program adapts a bucket whose rate changed.
		zero := bpfRateValue{}
		if err := b.objects.RateStates.Update(&key, &zero, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
			return fmt.Errorf("rate meter: %w", err)
		}
	}
	// A dedicated bearer's MBR bucket is keyed by its QER, like the portable
	// engine's, and survives revisions while its rate is not zero.
	for _, bearer := range session.DedicatedBearers {
		for direction, rate := range [2]uint64{bearer.MaxUplinkBitsPerSecond, bearer.MaxDownlinkBitsPerSecond} {
			if rate == 0 {
				continue
			}
			key := bpfMeterKey{UpSeid: session.UPSEID, QerId: bearer.QERID, Direction: uint32(direction)}
			zero := bpfMeterValue{}
			if err := b.objects.BearerMeters.Update(&key, &zero, ebpf.UpdateNoExist); err != nil && !errors.Is(err, ebpf.ErrKeyExist) {
				return fmt.Errorf("bearer meter: %w", err)
			}
			next.meters[key] = struct{}{}
		}
	}
	// The new revision's bearers and classifier are complete before the
	// flip; packets keep using the old revision until then.
	for _, bearer := range session.DedicatedBearers {
		key := bpfBearerKey{UpSeid: session.UPSEID, Revision: session.Revision, Slot: next.slots[bearer.Local.TEID]}
		bearerValue := b.bearerValue(bearer)
		if err := b.objects.Bearers.Update(&key, &bearerValue, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("bearer: %w", err)
		}
	}
	if len(session.DedicatedBearers) != 0 {
		key := bpfSessionKey{UpSeid: session.UPSEID, Revision: session.Revision}
		classifier := classifierValue(session, next.slots)
		if err := b.objects.Classifiers.Update(&key, &classifier, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("classifier: %w", err)
		}
	}
	sessionKey := bpfSessionKey{UpSeid: session.UPSEID, Revision: session.Revision}
	if err := b.objects.Sessions.Update(&sessionKey, &value, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	upSEID := session.UPSEID
	tunnel := bpfTunnelValue{UpSeid: upSEID}
	if err := b.objects.UplinkTunnels.Update(&next.teid, &tunnel, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("uplink index: %w", err)
	}
	for teid, slot := range next.slots {
		tunnel := bpfTunnelValue{UpSeid: upSEID, Slot: slot}
		if err := b.objects.UplinkTunnels.Update(&teid, &tunnel, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("dedicated uplink index: %w", err)
		}
	}
	if next.hasUE4 {
		if err := b.objects.UeIpv4.Update(&next.ue4, &upSEID, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("IPv4 index: %w", err)
		}
	}
	if next.hasUE6 {
		if err := b.objects.UeIpv6.Update(&next.ue6, &upSEID, ebpf.UpdateAny); err != nil {
			return fmt.Errorf("IPv6 index: %w", err)
		}
	}
	revision := session.Revision
	if err := b.objects.ActiveRevisions.Update(&upSEID, &revision, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("activate: %w", err)
	}
	activated = true
	b.installed[upSEID] = next
	b.dedicatedTotal += len(next.slots) - len(previous.slots)
	if !had {
		return nil
	}
	var errs []error
	if previous.revision != next.revision {
		errs = append(errs, b.deleteRevisionLocked(upSEID, previous))
	}
	if previous.teid != next.teid {
		if _, kept := next.slots[previous.teid]; !kept {
			errs = append(errs, b.deleteTunnelIfOwned(previous.teid, upSEID))
		}
	}
	for teid := range previous.slots {
		if _, kept := next.slots[teid]; !kept && teid != next.teid {
			errs = append(errs, b.deleteTunnelIfOwned(teid, upSEID))
		}
	}
	if previous.hasUE4 && (!next.hasUE4 || previous.ue4 != next.ue4) {
		errs = append(errs, b.deleteIndexIfOwned(b.objects.UeIpv4, previous.ue4, upSEID))
	}
	if previous.hasUE6 && (!next.hasUE6 || previous.ue6 != next.ue6) {
		errs = append(errs, b.deleteIndexIfOwned(b.objects.UeIpv6, previous.ue6, upSEID))
	}
	for key := range previous.meters {
		if _, kept := next.meters[key]; !kept {
			errs = append(errs, ignoreMissing(b.objects.BearerMeters.Delete(&key)))
		}
	}
	return errors.Join(errs...)
}

// deleteRevisionLocked removes a superseded revision's session, bearers
// and classifier.
func (b *Backend) deleteRevisionLocked(upSEID uint64, old installedSession) error {
	key := bpfSessionKey{UpSeid: upSEID, Revision: old.revision}
	errs := []error{ignoreMissing(b.objects.Sessions.Delete(&key))}
	if len(old.slots) != 0 {
		errs = append(errs, ignoreMissing(b.objects.Classifiers.Delete(&key)))
	}
	for _, slot := range old.slots {
		bearerKey := bpfBearerKey{UpSeid: upSEID, Revision: old.revision, Slot: slot}
		errs = append(errs, ignoreMissing(b.objects.Bearers.Delete(&bearerKey)))
	}
	return errors.Join(errs...)
}

// withdrawLocked stops the kernel forwarding a session (deactivation first,
// so no packet can match a half-removed rule) and hands it to the portable
// path. Usage meters are kept until the session is deleted.
func (b *Backend) withdrawLocked(upSEID uint64) error {
	previous, had := b.installed[upSEID]
	errs := []error{ignoreMissing(b.objects.ActiveRevisions.Delete(&upSEID))}
	for direction := range uint32(2) {
		key := bpfRateKey{UpSeid: upSEID, Direction: direction}
		errs = append(errs, ignoreMissing(b.objects.RateStates.Delete(&key)))
	}
	if had {
		errs = append(errs, b.removeRulesLocked(upSEID, previous))
		b.dedicatedTotal -= len(previous.slots)
		delete(b.installed, upSEID)
	}
	return errors.Join(errs...)
}

func (b *Backend) removeRulesLocked(upSEID uint64, previous installedSession) error {
	var errs []error
	errs = append(errs, b.deleteRevisionLocked(upSEID, previous), b.deleteTunnelIfOwned(previous.teid, upSEID))
	for teid := range previous.slots {
		errs = append(errs, b.deleteTunnelIfOwned(teid, upSEID))
	}
	if previous.hasUE4 {
		errs = append(errs, b.deleteIndexIfOwned(b.objects.UeIpv4, previous.ue4, upSEID))
	}
	if previous.hasUE6 {
		errs = append(errs, b.deleteIndexIfOwned(b.objects.UeIpv6, previous.ue6, upSEID))
	}
	for key := range previous.meters {
		errs = append(errs, ignoreMissing(b.objects.BearerMeters.Delete(&key)))
	}
	return errors.Join(errs...)
}

func (b *Backend) retireUsageLocked(session rules.Session) error {
	var errs []error
	for id := range b.usageKeys[session.UPSEID] {
		if id == session.URRID || slices.ContainsFunc(session.DedicatedBearers, func(bearer rules.Bearer) bool {
			return bearer.URRID == id
		}) {
			continue
		}
		key := bpfUsageKey{UpSeid: session.UPSEID, UrrId: id}
		if err := ignoreMissing(b.objects.UsageCounters.Delete(&key)); err != nil {
			errs = append(errs, err)
			continue
		}
		delete(b.usageKeys[session.UPSEID], id)
	}
	return errors.Join(errs...)
}

// deleteTunnelIfOwned removes an uplink TEID only while it still belongs
// to this session: the TEID may already belong to a newer one.
func (b *Backend) deleteTunnelIfOwned(teid uint32, upSEID uint64) error {
	var owner bpfTunnelValue
	if err := b.objects.UplinkTunnels.Lookup(&teid, &owner); err != nil {
		return ignoreMissing(err)
	}
	if owner.UpSeid != upSEID {
		return nil
	}
	return ignoreMissing(b.objects.UplinkTunnels.Delete(&teid))
}

// An index entry is removed only while it still names this session: the
// address or TEID may already belong to a newer session.
func (b *Backend) deleteIndexIfOwned(index *ebpf.Map, key any, upSEID uint64) error {
	var owner uint64
	if err := index.Lookup(key, &owner); err != nil {
		return ignoreMissing(err)
	}
	if owner != upSEID {
		return nil
	}
	return ignoreMissing(index.Delete(key))
}

// Usage returns the kernel's URR totals with packet times on the wall clock.
func (b *Backend) Usage() []dataplane.FastPathUsage {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	var monotonic unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic)
	now := time.Now()
	monoNow := uint64(monotonic.Nano())
	wall := func(ns uint64) time.Time {
		if ns == 0 || ns > monoNow {
			return time.Time{}
		}
		return now.Add(-time.Duration(monoNow - ns))
	}
	var out []dataplane.FastPathUsage
	var key bpfUsageKey
	var value bpfUsageValue
	iterator := b.objects.UsageCounters.Iterate()
	for iterator.Next(&key, &value) {
		out = append(out, dataplane.FastPathUsage{
			UPSEID: key.UpSeid, URRID: key.UrrId,
			UplinkPackets: value.UplinkPackets, DownlinkPackets: value.DownlinkPackets,
			UplinkBytes: value.UplinkBytes, DownlinkBytes: value.DownlinkBytes,
			FirstPacket: wall(value.FirstNs), LastPacket: wall(value.LastNs),
		})
	}
	if iterator.Err() != nil {
		b.syncFailures.Add(1)
	}
	return out
}

// SessionUsage returns one session's kernel URR totals, looked up by the
// meters this backend created, for an immediate PFCP usage report.
func (b *Backend) SessionUsage(upSEID uint64) []dataplane.FastPathUsage {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	var monotonic unix.Timespec
	_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &monotonic)
	now := time.Now()
	monoNow := uint64(monotonic.Nano())
	wall := func(ns uint64) time.Time {
		if ns == 0 || ns > monoNow {
			return time.Time{}
		}
		return now.Add(-time.Duration(monoNow - ns))
	}
	var out []dataplane.FastPathUsage
	for urrID := range b.usageKeys[upSEID] {
		key := bpfUsageKey{UpSeid: upSEID, UrrId: urrID}
		var value bpfUsageValue
		if err := b.objects.UsageCounters.Lookup(&key, &value); err != nil {
			if !errors.Is(err, ebpf.ErrKeyNotExist) {
				b.syncFailures.Add(1)
			}
			continue
		}
		out = append(out, dataplane.FastPathUsage{
			UPSEID: upSEID, URRID: urrID,
			UplinkPackets: value.UplinkPackets, DownlinkPackets: value.DownlinkPackets,
			UplinkBytes: value.UplinkBytes, DownlinkBytes: value.DownlinkBytes,
			FirstPacket: wall(value.FirstNs), LastPacket: wall(value.LastNs),
		})
	}
	return out
}

func (b *Backend) Counters() dataplane.FastPathCounters {
	b.mu.Lock()
	closed := b.closed
	active := uint64(len(b.installed))
	dedicated := uint64(b.dedicatedTotal)
	b.mu.Unlock()
	if closed {
		return dataplane.FastPathCounters{}
	}
	var targets uint64
	if b.ports != nil {
		targets = uint64(len(b.ports.Targets()))
	}
	return dataplane.FastPathCounters{
		UplinkPackets: b.counter(counterUplinkPackets), UplinkBytes: b.counter(counterUplinkBytes),
		DownlinkPackets: b.counter(counterDownlinkPackets), DownlinkBytes: b.counter(counterDownlinkBytes),
		RateDrops: b.counter(counterRateDrops), FallbackPackets: b.counter(counterFallbackPackets),
		RewriteErrors: b.counter(counterRewriteErrors), RouteMisses: b.counter(counterRouteMisses),
		ECNDecapMarked: b.counter(counterECNDecapMarked), ECNDecapUnexpected: b.counter(counterECNDecapUnexpected),
		MissingState: b.counter(counterMissingState), SyncFailures: b.syncFailures.Load(),
		ActiveSessions:  active,
		XDPEgressPasses: b.counter(counterXDPEgressPasses), XDPRedirectTargets: targets,
		XDPRefreshFailures:     b.xdpRefreshFailures.Load(),
		DedicatedUplinkPackets: b.counter(counterDedicatedUplinkPackets), DedicatedDownlinkPackets: b.counter(counterDedicatedDownlinkPackets),
		DedicatedBearers: dedicated,
	}
}

func (b *Backend) counter(index uint32) uint64 {
	var values []uint64
	if err := b.objects.Counters.Lookup(&index, &values); err != nil {
		return 0
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	return total
}

// Close detaches the programs first, XDP before TCX, so traffic returns to
// the portable path before the maps disappear.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.stop != nil {
		// The refresher never takes b.mu.
		close(b.stop)
		<-b.done
	}
	var errs []error
	for index := len(b.links) - 1; index >= 0; index-- {
		errs = append(errs, b.links[index].Close())
	}
	if b.netdev != nil {
		errs = append(errs, b.netdev.Close())
	}
	errs = append(errs, b.objects.Close())
	return errors.Join(errs...)
}

func ignoreMissing(err error) error {
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

func ipv4Native(address netip.Addr) uint32 {
	bytes := address.Unmap().As4()
	return binary.NativeEndian.Uint32(bytes[:])
}

// rateForDuration is the burst allowance in bits, as the portable policy
// engine's pgwRateForDuration computes it.
func rateForDuration(rate uint64, duration time.Duration) uint64 {
	if rate == 0 || duration <= 0 {
		return 0
	}
	seconds := uint64(duration / time.Second)
	nanoseconds := uint64(duration % time.Second)
	if seconds != 0 && rate > math.MaxUint64/seconds {
		return math.MaxUint64
	}
	whole := rate * seconds
	partial := (rate/uint64(time.Second))*nanoseconds + (rate%uint64(time.Second))*nanoseconds/uint64(time.Second)
	if partial > math.MaxUint64-whole {
		return math.MaxUint64
	}
	return whole + partial
}
