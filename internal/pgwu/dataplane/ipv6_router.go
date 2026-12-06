package dataplane

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var (
	routerLocal         = netip.MustParseAddr("fe80::1")
	handsetLocal        = netip.MustParseAddr("fe80::2")
	allRouters          = netip.MustParseAddr("ff02::2")
	allNodes            = netip.MustParseAddr("ff02::1")
	routerSolicitedNode = netip.MustParseAddr("ff02::1:ff00:1")
)

// EPS router timing. An unsolicited RA towards an ECM-IDLE UE is buffered by
// the SGW and triggers paging, so the link must be refreshed rarely (RFC 6459,
// TS 29.061 PGW router configuration). The default-router lifetime is the
// RFC 8319 maximum, and each link is refreshed every 4.5-6 hours (0.75-1.0 x
// the 3GPP MaxRtrAdvInterval of 6 hours). That gives at least three refreshes
// per lifetime, so the default route survives two lost advertisements. The
// per-session spread keeps the fleet from paging in step.
const (
	routerLifetime            = 65535 * time.Second
	routerRefreshMinimum      = 270 * time.Minute
	routerRefreshSpread       = 90 * time.Minute
	routerSolicitationGap     = 3 * time.Second
	routerAdvertisementPeriod = 15 * time.Second
)

// periodicAdvertisementInterval is the unsolicited refresh interval for one
// EPS link. A new link gets its first RA on the next sweep.
func periodicAdvertisementInterval(upSEID uint64) time.Duration {
	spread := uint64(routerRefreshSpread / time.Second)
	return routerRefreshMinimum + time.Duration(upSEID%spread)*time.Second
}

type routerLease struct {
	teid uint32
	last atomic.Int64
}

func icmp6Checksum(src, dst netip.Addr, message []byte) uint16 {
	a, b := src.As16(), dst.As16()
	sum := uint32(len(message)) + 58
	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(a[i:])) + uint32(binary.BigEndian.Uint16(b[i:]))
	}
	for len(message) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(message))
		message = message[2:]
	}
	if len(message) > 0 {
		sum += uint32(message[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func routerPacket(dst netip.Addr, body []byte) []byte {
	b := make([]byte, 40+len(body))
	b[0], b[6], b[7] = 0x60, 58, 255
	binary.BigEndian.PutUint16(b[4:], uint16(len(body)))
	a, d := routerLocal.As16(), dst.As16()
	copy(b[8:24], a[:])
	copy(b[24:40], d[:])
	copy(b[40:], body)
	binary.BigEndian.PutUint16(b[42:44], icmp6Checksum(routerLocal, dst, b[40:]))
	return b
}
func routerAdvertisement(prefix netip.Prefix, dst netip.Addr, mtu uint32) []byte {
	body := make([]byte, 56)
	body[0], body[4] = 134, 64
	binary.BigEndian.PutUint16(body[6:], uint16(routerLifetime/time.Second))
	// RFC 6459: each EPS link carries one autonomous /64 and no on-link flag.
	body[16], body[17], body[18], body[19] = 3, 4, 64, 0x40
	binary.BigEndian.PutUint32(body[20:], 0xffffffff)
	binary.BigEndian.PutUint32(body[24:], 0xffffffff)
	p := prefix.Addr().As16()
	copy(body[32:48], p[:])
	body[48], body[49] = 5, 1
	binary.BigEndian.PutUint32(body[52:], mtu)
	return routerPacket(dst, body)
}
func (f *Forwarder) sendDiscovery(rule rules.PacketRule, packet []byte) {
	if f.endMarkerEnabled {
		gate, ok := f.switchGate(rule.UPSEID)
		if !ok {
			return
		}
		gate.RLock()
		defer gate.RUnlock()
		if !rule.Current() {
			return
		} // An advertisement for the withdrawn route expired.
	}
	now := time.Now()
	if f.policy.authorize(rule, false, len(packet), now) != policyAllow {
		f.metrics.droppedPackets.Add(1)
		return
	}
	wire, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: rule.Remote.TEID}, packet)
	if err != nil || f.sendGTP(wire, netip.AddrPortFrom(rule.Remote.IP, GTPUPort), rule.DownlinkMark) != nil {
		f.drop(&f.metrics.writeErrors)
		return
	}
	f.metrics.downlinkTXPackets.Add(1)
	f.metrics.downlinkTXBytes.Add(uint64(len(wire)))
	f.policy.recordUsage(rule, false, len(packet), now)
}

func (f *Forwarder) sendAdvertisement(rule rules.PacketRule, destination netip.Addr, minInterval time.Duration) {
	value, ok := f.routers.Load(rule.UPSEID)
	if !ok {
		return
	}
	last := &value.(*routerLease).last
	now := time.Now().UnixNano()
	old := last.Load()
	if now-old < int64(minInterval) || !last.CompareAndSwap(old, now) {
		return
	}
	f.sendDiscovery(rule, routerAdvertisement(rule.UEIPv6Prefix, destination, f.linkMTU))
}

func (f *Forwarder) advertiseIPv6(ctx context.Context) {
	timer := time.NewTicker(routerAdvertisementPeriod)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-f.closed:
			return
		case <-timer.C:
			f.refreshAdvertisements()
		}
	}
}

// refreshAdvertisements sends the unsolicited RA for each IPv6 link whose
// refresh interval has elapsed, including the first RA of a new link.
func (f *Forwarder) refreshAdvertisements() {
	f.routers.Range(func(key, value any) bool {
		r, ok := f.rules.LookupUplinkPacket(value.(*routerLease).teid, nil)
		if ok && r.UPSEID == key.(uint64) && r.Default && r.UEIPv6Prefix.IsValid() {
			f.sendAdvertisement(r, allNodes, periodicAdvertisementInterval(r.UPSEID))
		}
		return true
	})
}

func isNeighborDiscovery(h gtpv2.IPPacket, p []byte) bool {
	return h.Source.Is6() && h.Protocol == 58 && !h.LaterFragment && h.Transport < len(p) && p[h.Transport] >= 133 && p[h.Transport] <= 137
}

// A Router Solicitation from the SGi TUN is link-local control traffic. RFC
// 4861 §§4.1 and 6.1.1 define its envelope and options. RFC 6980 §5 excludes
// every Fragment Header, including an atomic fragment.
func validSGIRouterSolicitation(h gtpv2.IPPacket, packet []byte) bool {
	if h.Destination != allRouters || h.Protocol != 58 || h.Fragmented || packet[7] != 255 {
		return false
	}
	if !h.Source.IsUnspecified() && !h.Source.IsLinkLocalUnicast() && !h.Source.IsGlobalUnicast() {
		return false
	}
	body := packet[h.Transport:]
	return len(body) >= 8 && body[0] == 133 && body[1] == 0 &&
		icmp6Checksum(h.Source, h.Destination, body) == 0 && validDiscoveryOptions(body[8:], h.Source.IsUnspecified())
}

func validDiscoveryOptions(options []byte, unspecifiedSource bool) bool {
	for len(options) > 0 {
		if len(options) < 2 || options[1] == 0 || int(options[1])*8 > len(options) || (options[0] == 1 && unspecifiedSource) {
			return false
		}
		options = options[int(options[1])*8:]
	}
	return true
}

// RFC 4861 neighbour discovery stays on the individual EPS link. It never
// reaches SGi or a second UE. The PGW assigns the same distinct link-local
// identifiers on each independent point-to-point link.
func (f *Forwarder) handleNeighborDiscovery(rule rules.PacketRule, h gtpv2.IPPacket, p []byte, outerDS uint8) bool {
	if !rule.Default || !rule.UEIPv6Prefix.IsValid() || h.Protocol != 58 || h.Fragmented || p[7] != 255 ||
		!(h.Source.IsUnspecified() || h.Source == handsetLocal || rule.UEIPv6Prefix.Contains(h.Source)) {
		return false
	}
	data := p[h.Transport:]
	if len(data) < 8 || data[1] != 0 || icmp6Checksum(h.Source, h.Destination, data) != 0 {
		return false
	}
	var options []byte
	switch data[0] {
	case 133:
		if h.Destination != allRouters && h.Destination != routerLocal {
			return false
		}
		options = data[8:]
	case 135:
		if len(data) < 24 || netip.AddrFrom16([16]byte(data[8:24])) != routerLocal ||
			(h.Destination != routerLocal && h.Destination != routerSolicitedNode) {
			return false
		}
		options = data[24:]
	default:
		return false
	}
	if !validDiscoveryOptions(options, h.Source.IsUnspecified()) {
		return false
	}
	if f.decapsulateECN {
		if _, forward := f.applyECN(p, h.TrafficClass, outerDS); !forward {
			return true
		}
	}
	now := time.Now()
	if f.policy.authorize(rule, true, len(p), now) != policyAllow {
		f.metrics.droppedPackets.Add(1)
		return true
	}
	f.policy.recordUsage(rule, true, len(p), now)
	destination := h.Source
	if destination.IsUnspecified() {
		destination = allNodes
	}
	if data[0] == 133 {
		f.sendAdvertisement(rule, destination, routerSolicitationGap)
		return true
	}
	reply := make([]byte, 24)
	reply[0] = 136
	reply[4] = 0xa0
	if destination != allNodes {
		reply[4] |= 0x40
	}
	a := routerLocal.As16()
	copy(reply[8:], a[:])
	f.sendDiscovery(rule, routerPacket(destination, reply))
	return true
}
