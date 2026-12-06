package dataplane

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func v6packet(src, dst netip.Addr, proto, hop byte, data []byte) []byte {
	p := make([]byte, 40+len(data))
	p[0], p[6], p[7] = 0x60, proto, hop
	binary.BigEndian.PutUint16(p[4:], uint16(len(data)))
	s, d := src.As16(), dst.As16()
	copy(p[8:24], s[:])
	copy(p[24:40], d[:])
	copy(p[40:], data)
	return p
}
func v6session() rules.Session {
	up := rules.Tunnel{TEID: 71, IP: netip.MustParseAddr("127.0.0.2")}
	down := rules.Tunnel{TEID: 72, IP: netip.MustParseAddr("127.0.0.3")}
	return rules.Session{CPSEID: 11, UPSEID: 12, UEIPv4: netip.MustParseAddr("10.19.1.2"), UEIPv6Prefix: netip.MustParsePrefix("2001:db8:1234:1::/64"), Local: up, Remote: down, UplinkGateOpen: true, DownlinkGateOpen: true, QERID: 1, URRID: 1, MeasureVolume: true}
}
func uplinkWire(t *testing.T, teid uint32, p []byte) []byte {
	t.Helper()
	b, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: teid}, p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestIPv6RouterAndBearerPolicy(t *testing.T) {
	session := v6session()
	store := rules.NewStore()
	tun := &memoryDevice{}
	var sent [][]byte
	f := &Forwarder{linkMTU: 1400, rules: store, tun: tun, allowed: map[netip.Addr]struct{}{session.Remote.IP: {}, netip.MustParseAddr("127.0.0.4"): {}}, policy: newPolicyEngine(time.Second),
		sendGTP: func(p []byte, peer netip.AddrPort, _ pfcp.TransportMark) error {
			if peer != netip.AddrPortFrom(session.Remote.IP, 2152) {
				t.Fatal(peer)
			}
			sent = append(sent, bytes.Clone(p))
			return nil
		}}
	store.SetObserver(f)
	session.DedicatedBearers = []rules.Bearer{{
		Local: rules.Tunnel{TEID: 73, IP: session.Local.IP}, Remote: rules.Tunnel{TEID: 74, IP: session.Remote.IP},
		UplinkFARID: 11, DownlinkFARID: 12, QERID: 2, URRID: 2, QCI: 1, ARP: 2, MeasureVolume: true, UplinkGateOpen: true, DownlinkGateOpen: true,
	}}
	for i, d := range []gtpv2.TFTDirection{gtpv2.TFTDirectionUplink, gtpv2.TFTDirectionDownlink} {
		session.DedicatedBearers[0].Filters = append(session.DedicatedBearers[0].Filters, rules.FlowFilter{
			PDRID: uint16(21 + i), Precedence: 10, Direction: d, Filter: gtpv2.IPv4PacketFilter{Direction: d, HasProtocol: true, Protocol: 17, HasLocalPort: true, LocalPortLow: 21000, LocalPortHigh: 21000,
				HasRemoteAddress: true, RemoteAddress: netip.MustParseAddr("2001:db8:77::"), RemoteAddressMask: netip.MustParseAddr("ffff:ffff:ffff:ffff::")},
		})
	}
	current, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.AddrPortFrom(session.Remote.IP, 2152)
	ue := netip.MustParseAddr("2001:db8:1234:1:a6fe:2233:11:77")
	remote := netip.MustParseAddr("2001:db8:77::9")
	voice := []byte{0x52, 0x08, 0x44, 0x44, 0, 8, 0, 0}
	packet := v6packet(ue, remote, 17, 64, voice)
	f.handleGTP(peer, uplinkWire(t, 73, packet))
	if len(tun.written) != 1 || !bytes.Equal(tun.written[0], packet) {
		t.Fatal("missing dedicated uplink")
	}
	f.handleGTP(netip.MustParseAddrPort("127.0.0.4:2152"), uplinkWire(t, 71, packet))
	f.handleGTP(peer, uplinkWire(t, 71, v6packet(netip.MustParseAddr("2001:db8:1234:2::8"), remote, 17, 64, voice)))
	invalid := bytes.Clone(packet)
	invalid[5]++
	f.handleGTP(peer, uplinkWire(t, 71, invalid))
	f.handleGTP(peer, uplinkWire(t, 73, v6packet(ue, remote, 6, 64, voice)))
	if len(tun.written) != 1 || f.Counters().UnauthorizedPeers != 1 || f.Counters().SpoofedSources != 1 || f.Counters().MalformedIP != 1 || f.Counters().TFTUnmatched != 1 {
		t.Fatalf("unexpected rejections: %+v", f.Counters())
	}
	reverse := []byte{0x44, 0x44, 0x52, 0x08, 0, 8, 0, 0}
	f.handleTunnel(v6packet(remote, ue, 17, 63, reverse))
	h, _, err := gtpu.Parse(sent[0])
	if err != nil || h.TEID != 74 {
		t.Fatalf("dedicated TEID %+v %v", h, err)
	}
	f.handleTunnel(v6packet(remote, ue, 6, 63, reverse))
	h, _, _ = gtpu.Parse(sent[1])
	if h.TEID != 72 {
		t.Fatal(h)
	}
	rs := make([]byte, 8)
	rs[0] = 133
	binary.BigEndian.PutUint16(rs[2:], icmp6Checksum(handsetLocal, allRouters, rs))
	req := v6packet(handsetLocal, allRouters, 58, 255, rs)
	f.handleGTP(peer, uplinkWire(t, 71, req))
	if len(sent) != 3 {
		t.Fatal("missing local RA")
	}
	_, ra, err := gtpu.Parse(sent[2])
	if err != nil {
		t.Fatal(err)
	}
	src, dst := netip.AddrFrom16([16]byte(ra[8:24])), netip.AddrFrom16([16]byte(ra[24:40]))
	if src != routerLocal || dst != handsetLocal || ra[7] != 255 || ra[40] != 134 || ra[56] != 3 || ra[58] != 64 || ra[59] != 0x40 || ra[88] != 5 || binary.BigEndian.Uint32(ra[92:96]) != 1400 || icmp6Checksum(src, dst, ra[40:]) != 0 || netip.AddrFrom16([16]byte(ra[72:88])) != session.UEIPv6Prefix.Addr() {
		t.Fatalf("incorrect EPS RA: %x", ra)
	}
	f.handleGTP(peer, uplinkWire(t, 71, req))
	if len(sent) != 3 {
		t.Fatal("RA interval not enforced")
	}
	req[7] = 1
	f.handleGTP(peer, uplinkWire(t, 71, req))
	if len(tun.written) != 1 || len(sent) != 3 {
		t.Fatal("invalid RS escaped")
	}
	ns := make([]byte, 24)
	ns[0] = 135
	tar := routerLocal.As16()
	copy(ns[8:], tar[:])
	binary.BigEndian.PutUint16(ns[2:], icmp6Checksum(handsetLocal, routerSolicitedNode, ns))
	f.handleGTP(peer, uplinkWire(t, 71, v6packet(handsetLocal, routerSolicitedNode, 58, 255, ns)))
	_, na, _ := gtpu.Parse(sent[3])
	if na[40] != 136 || na[44] != 0xe0 || icmp6Checksum(routerLocal, handsetLocal, na[40:]) != 0 {
		t.Fatal("invalid NUD response")
	}
	if f.Counters().URRMeteredPackets < 5 {
		t.Fatal("policy accounting lost")
	}
	current, err = store.Update(current.UPSEID, current.Revision, func(s *rules.Session) error { s.DedicatedBearers[0].UplinkGateOpen = false; return nil })
	if err != nil {
		t.Fatal(err)
	}
	f.handleGTP(peer, uplinkWire(t, 73, packet))
	if len(tun.written) != 1 {
		t.Fatal("closed voice gate forwarded")
	}
	if err := store.Delete(current.UPSEID, current.Revision); err != nil {
		t.Fatal(err)
	}
	f.handleTunnel(v6packet(remote, ue, 17, 63, reverse))
	if len(sent) != 4 || f.Counters().UnknownUEAddresses == 0 {
		t.Fatal("stale prefix retained")
	}
	if _, ok := f.routers.Load(current.UPSEID); ok {
		t.Fatal("RA schedule outlived session")
	}
	k := &KernelForwarder{}
	if !errors.Is(k.validateSession(&session), ErrKernelPolicyUnsupported) {
		t.Fatal("kernel installed IPv4-only half of a dual-stack PDN")
	}
}

// An unsolicited RA towards an idle UE costs a full paging cycle, so link
// refreshes must stay hours apart, while the default-router lifetime still
// covers several lost advertisements.
func TestRouterAdvertisementRefreshAvoidsIdlePaging(t *testing.T) {
	session := v6session()
	store := rules.NewStore()
	var sent [][]byte
	f := &Forwarder{linkMTU: 1400, rules: store, tun: &memoryDevice{}, policy: newPolicyEngine(time.Second),
		sendGTP: func(p []byte, _ netip.AddrPort, _ pfcp.TransportMark) error {
			sent = append(sent, bytes.Clone(p))
			return nil
		}}
	store.SetObserver(f)
	current, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	f.refreshAdvertisements()
	if len(sent) != 1 {
		t.Fatalf("new IPv6 link got %d RAs, want 1", len(sent))
	}
	_, ra, err := gtpu.Parse(sent[0])
	if err != nil {
		t.Fatal(err)
	}
	if lifetime := time.Duration(binary.BigEndian.Uint16(ra[46:48])) * time.Second; ra[40] != 134 || lifetime != routerLifetime {
		t.Fatalf("RA type=%d router lifetime=%v, want 134 and %v", ra[40], lifetime, routerLifetime)
	}
	lease, ok := f.routers.Load(current.UPSEID)
	if !ok {
		t.Fatal("missing RA schedule")
	}
	last := &lease.(*routerLease).last
	// The old schedule refreshed every 200-399 s and paged idle UEs each time.
	last.Store(time.Now().Add(-20 * time.Minute).UnixNano())
	f.refreshAdvertisements()
	if len(sent) != 1 {
		t.Fatal("RA refreshed after 20 minutes; idle UEs would be paged")
	}
	last.Store(time.Now().Add(-periodicAdvertisementInterval(current.UPSEID) - time.Second).UnixNano())
	f.refreshAdvertisements()
	if len(sent) != 2 {
		t.Fatalf("RA not refreshed after its interval: sent=%d", len(sent))
	}
	for _, upSEID := range []uint64{0, 1, 5399, 5400, 1 << 40, ^uint64(0)} {
		interval := periodicAdvertisementInterval(upSEID)
		if interval < 270*time.Minute || interval >= 6*time.Hour || 3*interval > routerLifetime {
			t.Fatalf("UP-SEID %d refresh interval %v is outside 4.5-6 h or allows fewer than three refreshes per lifetime", upSEID, interval)
		}
	}
}

func TestPortableWorkerRejectsForeignRulesBeforePublicationOrRecovery(t *testing.T) {
	s := v6session()
	guard := PortableOwnership{IPv4: netip.MustParsePrefix("10.19.1.0/24"), IPv6: netip.MustParsePrefix("2001:db8:1234::/60"), Gateway: netip.MustParseAddr("10.19.1.1"), Local: s.Local.IP, Peers: []netip.Addr{s.Remote.IP}}
	for label, alter := range map[string]func(*rules.Session){
		"gateway":       func(s *rules.Session) { s.UEIPv4 = guard.Gateway },
		"outside IPv4":  func(s *rules.Session) { s.UEIPv4 = netip.MustParseAddr("10.19.2.3") },
		"outside IPv6":  func(s *rules.Session) { s.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:1234:10::/64") },
		"outside peer":  func(s *rules.Session) { s.Remote.IP = netip.MustParseAddr("127.0.0.4") },
		"outside local": func(s *rules.Session) { s.Local.IP = netip.MustParseAddr("127.0.0.5") },
	} {
		t.Run(label, func(t *testing.T) {
			bad := s
			alter(&bad)
			store := rules.NewStoreWithApplier(2, guard)
			if _, err := store.Create(bad); !errors.Is(err, rules.ErrDataplane) || store.Count() != 0 {
				t.Fatalf("foreign admission: %v", err)
			}
			bad.Revision = 1
			if err := store.Restore([]rules.Session{bad}); !errors.Is(err, rules.ErrDataplane) || store.Count() != 0 {
				t.Fatalf("foreign restore: %v", err)
			}
		})
	}
}
