//go:build linux

package fastpath

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	videoSGW   = netip.MustParseAddr("10.199.3.5")
	tftUE6     = netip.MustParseAddr("2001:db8:1:2::abcd")
	host32     = netip.MustParseAddr("255.255.255.255")
	voiceTEID  = uint32(0x1001)
	videoTEID  = uint32(0x1002)
	voiceSGWTE = uint32(0x2001)
	videoSGWTE = uint32(0x2002)
)

func prefixMask(bits, length int) netip.Addr {
	var raw [16]byte
	for index := 0; index < bits; index++ {
		raw[index/8] |= 0x80 >> (index % 8)
	}
	if length == 4 {
		return netip.AddrFrom4([4]byte(raw[:4]))
	}
	return netip.AddrFrom16(raw)
}

// tftSession is an IMS-style PDN: a QCI 1 voice bearer (GBR) and a QCI 7
// bearer (non-GBR, under the APN-AMBR), with filters that exercise every
// component, both families, every direction and a precedence tie broken by
// PDR ID.
func tftSession() rules.Session {
	session := testSession()
	session.CPSEID = 70
	session.APNAMBR = rules.AggregateRate{QERID: 2, UplinkBPS: 100_000_000, DownlinkBPS: 100_000_000}
	session.DedicatedBearers = []rules.Bearer{
		{
			Local: rules.Tunnel{TEID: voiceTEID, IP: testLocal}, Remote: rules.Tunnel{TEID: voiceSGWTE, IP: testSGW},
			UplinkFARID: 3, DownlinkFARID: 4, UplinkGateOpen: true, DownlinkGateOpen: true,
			QERID: 3, URRID: 10, MeasureVolume: true, QCI: 1, ARP: 2, DownlinkMark: pfcp.TransportMark(47),
			Filters: []rules.FlowFilter{
				{PDRID: 10, Precedence: 10, Direction: gtpv2.TFTDirectionBidirectional, Filter: gtpv2.IPv4PacketFilter{
					HasRemoteAddress: true, RemoteAddress: testServer, RemoteAddressMask: host32,
					HasProtocol: true, Protocol: 17, HasLocalPort: true, LocalPortLow: 50000, LocalPortHigh: 50001,
				}},
				{PDRID: 11, Precedence: 20, Direction: gtpv2.TFTDirectionDownlink, Filter: gtpv2.IPv4PacketFilter{
					HasProtocol: true, Protocol: 17, HasRemotePort: true, RemotePortLow: 30000, RemotePortHigh: 30010,
				}},
				{PDRID: 12, Precedence: 30, Direction: gtpv2.TFTDirectionUplink, Filter: gtpv2.IPv4PacketFilter{
					HasRemoteAddress: true, RemoteAddress: netip.MustParseAddr("2001:db8:ffff::"), RemoteAddressMask: prefixMask(48, 16),
				}},
				{PDRID: 13, Precedence: 40, Direction: gtpv2.TFTDirectionBidirectional, Filter: gtpv2.IPv4PacketFilter{
					HasLocalAddress: true, LocalAddress: tftUE6, LocalAddressMask: prefixMask(128, 16),
					HasProtocol: true, Protocol: 132,
				}},
			},
		},
		{
			Local: rules.Tunnel{TEID: videoTEID, IP: testLocal}, Remote: rules.Tunnel{TEID: videoSGWTE, IP: videoSGW},
			UplinkFARID: 5, DownlinkFARID: 6, UplinkGateOpen: true, DownlinkGateOpen: true,
			QERID: 4, URRID: 11, MeasureVolume: true, QCI: 7, ARP: 9, APNAMBRMember: true, DownlinkMark: pfcp.TransportMark(35),
			Filters: []rules.FlowFilter{
				// Ties with PDR 10 at precedence 10: PDR 10 comes first.
				{PDRID: 20, Precedence: 10, Direction: gtpv2.TFTDirectionBidirectional, Filter: gtpv2.IPv4PacketFilter{
					HasProtocol: true, Protocol: 6, HasTypeOfService: true, TypeOfService: 0xb8, TypeOfServiceMask: 0xfc,
				}},
				{PDRID: 21, Precedence: 5, Direction: gtpv2.TFTDirectionDownlink, Filter: gtpv2.IPv4PacketFilter{
					HasRemoteAddress: true, RemoteAddress: netip.MustParseAddr("10.198.0.0"), RemoteAddressMask: prefixMask(24, 4),
					HasRemotePort: true, RemotePortLow: 443, RemotePortHigh: 443,
				}},
				{PDRID: 22, Precedence: 50, Direction: gtpv2.TFTDirectionUplink, Filter: gtpv2.IPv4PacketFilter{
					HasRemoteAddress: true, RemoteAddress: netip.IPv6Unspecified(), RemoteAddressMask: netip.IPv6Unspecified(),
					HasTypeOfService: true, TypeOfService: 0x28, TypeOfServiceMask: 0xff,
				}},
			},
		},
	}
	return session
}

func createTFTSession(t *testing.T, store *rules.Store, session rules.Session) rules.Session {
	t.Helper()
	created, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	return created
}

// transportPacket builds an IPv4 or IPv6 packet with a transport header:
// ports for TCP, UDP and SCTP, an echo request for ICMP and ICMPv6.
func transportPacket(source, destination netip.Addr, protocol, tos uint8, sourcePort, destinationPort uint16, payload int) []byte {
	body := make([]byte, 20+payload)
	switch protocol {
	case 6, 17, 132:
		binary.BigEndian.PutUint16(body[0:], sourcePort)
		binary.BigEndian.PutUint16(body[2:], destinationPort)
		if protocol == 17 {
			binary.BigEndian.PutUint16(body[4:], uint16(len(body)))
		}
		// A checksum that is not the bare pseudo-header sum, so the packet
		// does not look partially checksummed (CHECKSUM_PARTIAL).
		offset := 6
		if protocol == 6 {
			offset = 16
		}
		if protocol != 132 {
			binary.BigEndian.PutUint16(body[offset:], 0x1234)
		}
	case 1:
		body[0] = 8
	case 58:
		body[0] = 128
	}
	for index := 20; index < len(body); index++ {
		body[index] = byte(index)
	}
	if source.Is4() {
		return withProtocol(ipv4Packet(source, destination, tos, 64, body), protocol)
	}
	return ipv6Packet(source, destination, protocol, 64, tos, body)
}

func withProtocol(packet []byte, protocol uint8) []byte {
	if packet[0]>>4 == 4 {
		packet[9] = protocol
		packet[10], packet[11] = 0, 0
		binary.BigEndian.PutUint16(packet[10:], checksum(packet[:20]))
	}
	return packet
}

// The kernel picks the bearer the portable path picks for every packet it
// forwards, in both hooks: downlink by the SDF filters in precedence order
// (LookupDownlinkPacket), uplink only when the bearer's own filters admit
// the packet (LookupUplinkPacket), with the bearer's tunnel and transport
// marking.
func TestKernelTFTClassificationMatchesPortable(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	allowTestEgress(t, backend)
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, tftSession())
	backend.ReconcileSession(session)
	if counters := backend.Counters(); counters.ActiveSessions != 1 || counters.DedicatedBearers != 2 || counters.SyncFailures != 0 {
		t.Fatalf("TFT session not installed: %+v", counters)
	}
	random := rand.New(rand.NewPCG(1, 2))
	remotes4 := []netip.Addr{testServer, netip.MustParseAddr("10.198.0.77"), netip.MustParseAddr("10.197.1.1")}
	remotes6 := []netip.Addr{testServ6, netip.MustParseAddr("2001:db8:ffff::9"), netip.MustParseAddr("2001:db8:fff0::9")}
	protocols := []uint8{6, 17, 132, 1, 58}
	ports := []uint16{50000, 50001, 50002, 30000, 30005, 30011, 443, 80, 5060}
	tos := []uint8{0, 0xb8, 0xb9, 0x28, 0x2a}
	pick := func(values []uint16) uint16 { return values[random.IntN(len(values))] }
	inner := func(uplink bool) (netip.Addr, []byte) {
		ue, remote := testUE4, remotes4[random.IntN(len(remotes4))]
		protocol := protocols[random.IntN(len(protocols))]
		if random.IntN(2) == 0 {
			ue, remote = tftUE6, remotes6[random.IntN(len(remotes6))]
		} else if protocol == 58 {
			protocol = 1
		}
		if ue.Is6() && protocol == 1 {
			protocol = 58
		}
		localPort, remotePort := pick(ports), pick(ports)
		class := tos[random.IntN(len(tos))]
		if uplink {
			return ue, transportPacket(ue, remote, protocol, class, localPort, remotePort, 40)
		}
		return ue, transportPacket(remote, ue, protocol, class, remotePort, localPort, 40)
	}

	bearerOf := map[uint32]string{session.Remote.TEID: "default", voiceSGWTE: "voice", videoSGWTE: "video"}
	steered := map[string]int{}
	for range 3000 {
		ue, packet := inner(false)
		want, ok := store.LookupDownlinkPacket(ue, packet)
		if !ok {
			t.Fatal("portable path does not know the UE")
		}
		etherType := uint16(0x0800)
		if ue.Is6() {
			etherType = 0x86dd
		}
		frame := ethernet(etherType, packet)
		action := assertSameDecision(t, backend, frame)
		if action != tcxPass {
			if packet[0]>>4 == 4 && packet[9] == 132 || packet[0]>>4 == 6 && packet[6] == 132 {
				continue // SCTP stays portable (CRC32c offload)
			}
			t.Fatalf("downlink % x: action %d, want forwarded", packet, action)
		}
		_, out := run(t, backend, frame)
		teid := binary.BigEndian.Uint32(out[46:50])
		if teid != want.Remote.TEID || netip.AddrFrom4([4]byte(out[30:34])) != want.Remote.IP ||
			out[15] != want.DownlinkMark.Apply(0) {
			t.Fatalf("downlink % x: kernel chose TEID %#x to %v DS %#x, portable %#x to %v DS %#x",
				packet, teid, netip.AddrFrom4([4]byte(out[30:34])), out[15], want.Remote.TEID, want.Remote.IP, want.DownlinkMark.Apply(0))
		}
		steered[bearerOf[teid]]++
	}
	for _, bearer := range []string{"default", "voice", "video"} {
		if steered[bearer] < 50 {
			t.Fatalf("downlink coverage %v: too few packets on %s", steered, bearer)
		}
	}

	accepted := map[uint32]int{}
	for _, tunnel := range []struct {
		teid uint32
		sgw  netip.Addr
	}{{session.Local.TEID, testSGW}, {voiceTEID, testSGW}, {videoTEID, videoSGW}} {
		for range 1500 {
			_, packet := inner(true)
			_, ok := store.LookupUplinkPacket(tunnel.teid, packet)
			action := assertSameDecision(t, backend, uplinkFrame(tunnel.sgw, 0, 0x30, 255, tunnel.teid, packet))
			if (action == tcxPass) != ok {
				t.Fatalf("uplink TEID %#x % x: kernel action %d, portable accepts %v", tunnel.teid, packet, action, ok)
			}
			if ok {
				accepted[tunnel.teid]++
			}
		}
	}
	if accepted[session.Local.TEID] != 1500 || accepted[voiceTEID] < 50 || accepted[videoTEID] < 50 ||
		accepted[voiceTEID] == 1500 || accepted[videoTEID] == 1500 {
		t.Fatalf("uplink coverage %v", accepted)
	}
	counters := backend.Counters()
	if counters.DedicatedUplinkPackets == 0 || counters.DedicatedDownlinkPackets == 0 || counters.MissingState != 0 {
		t.Fatalf("unexpected counters %+v", counters)
	}
}

// A dedicated bearer's packets leave from its own SGW-U tunnel with its
// FAR's transport marking, count in its own URR, and keep the inner DSCP.
func TestKernelDedicatedBearerTunnelMarkingAndUsage(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, tftSession())
	backend.ReconcileSession(session)
	packet := transportPacket(testServer, testUE4, 17, 0x2a, 4000, 50000, 60)
	rc, out := run(t, backend, ethernet(0x0800, packet))
	if rc != tcxPass {
		t.Fatalf("voice downlink action %d", rc)
	}
	if binary.BigEndian.Uint32(out[46:50]) != voiceSGWTE || out[15] != 0xb8 || out[50+1] != 0x2a {
		t.Fatalf("voice downlink: TEID %#x outer DS %#x inner DS %#x", binary.BigEndian.Uint32(out[46:50]), out[15], out[51])
	}
	uplink := transportPacket(testUE4, testServer, 17, 0xb8, 50001, 4000, 60)
	if rc, _ := run(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, voiceTEID, uplink)); rc != tcxPass {
		t.Fatalf("voice uplink action %d", rc)
	}
	// The voice tunnel admits only the voice flow (TS 23.401 clause 4.7.2.2).
	other := transportPacket(testUE4, testServer, 17, 0, 6000, 4000, 60)
	if rc, _ := run(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, voiceTEID, other)); rc != tcxNext {
		t.Fatalf("unmatched uplink on the voice bearer: action %d, want the portable path", rc)
	}
	usage := map[uint32]dataplaneUsage{}
	for _, entry := range backend.Usage() {
		usage[entry.URRID] = dataplaneUsage{entry.UplinkPackets, entry.DownlinkPackets}
	}
	if usage[10] != (dataplaneUsage{1, 1}) || usage[9] != (dataplaneUsage{}) {
		t.Fatalf("usage by URR %v", usage)
	}
}

type dataplaneUsage struct{ uplink, downlink uint64 }

// A GBR bearer is policed by its own MBR only; a non-GBR bearer by its MBR
// and the APN-AMBR it shares with the default bearer (TS 23.401 clause
// 4.7.3). A packet the shared bucket refuses leaves the bearer's tokens as
// they were.
func TestKernelDedicatedBearerPolicing(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	store := rules.NewStoreWithLimit(4)
	session := tftSession()
	downlink := transportPacket(testServer, testUE4, 17, 0, 4000, 50000, 200)
	bits := uint64(len(downlink)) * 8
	perBurst := func(packets uint64) uint64 { return packets * bits * 10 } // 100 ms burst
	session.APNAMBR.DownlinkBPS = perBurst(2)
	session.DedicatedBearers[0].MaxDownlinkBitsPerSecond = perBurst(1) // voice
	session.DedicatedBearers[1].MaxDownlinkBitsPerSecond = perBurst(3) // video
	session = createTFTSession(t, store, session)
	backend.ReconcileSession(session)
	if backend.Counters().SyncFailures != 0 {
		t.Fatal("sync failure")
	}

	voice := ethernet(0x0800, downlink)
	video := ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 443, 7000, 200))
	other := ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 9000, 7000, 200))
	key := bpfMeterKey{UpSeid: session.UPSEID, QerId: 4, Direction: directionDownlink}
	var before bpfMeterValue
	for _, step := range []struct {
		name  string
		frame []byte
		want  uint32
	}{
		{"voice within its MBR", voice, tcxPass},
		{"voice beyond its MBR", voice, tcxDrop},
		{"video takes one APN-AMBR packet", video, tcxPass},
		{"default bearer takes the other", other, tcxPass},
		{"APN-AMBR exhausted for the default bearer", other, tcxDrop},
		{"APN-AMBR exhausted for video", video, tcxDrop},
	} {
		if err := backend.objects.BearerMeters.Lookup(&key, &before); err != nil {
			t.Fatal(err)
		}
		if rc, _ := run(t, backend, step.frame); rc != step.want {
			t.Fatalf("%s: action %d, want %d", step.name, rc, step.want)
		}
	}
	// The final packet had bearer credit but no APN-AMBR credit. Its
	// unsuccessful attempt cannot spend the remaining bearer credit.
	var after bpfMeterValue
	if err := backend.objects.BearerMeters.Lookup(&key, &after); err != nil {
		t.Fatal(err)
	}
	if before.Tokens < bits || after.Tokens < before.Tokens {
		t.Fatalf("refused packet changed bearer tokens from %d to %d", before.Tokens, after.Tokens)
	}
	if counterValue(t, backend, counterRateDrops) != 3 {
		t.Fatalf("rate drops %d, want 3", counterValue(t, backend, counterRateDrops))
	}
}

// Adding and removing a bearer moves the PDN to a new revision without
// leaving state behind; a bearer keeps its slot, and a missing classifier is
// a fallback, never a wrong bearer.
func TestKernelDedicatedBearerRevisions(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	store := rules.NewStoreWithLimit(4)
	base := tftSession()
	video := base.DedicatedBearers[1]
	base.DedicatedBearers = base.DedicatedBearers[:1]
	base.DedicatedBearers[0].MaxUplinkBitsPerSecond = 1_000_000
	session := createTFTSession(t, store, base)
	backend.ReconcileSession(session)
	voiceSlot := backend.installed[session.UPSEID].slots[voiceTEID]

	added, err := store.Update(session.UPSEID, session.Revision, func(current *rules.Session) error {
		current.DedicatedBearers = append(current.DedicatedBearers, video)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.ReconcileSession(added)
	installed := backend.installed[session.UPSEID]
	if installed.slots[voiceTEID] != voiceSlot || len(installed.slots) != 2 || backend.Counters().DedicatedBearers != 2 {
		t.Fatalf("slots after adding video %v (voice was %d)", installed.slots, voiceSlot)
	}
	if rc, out := run(t, backend, ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 443, 7000, 40))); rc != tcxPass ||
		binary.BigEndian.Uint32(out[46:50]) != videoSGWTE {
		t.Fatalf("video after the change: action %d", rc)
	}
	if entries := mapLength(t, backend.objects.Bearers); entries != 2 {
		t.Fatalf("bearer entries %d, want 2 (the old revision's removed)", entries)
	}

	removed, err := store.Update(added.UPSEID, added.Revision, func(current *rules.Session) error {
		current.DedicatedBearers = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.ReconcileSession(removed)
	for name, valueMap := range map[string]*ebpf.Map{"bearers": backend.objects.Bearers, "classifiers": backend.objects.Classifiers, "bearer_meters": backend.objects.BearerMeters} {
		if entries := mapLength(t, valueMap); entries != 0 {
			t.Fatalf("%s keeps %d entries after the bearers left", name, entries)
		}
	}
	if entries := mapLength(t, backend.objects.UplinkTunnels); entries != 1 {
		t.Fatalf("uplink tunnels %d, want the default bearer's only", entries)
	}
	if rc, _ := run(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, voiceTEID, transportPacket(testUE4, testServer, 17, 0, 50000, 4000, 40))); rc != tcxNext {
		t.Fatalf("removed voice TEID: action %d, want the portable path", rc)
	}
	if backend.Counters().DedicatedBearers != 0 {
		t.Fatal("dedicated bearer gauge not cleared")
	}

	// A classifier lost from the map sends the PDN's downlink to the
	// portable path and counts as missing state.
	again, err := store.Update(removed.UPSEID, removed.Revision, func(current *rules.Session) error {
		current.DedicatedBearers = []rules.Bearer{video}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.ReconcileSession(again)
	key := bpfSessionKey{UpSeid: again.UPSEID, Revision: again.Revision}
	if err := backend.objects.Classifiers.Delete(&key); err != nil {
		t.Fatal(err)
	}
	if rc, _ := run(t, backend, ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 443, 7000, 40))); rc != tcxNext {
		t.Fatalf("missing classifier: action %d, want the portable path", rc)
	}
	if counterValue(t, backend, counterMissingState) != 1 {
		t.Fatal("missing classifier not counted")
	}
	backend.DeleteSession(again.UPSEID)
	for name, valueMap := range map[string]*ebpf.Map{"bearers": backend.objects.Bearers, "uplink_tunnels": backend.objects.UplinkTunnels, "sessions": backend.objects.Sessions} {
		if entries := mapLength(t, valueMap); entries != 0 {
			t.Fatalf("%s keeps %d entries after delete", name, entries)
		}
	}
}

func mapLength(t *testing.T, valueMap *ebpf.Map) int {
	t.Helper()
	count := 0
	iterator := valueMap.Iterate()
	var key, value []byte
	for iterator.Next(&key, &value) {
		count++
	}
	if err := iterator.Err(); err != nil {
		t.Fatal(err)
	}
	return count
}

// A map that fills while staging a revision cannot keep a partially
// installed PDN alive or consume the space needed by a later retry.
func TestKernelTFTStagingFailureCanRetry(t *testing.T) {
	backend := loadKernelTestBackendWithBearerCapacity(t, gtpuecn.Profile{}, 1)
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, tftSession())
	backend.ReconcileSession(session)
	if counters := backend.Counters(); counters.SyncFailures != 1 || counters.ActiveSessions != 0 || counters.DedicatedBearers != 0 {
		t.Fatalf("failed staging counters %+v", counters)
	}
	for _, m := range []*ebpf.Map{backend.objects.Bearers, backend.objects.Classifiers, backend.objects.RateStates, backend.objects.BearerMeters, backend.objects.UplinkTunnels, backend.objects.Sessions} {
		if n := mapLength(t, m); n != 0 {
			t.Fatalf("failed revision left %d entries in %s", n, m.String())
		}
	}
	session.DedicatedBearers = session.DedicatedBearers[:1]
	session.Revision++
	backend.ReconcileSession(session)
	if counters := backend.Counters(); counters.ActiveSessions != 1 || counters.DedicatedBearers != 1 || counters.SyncFailures != 1 {
		t.Fatalf("retry counters %+v", counters)
	}
}

// A bearer can be removed while the PDN is portable. Re-using its URR must
// never re-attribute that bearer's old fast-path volume.
func TestKernelTFTPortableRetiresRemovedUsage(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, tftSession())
	backend.ReconcileSession(session)
	packet := ethernet(0x0800, transportPacket(testServer, testUE4, 17, 0, 4000, 50000, 40))
	if rc, _ := run(t, backend, packet); rc != tcxPass {
		t.Fatal("voice packet was not forwarded")
	}
	backend.maxDedicated = 0
	session.Revision++
	backend.ReconcileSession(session)
	key := bpfUsageKey{UpSeid: session.UPSEID, UrrId: 10}
	var volume bpfUsageValue
	if err := backend.objects.UsageCounters.Lookup(&key, &volume); err != nil || volume.DownlinkPackets != 1 {
		t.Fatalf("withdrawn volume %+v, %v", volume, err)
	}
	session.Revision++
	session.DedicatedBearers = session.DedicatedBearers[1:]
	backend.ReconcileSession(session)
	if err := backend.objects.UsageCounters.Lookup(&key, &volume); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Fatalf("removed URR lookup: %v", err)
	}
	backend.maxDedicated = 16
	session = createTFTSession(t, rules.NewStoreWithLimit(4), tftSession())
	session.Revision = 4
	backend.ReconcileSession(session)
	if err := backend.objects.UsageCounters.Lookup(&key, &volume); err != nil || volume.DownlinkPackets != 0 {
		t.Fatalf("reused URR volume %+v: %v", volume, err)
	}
}

// Equal-precedence SDFs use PDR ID to break a tie (TS 29.244 §5.2.1).
// Closing the selected bearer's gate or receiving from the wrong tunnel
// peer must never let that flow through on a different bearer.
func TestKernelTFTTieAndClosedGates(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	allowTestEgress(t, backend)
	base := tftSession()
	filter := base.DedicatedBearers[0].Filters[0]
	filter.PDRID = 35
	base.DedicatedBearers[0].Filters = []rules.FlowFilter{filter}
	filter.PDRID = 34
	base.DedicatedBearers[1].Filters = []rules.FlowFilter{filter}
	store := rules.NewStoreWithLimit(4)
	session := createTFTSession(t, store, base)
	backend.ReconcileSession(session)
	downlink := transportPacket(testServer, testUE4, 17, 0, 4000, 50000, 40)
	frame := ethernet(0x0800, downlink)
	want, ok := store.LookupDownlinkPacket(testUE4, downlink)
	if !ok || want.Remote.TEID != videoSGWTE {
		t.Fatal("test filters did not tie on the second bearer's lower PDR ID")
	}
	if action, out := run(t, backend, frame); action != tcxPass || binary.BigEndian.Uint32(out[46:50]) != want.Remote.TEID {
		t.Fatal("wrong bearer for equal precedence")
	}
	uplink := transportPacket(testUE4, testServer, 17, 0, 50000, 4000, 40)
	if action := assertSameDecision(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, videoTEID, uplink)); action != tcxNext {
		t.Fatalf("wrong peer forwarded: %v", action)
	}
	updated, err := store.Update(session.UPSEID, session.Revision, func(current *rules.Session) error {
		current.DedicatedBearers[1].UplinkGateOpen = false
		current.DedicatedBearers[1].DownlinkGateOpen = false
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	backend.ReconcileSession(updated)
	for _, closed := range [][]byte{frame, uplinkFrame(videoSGW, 0, 0x30, 255, videoTEID, uplink)} {
		if action := assertSameDecision(t, backend, closed); action != tcxNext {
			t.Fatalf("closed gate forwarded: %v", action)
		}
	}
}
