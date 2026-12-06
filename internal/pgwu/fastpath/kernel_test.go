//go:build linux

package fastpath

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const tcxNext = 0xffffffff // TCX_NEXT (-1) as BPF_PROG_TEST_RUN reports it

var (
	testLocal  = netip.MustParseAddr("10.199.3.2")
	testSGW    = netip.MustParseAddr("10.199.3.1")
	testUE4    = netip.MustParseAddr("10.251.0.2")
	testUE6    = netip.MustParsePrefix("2001:db8:1:2::/64")
	testServer = netip.MustParseAddr("10.198.0.2")
	testServ6  = netip.MustParseAddr("2001:db8:ffff::2")
)

func loadKernelTestBackend(t *testing.T, ecn gtpuecn.Profile) *Backend {
	t.Helper()
	return loadKernelTestBackendWithBearerCapacity(t, ecn, 64)
}

func loadKernelTestBackendWithBearerCapacity(t *testing.T, ecn gtpuecn.Profile, capacity uint32) *Backend {
	t.Helper()
	if os.Getenv("SGW_NEXT_EBPF_TEST") != "1" {
		t.Skip("set SGW_NEXT_EBPF_TEST=1 as root to run kernel eBPF tests")
	}
	spec, err := loadBpf()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{bpfMapUplinkTunnels, bpfMapUeIpv4, bpfMapUeIpv6, bpfMapActiveRevisions,
		bpfMapSessions, bpfMapRateStates, bpfMapUsageCounters, bpfMapClassifiers, bpfMapBearers, bpfMapBearerMeters} {
		spec.Maps[name].MaxEntries = 64
	}
	spec.Maps[bpfMapBearers].MaxEntries = capacity
	backend, err := newBackend(spec, Config{LocalIP: testLocal, QERBurst: 100 * time.Millisecond, ECN: ecn, DedicatedBearers: true}, configFlagTest)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	return backend
}

func testSession() rules.Session {
	return rules.Session{
		UPSEID: 7, Revision: 1, UEIPv4: testUE4, UEIPv6Prefix: testUE6,
		Local: rules.Tunnel{TEID: 0x1000, IP: testLocal}, Remote: rules.Tunnel{TEID: 0x2000, IP: testSGW},
		UplinkGateOpen: true, DownlinkGateOpen: true, QERID: 1, URRID: 9, MeasureVolume: true,
	}
}

func install(t *testing.T, backend *Backend, session rules.Session) {
	t.Helper()
	backend.mu.Lock()
	err := backend.reconcileLocked(session)
	backend.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
}

func checksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

func ipv4Packet(src, dst netip.Addr, tos, ttl uint8, payload []byte) []byte {
	p := make([]byte, 20+len(payload))
	p[0], p[1], p[8], p[9] = 0x45, tos, ttl, 17
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(p[10:], checksum(p[:20]))
	copy(p[20:], payload)
	return p
}

func ipv6Packet(src, dst netip.Addr, next, hop, trafficClass uint8, payload []byte) []byte {
	p := make([]byte, 40+len(payload))
	binary.BigEndian.PutUint32(p[0:], 6<<28|uint32(trafficClass)<<20)
	binary.BigEndian.PutUint16(p[4:], uint16(len(payload)))
	p[6], p[7] = next, hop
	copy(p[8:24], src.AsSlice())
	copy(p[24:40], dst.AsSlice())
	copy(p[40:], payload)
	return p
}

func udpPayload(n int) []byte {
	p := make([]byte, 8+n)
	binary.BigEndian.PutUint16(p[0:], 40000)
	binary.BigEndian.PutUint16(p[2:], 5201)
	binary.BigEndian.PutUint16(p[4:], uint16(len(p)))
	for i := range n {
		p[8+i] = byte(i)
	}
	return p
}

func ethernet(etherType uint16, payload []byte) []byte {
	frame := make([]byte, 14+len(payload))
	copy(frame[0:6], []byte{2, 0, 0, 0, 0, 1})
	copy(frame[6:12], []byte{2, 0, 0, 0, 0, 2})
	binary.BigEndian.PutUint16(frame[12:], etherType)
	copy(frame[14:], payload)
	return frame
}

// uplinkFrame wraps an inner packet in Ethernet/IPv4/UDP/GTP-U from the SGW-U.
func uplinkFrame(source netip.Addr, outerTOS, gtpFlags, gtpType uint8, teid uint32, inner []byte) []byte {
	gtp := make([]byte, 8+len(inner))
	gtp[0], gtp[1] = gtpFlags, gtpType
	binary.BigEndian.PutUint16(gtp[2:], uint16(len(inner)))
	binary.BigEndian.PutUint32(gtp[4:], teid)
	copy(gtp[8:], inner)
	udp := make([]byte, 8+len(gtp))
	binary.BigEndian.PutUint16(udp[0:], 2152)
	binary.BigEndian.PutUint16(udp[2:], 2152)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], gtp)
	outer := make([]byte, 20+len(udp))
	outer[0], outer[1], outer[8], outer[9] = 0x45, outerTOS, 63, 17
	binary.BigEndian.PutUint16(outer[2:], uint16(len(outer)))
	copy(outer[12:16], source.AsSlice())
	copy(outer[16:20], testLocal.AsSlice())
	binary.BigEndian.PutUint16(outer[10:], checksum(outer[:20]))
	copy(outer[20:], udp)
	return ethernet(0x0800, outer)
}

func run(t *testing.T, backend *Backend, frame []byte) (uint32, []byte) {
	t.Helper()
	rc, out, err := backend.objects.PgwuIngress.Test(frame)
	if err != nil {
		t.Fatal(err)
	}
	return rc, out
}

func counterValue(t *testing.T, backend *Backend, index uint32) uint64 {
	t.Helper()
	return backend.counter(index)
}

func assertRoutedEthernet(t *testing.T, out []byte, etherType uint16) {
	t.Helper()
	if !bytes.Equal(out[0:6], bytes.Repeat([]byte{0x22}, 6)) || !bytes.Equal(out[6:12], bytes.Repeat([]byte{0x11}, 6)) ||
		binary.BigEndian.Uint16(out[12:14]) != etherType {
		t.Fatalf("unexpected routed Ethernet header % x", out[:14])
	}
}

// TS 29.281 clause 5.1 G-PDU decapsulation of a single-bearer IPv4 PDN,
// routed after the TTL decrement a forwarding router applies (RFC 791).
func TestKernelUplinkIPv4Decapsulation(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	install(t, backend, testSession())
	inner := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(100))
	rc, out := run(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner))
	if rc != 0 {
		t.Fatalf("action %d, want forwarded", rc)
	}
	assertRoutedEthernet(t, out, 0x0800)
	got := out[14:]
	if len(got) != len(inner) || got[8] != 63 || checksum(got[:20]) != 0 || !bytes.Equal(got[20:], inner[20:]) {
		t.Fatalf("unexpected decapsulated packet % x", got[:28])
	}
	if counterValue(t, backend, counterUplinkPackets) != 1 || counterValue(t, backend, counterUplinkBytes) != uint64(len(inner)) {
		t.Fatal("uplink counters not updated")
	}
	usage := backend.Usage()
	if len(usage) != 1 || usage[0].UPSEID != 7 || usage[0].URRID != 9 || usage[0].UplinkPackets != 1 ||
		usage[0].UplinkBytes != uint64(len(inner)) || usage[0].FirstPacket.IsZero() || time.Since(usage[0].LastPacket) > time.Minute {
		t.Fatalf("unexpected kernel usage %#v", usage)
	}
}

func TestKernelUplinkIPv6Decapsulation(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	install(t, backend, testSession())
	source := netip.MustParseAddr("2001:db8:1:2::abcd")
	inner := ipv6Packet(source, testServ6, 17, 64, 0, udpPayload(80))
	rc, out := run(t, backend, uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner))
	if rc != 0 {
		t.Fatalf("action %d, want forwarded", rc)
	}
	assertRoutedEthernet(t, out, 0x86dd)
	got := out[14:]
	if len(got) != len(inner) || got[7] != 63 || !bytes.Equal(got[8:], inner[8:]) {
		t.Fatalf("unexpected decapsulated IPv6 packet % x", got[:40])
	}
}

// Everything the portable PGW-U must decide continues unchanged.
func TestKernelUplinkFallsBackToPortablePath(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	install(t, backend, session)
	ok4 := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(40))
	options := append([]byte(nil), ok4...)
	options[0] = 0x46
	fragment := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(40))
	fragment[6] = 0x20 // more fragments
	binary.BigEndian.PutUint16(fragment[10:], 0)
	binary.BigEndian.PutUint16(fragment[10:], checksum(fragment[:20]))
	badChecksum := append([]byte(nil), ok4...)
	badChecksum[10] ^= 0xff
	rs := make([]byte, 16)
	rs[0] = 133
	cases := map[string][]byte{
		"spoofed IPv4 source":  uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(netip.MustParseAddr("10.251.0.99"), testServer, 0, 64, udpPayload(40))),
		"unknown TEID":         uplinkFrame(testSGW, 0, 0x30, 255, 0x9999, ok4),
		"other SGW-U":          uplinkFrame(netip.MustParseAddr("10.199.3.9"), 0, 0x30, 255, 0x1000, ok4),
		"TTL expiring":         uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 1, udpPayload(40))),
		"IPv4 options":         uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, options),
		"IPv4 fragment":        uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, fragment),
		"bad inner checksum":   uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, badChecksum),
		"multicast":            uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, netip.MustParseAddr("239.1.1.1"), 0, 64, udpPayload(40))),
		"router solicitation":  uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv6Packet(netip.MustParseAddr("2001:db8:1:2::1"), testServ6, 58, 255, 0, rs)),
		"link-local IPv6":      uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv6Packet(netip.MustParseAddr("fe80::1"), netip.MustParseAddr("ff02::2"), 58, 255, 0, rs)),
		"IPv6 other prefix":    uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv6Packet(netip.MustParseAddr("2001:db8:9::1"), testServ6, 17, 64, 0, udpPayload(40))),
		"IPv6 hop-by-hop":      uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv6Packet(netip.MustParseAddr("2001:db8:1:2::1"), testServ6, 0, 64, 0, udpPayload(40))),
		"GTP sequence number":  uplinkFrame(testSGW, 0, 0x32, 255, 0x1000, ok4),
		"echo request":         uplinkFrame(testSGW, 0, 0x30, 1, 0, nil),
		"CE over Not-ECT, ECN": nil, // covered in TestKernelECN
	}
	delete(cases, "CE over Not-ECT, ECN")
	for name, frame := range cases {
		rc, out := run(t, backend, frame)
		if rc != tcxNext || !bytes.Equal(out, frame) {
			t.Errorf("%s: action %d (changed=%v), want unchanged TCX_NEXT", name, rc, !bytes.Equal(out, frame))
		}
	}
	session.Revision, session.UplinkGateOpen = 2, false
	install(t, backend, session)
	frame := uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ok4)
	if rc, out := run(t, backend, frame); rc != tcxNext || !bytes.Equal(out, frame) {
		t.Fatalf("closed uplink gate: action %d, want unchanged TCX_NEXT", rc)
	}
	if counterValue(t, backend, counterUplinkPackets) != 0 {
		t.Fatal("a fallback packet was counted as forwarded")
	}
}

// TS 29.281 clause 5.1 encapsulation towards the SGW-U on the bearer's FAR,
// with the FAR's transport level marking (TS 29.244 clause 8.2.12).
func TestKernelDownlinkIPv4Encapsulation(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	session.DownlinkMark = pfcp.TransportMark(46 + 1)
	install(t, backend, session)
	inner := ipv4Packet(testServer, testUE4, 0, 64, udpPayload(200))
	rc, out := run(t, backend, ethernet(0x0800, inner))
	if rc != 0 {
		t.Fatalf("action %d, want forwarded", rc)
	}
	assertRoutedEthernet(t, out, 0x0800)
	outer := out[14:34]
	udp := out[34:42]
	gtp := out[42:50]
	got := out[50:]
	if outer[0] != 0x45 || outer[1] != 46<<2 || binary.BigEndian.Uint16(outer[2:]) != uint16(36+len(inner)) ||
		binary.BigEndian.Uint16(outer[6:]) != 0x4000 || outer[8] != 64 || outer[9] != 17 || checksum(outer) != 0 ||
		!bytes.Equal(outer[12:16], testLocal.AsSlice()) || !bytes.Equal(outer[16:20], testSGW.AsSlice()) {
		t.Fatalf("unexpected outer IPv4 header % x", outer)
	}
	if binary.BigEndian.Uint16(udp[0:]) != 2152 || binary.BigEndian.Uint16(udp[2:]) != 2152 ||
		binary.BigEndian.Uint16(udp[4:]) != uint16(16+len(inner)) || binary.BigEndian.Uint16(udp[6:]) != 0 {
		t.Fatalf("unexpected UDP header % x", udp)
	}
	if gtp[0] != 0x30 || gtp[1] != 255 || binary.BigEndian.Uint16(gtp[2:]) != uint16(len(inner)) ||
		binary.BigEndian.Uint32(gtp[4:]) != 0x2000 {
		t.Fatalf("unexpected GTP-U header % x", gtp)
	}
	if len(got) != len(inner) || got[8] != 63 || checksum(got[:20]) != 0 || !bytes.Equal(got[20:], inner[20:]) {
		t.Fatalf("unexpected inner packet % x", got[:28])
	}
	if counterValue(t, backend, counterDownlinkPackets) != 1 {
		t.Fatal("downlink counter not updated")
	}
}

func TestKernelDownlinkIPv6Encapsulation(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	install(t, backend, testSession())
	inner := ipv6Packet(testServ6, netip.MustParseAddr("2001:db8:1:2::abcd"), 17, 64, 0, udpPayload(120))
	rc, out := run(t, backend, ethernet(0x86dd, inner))
	if rc != 0 {
		t.Fatalf("action %d, want forwarded", rc)
	}
	assertRoutedEthernet(t, out, 0x0800)
	if binary.BigEndian.Uint32(out[46:50]) != 0x2000 || out[50]>>4 != 6 || out[50+7] != 63 || !bytes.Equal(out[50+8:], inner[8:]) {
		t.Fatalf("unexpected IPv6 encapsulation % x", out[14:90])
	}
}

func TestKernelDownlinkFallsBackToPortablePath(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	install(t, backend, session)
	fragment := ipv4Packet(testServer, testUE4, 0, 64, udpPayload(40))
	fragment[6] = 0x20
	binary.BigEndian.PutUint16(fragment[10:], 0)
	binary.BigEndian.PutUint16(fragment[10:], checksum(fragment[:20]))
	for name, frame := range map[string][]byte{
		"unknown UE":     ethernet(0x0800, ipv4Packet(testServer, netip.MustParseAddr("10.251.0.77"), 0, 64, udpPayload(40))),
		"fragment":       ethernet(0x0800, fragment),
		"TTL expiring":   ethernet(0x0800, ipv4Packet(testServer, testUE4, 0, 1, udpPayload(40))),
		"other IPv6 /64": ethernet(0x86dd, ipv6Packet(testServ6, netip.MustParseAddr("2001:db8:1:3::1"), 17, 64, 0, udpPayload(40))),
	} {
		if rc, out := run(t, backend, frame); rc != tcxNext || !bytes.Equal(out, frame) {
			t.Errorf("%s: action %d, want unchanged TCX_NEXT", name, rc)
		}
	}
	session.Revision, session.DownlinkGateOpen = 2, false
	install(t, backend, session)
	frame := ethernet(0x0800, ipv4Packet(testServer, testUE4, 0, 64, udpPayload(40)))
	if rc, out := run(t, backend, frame); rc != tcxNext || !bytes.Equal(out, frame) {
		t.Fatalf("closed downlink gate: action %d, want unchanged TCX_NEXT", rc)
	}
}

// TS 23.401 clause 4.7.3: the APN-AMBR is one meter shared by the PDN's
// non-GBR traffic; a packet is admitted only when every meter has tokens.
func TestKernelQERPolicing(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	// 100 ms burst at 80 kbit/s is 8000 bits: two 500-byte packets.
	session.APNAMBR = rules.AggregateRate{QERID: 2, DownlinkBPS: 80_000}
	install(t, backend, session)
	inner := ipv4Packet(testServer, testUE4, 0, 64, udpPayload(500-28))
	frame := ethernet(0x0800, inner)
	for i, want := range []uint32{0, 0, 2} {
		if rc, _ := run(t, backend, frame); rc != want {
			t.Fatalf("packet %d: action %d, want %d", i, rc, want)
		}
	}
	if counterValue(t, backend, counterRateDrops) != 1 {
		t.Fatal("rate drop not counted")
	}
	// Uplink has no rate here and is never policed.
	up := uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(1000)))
	for range 5 {
		if rc, _ := run(t, backend, up); rc != 0 {
			t.Fatalf("unpoliced uplink action %d", rc)
		}
	}
	// A rate change keeps the meter: like the portable bucket it refills at
	// the old rate up to the change and at the new rate afterwards.
	session.Revision, session.APNAMBR.DownlinkBPS = 2, 1_000_000_000
	install(t, backend, session)
	run(t, backend, frame)
	time.Sleep(2 * time.Millisecond)
	if rc, _ := run(t, backend, frame); rc != 0 {
		t.Fatalf("after raising the APN-AMBR: action %d", rc)
	}
}

// RFC 6040 normal-mode decapsulation and encapsulation, as the portable path.
func TestKernelECN(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{Decapsulate: true, NormalSGWUPeers: []netip.Addr{testSGW}})
	install(t, backend, testSession())
	inner := ipv4Packet(testUE4, testServer, 0x02, 64, udpPayload(60)) // ECT(0)
	rc, out := run(t, backend, uplinkFrame(testSGW, 0x03, 0x30, 255, 0x1000, inner))
	if rc != 0 || out[14+1]&3 != 3 || checksum(out[14:34]) != 0 {
		t.Fatalf("CE over ECT(0): action %d tos %#x", rc, out[15])
	}
	if counterValue(t, backend, counterECNDecapMarked) != 1 {
		t.Fatal("ECN marking not counted")
	}
	notECT := uplinkFrame(testSGW, 0x03, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(60)))
	if rc, out := run(t, backend, notECT); rc != tcxNext || !bytes.Equal(out, notECT) {
		t.Fatalf("CE over Not-ECT: action %d, want unchanged TCX_NEXT (portable drop)", rc)
	}
	down := ethernet(0x0800, ipv4Packet(testServer, testUE4, 0x01, 64, udpPayload(60))) // ECT(1)
	if rc, out := run(t, backend, down); rc != 0 || out[15]&3 != 1 {
		t.Fatalf("normal-mode encapsulation: action %d outer tos %#x", rc, out[15])
	}
}

// A changed FAR flips atomically to the new revision; deletion and dedicated
// bearers hand the PDN back to the portable path, which keeps its usage.
func TestKernelRevisionWithdrawAndDelete(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	install(t, backend, session)
	down := ethernet(0x0800, ipv4Packet(testServer, testUE4, 0, 64, udpPayload(60)))
	if rc, _ := run(t, backend, down); rc != 0 {
		t.Fatalf("initial action %d", rc)
	}
	session.Revision, session.Remote = 2, rules.Tunnel{TEID: 0x3000, IP: testSGW}
	install(t, backend, session)
	rc, out := run(t, backend, down)
	if rc != 0 || binary.BigEndian.Uint32(out[46:50]) != 0x3000 {
		t.Fatalf("after the FAR change: action %d TEID %#x", rc, binary.BigEndian.Uint32(out[46:50]))
	}
	var value bpfSessionValue
	if err := backend.objects.Sessions.Lookup(&bpfSessionKey{UpSeid: 7, Revision: 1}, &value); err == nil {
		t.Fatal("previous revision left installed")
	}

	dedicated := session
	dedicated.Revision = 3
	dedicated.DedicatedBearers = []rules.Bearer{{QCI: 1}}
	backend.ReconcileSession(dedicated)
	if rc, out := run(t, backend, down); rc != tcxNext || !bytes.Equal(out, down) {
		t.Fatalf("session with a dedicated bearer: action %d, want TCX_NEXT", rc)
	}
	if usage := backend.Usage(); len(usage) != 1 || usage[0].DownlinkPackets != 2 {
		t.Fatalf("withdrawn session lost its kernel usage %#v", usage)
	}
	backend.DeleteSession(7)
	if usage := backend.Usage(); len(usage) != 0 {
		t.Fatalf("deleted session kept kernel usage %#v", usage)
	}
	var key32 uint32
	var key64, owner uint64
	if backend.objects.UplinkTunnels.Iterate().Next(&key32, &owner) || backend.objects.UeIpv4.Iterate().Next(&key32, &owner) ||
		backend.objects.UeIpv6.Iterate().Next(&key64, &owner) || backend.objects.ActiveRevisions.Iterate().Next(&key64, &owner) {
		t.Fatal("an index entry survived DeleteSession")
	}
	if counters := backend.Counters(); counters.SyncFailures != 0 || counters.ActiveSessions != 0 {
		t.Fatalf("unexpected counters %#v", counters)
	}
}

// pseudoFold is the folded one's-complement sum of an IPv4/IPv6 pseudo header,
// the value Linux leaves in a CHECKSUM_PARTIAL TCP/UDP checksum field.
func pseudoFold(src, dst netip.Addr, protocol uint8, length int) uint16 {
	var pseudo []byte
	pseudo = append(pseudo, src.AsSlice()...)
	pseudo = append(pseudo, dst.AsSlice()...)
	if src.Is4() {
		pseudo = append(pseudo, 0, protocol, byte(length>>8), byte(length))
	} else {
		pseudo = append(pseudo, byte(length>>24), byte(length>>16), byte(length>>8), byte(length), 0, 0, 0, protocol)
	}
	return ^checksum(pseudo)
}

func tcpPayload(n int) []byte {
	p := make([]byte, 20+n)
	binary.BigEndian.PutUint16(p[0:], 443)
	binary.BigEndian.PutUint16(p[2:], 50000)
	p[12] = 5 << 4
	return p
}

// Packets whose checksum a device still has to finish (CHECKSUM_PARTIAL)
// never cross the tunnel in the kernel: the portable path completes them.
func TestKernelPartialChecksumsFallBack(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	install(t, backend, testSession())

	inner := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(64))
	up := uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner)
	udpLength := 16 + len(inner)
	binary.BigEndian.PutUint16(up[14+20+6:], pseudoFold(testSGW, testLocal, 17, udpLength))
	if rc, out := run(t, backend, up); rc != tcxNext || !bytes.Equal(out, up) {
		t.Fatalf("partial outer UDP checksum: action %d, want unchanged TCX_NEXT", rc)
	}

	tcp := ipv4Packet(testServer, testUE4, 0, 64, tcpPayload(100))
	tcp[9] = 6
	binary.BigEndian.PutUint16(tcp[10:], 0)
	binary.BigEndian.PutUint16(tcp[10:], checksum(tcp[:20]))
	binary.BigEndian.PutUint16(tcp[20+16:], pseudoFold(testServer, testUE4, 6, len(tcp)-20))
	down := ethernet(0x0800, tcp)
	if rc, out := run(t, backend, down); rc != tcxNext || !bytes.Equal(out, down) {
		t.Fatalf("partial inner TCP checksum: action %d, want unchanged TCX_NEXT", rc)
	}
	// The same segment with a complete checksum is forwarded.
	segment := tcp[20:]
	binary.BigEndian.PutUint16(segment[16:], 0)
	pseudo := append(append(append([]byte(nil), testServer.AsSlice()...), testUE4.AsSlice()...), 0, 6, byte(len(segment)>>8), byte(len(segment)))
	binary.BigEndian.PutUint16(segment[16:], checksum(append(pseudo, segment...)))
	if rc, _ := run(t, backend, ethernet(0x0800, tcp)); rc != 0 {
		t.Fatalf("complete inner TCP checksum: action %d, want forwarded", rc)
	}

	ue6 := netip.MustParseAddr("2001:db8:1:2::abcd")
	udp6 := udpPayload(80)
	binary.BigEndian.PutUint16(udp6[6:], pseudoFold(testServ6, ue6, 17, len(udp6)))
	down6 := ethernet(0x86dd, ipv6Packet(testServ6, ue6, 17, 64, 0, udp6))
	if rc, out := run(t, backend, down6); rc != tcxNext || !bytes.Equal(out, down6) {
		t.Fatalf("partial inner IPv6 UDP checksum: action %d, want unchanged TCX_NEXT", rc)
	}
	sctp := ipv4Packet(testServer, testUE4, 0, 64, make([]byte, 64))
	sctp[9] = 132
	binary.BigEndian.PutUint16(sctp[10:], 0)
	binary.BigEndian.PutUint16(sctp[10:], checksum(sctp[:20]))
	if rc, _ := run(t, backend, ethernet(0x0800, sctp)); rc != tcxNext {
		t.Fatalf("SCTP downlink: action %d, want TCX_NEXT", rc)
	}
}

// TS 23.402 clause 7: S2b-U tunnels from an ePDG terminate on the PGW-U like
// S5-U tunnels from an SGW-U. The fast path binds a session to its own
// access peer, so after a handover between LTE and Wi-Fi (the session's
// remote changes) only the new peer's G-PDUs take the fast path.
func TestKernelS2bTunnelFollowsTheAccessPeer(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	ePDG := netip.MustParseAddr("10.199.4.1")
	session := testSession()
	session.Remote = rules.Tunnel{TEID: 0x3000, IP: ePDG}
	install(t, backend, session)
	inner := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(60))
	if rc, _ := run(t, backend, uplinkFrame(ePDG, 0, 0x30, 255, 0x1000, inner)); rc != 0 {
		t.Fatalf("G-PDU from the ePDG: action %d, want forwarded", rc)
	}
	fromSGW := uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner)
	if rc, out := run(t, backend, fromSGW); rc != tcxNext || !bytes.Equal(out, fromSGW) {
		t.Fatalf("G-PDU from the SGW-U of an S2b session: action %d, want unchanged TCX_NEXT", rc)
	}
	// Handover back to LTE: the PGW-C moves the session's remote.
	session.Revision, session.Remote = 2, rules.Tunnel{TEID: 0x2000, IP: testSGW}
	install(t, backend, session)
	if rc, _ := run(t, backend, fromSGW); rc != 0 {
		t.Fatalf("G-PDU from the SGW-U after handover: action %d, want forwarded", rc)
	}
	fromEPDG := uplinkFrame(ePDG, 0, 0x30, 255, 0x1000, inner)
	if rc, out := run(t, backend, fromEPDG); rc != tcxNext || !bytes.Equal(out, fromEPDG) {
		t.Fatalf("G-PDU from the old ePDG: action %d, want unchanged TCX_NEXT", rc)
	}
}
