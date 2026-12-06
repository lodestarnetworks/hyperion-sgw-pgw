//go:build linux

package fastpath

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/xdpdev"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const (
	xdpDrop     = 1
	xdpPass     = 2
	xdpRedirect = 4
	tcxPass     = 0
	tcxDrop     = 2
)

func runXDP(t *testing.T, backend *Backend, frame []byte) (uint32, []byte) {
	t.Helper()
	rc, out, err := backend.objects.PgwuXdp.Test(frame)
	if err != nil {
		t.Fatal(err)
	}
	return rc, out
}

// allowTestEgress puts the loopback device, the test-mode next hop, in
// egress_ports.
func allowTestEgress(t *testing.T, backend *Backend) {
	t.Helper()
	ifindex := uint32(1)
	if err := backend.objects.EgressPorts.Put(&ifindex, &ifindex); err != nil {
		t.Fatal(err)
	}
}

// assertSameDecision runs a frame through both hooks: what TCX forwards XDP
// redirects with identical bytes, what TCX leaves to the portable path XDP
// passes unchanged, and what TCX drops XDP drops.
func assertSameDecision(t *testing.T, backend *Backend, frame []byte) uint32 {
	t.Helper()
	tcAction, tcOut := run(t, backend, frame)
	xdpAction, xdpOut := runXDP(t, backend, frame)
	switch tcAction {
	case tcxPass:
		if xdpAction != xdpRedirect || !bytes.Equal(xdpOut, tcOut) {
			t.Fatalf("TCX forwarded, XDP action %d, outputs equal %v\nxdp % x\ntcx % x", xdpAction, bytes.Equal(xdpOut, tcOut), xdpOut, tcOut)
		}
	case tcxNext:
		if xdpAction != xdpPass || !bytes.Equal(xdpOut, frame) {
			t.Fatalf("TCX left it to the portable path, XDP action %d, unchanged %v", xdpAction, bytes.Equal(xdpOut, frame))
		}
	case tcxDrop:
		if xdpAction != xdpDrop {
			t.Fatalf("TCX dropped, XDP action %d", xdpAction)
		}
	default:
		t.Fatalf("unexpected TCX action %d", tcAction)
	}
	return tcAction
}

// Both hooks take the same forwarding decisions and write the same bytes:
// decapsulation with the TTL / hop-limit decrement and RFC 6040 ECN,
// encapsulation with the FAR's transport marking, Ethernet padding, and
// every case left to the portable path.
func TestKernelXDPMatchesTCX(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{Decapsulate: true, NormalSGWUPeers: []netip.Addr{testSGW}})
	allowTestEgress(t, backend)
	session := testSession()
	session.DownlinkMark = pfcp.TransportMark(47) // EF
	install(t, backend, session)
	ue6 := netip.MustParseAddr("2001:db8:1:2::abcd")

	forwarded := []struct {
		name  string
		frame []byte
	}{
		{"uplink IPv4", uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(100)))},
		{"uplink IPv4 ECT(0) under CE", uplinkFrame(testSGW, 3, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0x02, 64, udpPayload(60)))},
		{"uplink IPv4 Not-ECT under ECT(0)", uplinkFrame(testSGW, 2, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0x20, 64, udpPayload(60)))},
		{"uplink IPv6", uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv6Packet(ue6, testServ6, 17, 64, 0, udpPayload(80)))},
		{"uplink IPv6 ECT(1) under CE", uplinkFrame(testSGW, 3, 0x30, 255, 0x1000, ipv6Packet(ue6, testServ6, 17, 64, 0x01, udpPayload(80)))},
		{"downlink IPv4", ethernet(0x0800, ipv4Packet(testServer, testUE4, 0x2a, 64, udpPayload(200)))},
		{"downlink IPv4 padded", ethernet(0x0800, append(ipv4Packet(testServer, testUE4, 0x01, 64, udpPayload(2)), make([]byte, 16)...))},
		{"downlink IPv6", ethernet(0x86dd, ipv6Packet(testServ6, ue6, 17, 64, 0x03, udpPayload(120)))},
	}
	for _, test := range forwarded {
		if action := assertSameDecision(t, backend, test.frame); action != tcxPass {
			t.Fatalf("%s: TCX action %d, want forwarded", test.name, action)
		}
	}
	leftToPortable := []struct {
		name  string
		frame []byte
	}{
		{"echo request", uplinkFrame(testSGW, 0, 0x32, 1, 0, make([]byte, 24))},
		{"unknown TEID", uplinkFrame(testSGW, 0, 0x30, 255, 0x9999, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(20)))},
		{"other SGW-U", uplinkFrame(netip.MustParseAddr("10.199.3.9"), 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(20)))},
		{"spoofed UE", uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testServer, testServer, 0, 64, udpPayload(20)))},
		{"expiring TTL", uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 1, udpPayload(20)))},
		{"Not-ECT under CE", uplinkFrame(testSGW, 3, 0x30, 255, 0x1000, ipv4Packet(testUE4, testServer, 0, 64, udpPayload(20)))},
		{"downlink to an unknown UE", ethernet(0x0800, ipv4Packet(testServer, netip.MustParseAddr("10.251.0.99"), 0, 64, udpPayload(20)))},
		{"downlink router solicitation", ethernet(0x86dd, ipv6Packet(testServ6, ue6, 58, 255, 0, []byte{133, 0, 0, 0, 0, 0, 0, 0}))},
	}
	for _, test := range leftToPortable {
		if action := assertSameDecision(t, backend, test.frame); action != tcxNext {
			t.Fatalf("%s: TCX action %d, want the portable path", test.name, action)
		}
	}
	// Fallbacks are counted once, by the TCX stage.
	if got := counterValue(t, backend, counterFallbackPackets); got != uint64(len(leftToPortable)-1) {
		t.Fatalf("fallbacks %d, want %d (the unknown UE is not a candidate)", got, len(leftToPortable)-1)
	}
	if got := counterValue(t, backend, counterUplinkPackets) + counterValue(t, backend, counterDownlinkPackets); got != 2*uint64(len(forwarded)) {
		t.Fatalf("forwarded %d, want %d", got, 2*len(forwarded))
	}
}

// An egress device outside egress_ports sends the packet, unchanged and
// with every meter untouched, to the TCX stage.
func TestKernelXDPPassesWhenEgressCannotTransmit(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	session := testSession()
	inner := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(100))
	// One packet's worth of tokens: the TCX stage admits the packet only if
	// the XDP stage left the bucket alone.
	session.MaxUplinkBitsPerSecond = uint64(len(inner)) * 8 * 10
	install(t, backend, session)
	frame := uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner)
	action, out := runXDP(t, backend, frame)
	if action != xdpPass || !bytes.Equal(out, frame) {
		t.Fatalf("action %d unchanged %v, want unchanged XDP_PASS", action, bytes.Equal(out, frame))
	}
	if counterValue(t, backend, counterXDPEgressPasses) != 1 || counterValue(t, backend, counterUplinkPackets) != 0 ||
		counterValue(t, backend, counterFallbackPackets) != 0 || counterValue(t, backend, counterRateDrops) != 0 {
		t.Fatal("unexpected counters after an XDP egress pass")
	}
	if action, _ := run(t, backend, frame); action != tcxPass {
		t.Fatalf("TCX action %d after the XDP pass, want forwarded", action)
	}
	if usage := backend.Usage(); len(usage) != 1 || usage[0].UplinkPackets != 1 {
		t.Fatalf("usage %#v, want the packet counted once", usage)
	}
}

// MBR policing drops in XDP exactly as in TCX.
func TestKernelXDPPolicesLikeTCX(t *testing.T) {
	backend := loadKernelTestBackend(t, gtpuecn.Profile{})
	allowTestEgress(t, backend)
	session := testSession()
	inner := ipv4Packet(testServer, testUE4, 0, 64, udpPayload(1000))
	session.MaxDownlinkBitsPerSecond = uint64(len(inner)) * 8 * 10 // one packet per 100 ms burst
	install(t, backend, session)
	frame := ethernet(0x0800, inner)
	if action, _ := runXDP(t, backend, frame); action != xdpRedirect {
		t.Fatalf("first packet action %d, want XDP_REDIRECT", action)
	}
	if action, _ := runXDP(t, backend, frame); action != xdpDrop {
		t.Fatalf("second packet action %d, want XDP_DROP", action)
	}
	if counterValue(t, backend, counterRateDrops) != 1 {
		t.Fatal("rate drop not counted")
	}
}

func setupLink(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

// Native XDP on a worker-style veth, end to end: the PGW-U decapsulates an
// uplink G-PDU and encapsulates downlink back out of the same veth, as on
// the pilot's worker uepeer, through the devmap.
func TestBackendXDPForwardsBothDirectionsOnOneVeth(t *testing.T) {
	if os.Getenv("SGW_NEXT_EBPF_TEST") != "1" {
		t.Skip("set SGW_NEXT_EBPF_TEST=1 as root to run kernel eBPF tests")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range interfaces {
		if device.Name != "lo" {
			t.Skipf("requires a private network namespace (found %s)", device.Name)
		}
	}
	setupLink(t, "link", "add", "xtp0", "type", "veth", "peer", "name", "xtp1")
	for _, name := range []string{"lo", "xtp0", "xtp1"} {
		setupLink(t, "link", "set", name, "up")
	}
	setupLink(t, "addr", "add", testLocal.String()+"/24", "dev", "xtp0")
	peer, err := net.InterfaceByName("xtp1")
	if err != nil {
		t.Fatal(err)
	}
	setupLink(t, "neigh", "replace", testSGW.String(), "lladdr", peer.HardwareAddr.String(), "dev", "xtp0", "nud", "permanent")
	setupLink(t, "route", "add", "10.198.0.0/24", "via", testSGW.String(), "dev", "xtp0")
	if err := os.WriteFile("/proc/sys/net/ipv4/conf/all/forwarding", []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ethtool", "-K", "xtp1", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("ethtool: %v: %s", err, out)
	}

	if _, err := Open(Config{Interfaces: []string{"xtp0"}, LocalIP: testLocal, MaxSessions: 16, Mode: ModeXDP, XDPAttach: "offload"}); err == nil {
		t.Fatal("unknown xdp_attach accepted")
	}
	backend, err := Open(Config{Interfaces: []string{"xtp0"}, LocalIP: testLocal, MaxSessions: 16, QERBurst: 100 * time.Millisecond, Mode: ModeXDP})
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if backend.Mode() != "ebpf-xdp" || backend.xdpAttach != xdpdev.AttachNative {
		t.Fatalf("mode %q attach %q", backend.Mode(), backend.xdpAttach)
	}
	if targets := backend.ports.Targets(); len(targets) != 1 {
		t.Fatalf("redirect targets %v, want xtp0", targets)
	}
	session := testSession()
	session.DownlinkMark = pfcp.TransportMark(35) // AF41
	backend.ReconcileSession(session)
	if backend.Counters().ActiveSessions != 1 {
		t.Fatalf("session not installed: %+v", backend.Counters())
	}

	capture := openCapture(t, "xtp1")
	sender := openCapture(t, "xtp1")
	local, err := net.InterfaceByName("xtp0")
	if err != nil {
		t.Fatal(err)
	}
	send := func(frame []byte) {
		copy(frame[0:6], local.HardwareAddr)
		copy(frame[6:12], peer.HardwareAddr)
		address := &unix.SockaddrLinklayer{Ifindex: peer.Index, Halen: 6}
		copy(address.Addr[:], local.HardwareAddr)
		if err := unix.Sendto(sender, frame, 0, address); err != nil {
			t.Fatal(err)
		}
	}

	inner := ipv4Packet(testUE4, testServer, 0, 64, udpPayload(100))
	send(uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner))
	got := captureFrame(t, capture, func(frame []byte) bool {
		return len(frame) >= 34 && binary.BigEndian.Uint16(frame[12:14]) == 0x0800 &&
			bytes.Equal(frame[26:30], testUE4.AsSlice()) && bytes.Equal(frame[30:34], testServer.AsSlice())
	})
	if got == nil {
		t.Fatalf("no decapsulated packet left xtp0; counters %+v", backend.Counters())
	}
	if !bytes.Equal(got[0:6], peer.HardwareAddr) || got[22] != 63 || checksum(got[14:34]) != 0 || !bytes.Equal(got[34:], inner[20:]) {
		t.Fatalf("unexpected decapsulated packet % x", got[:34])
	}

	downlink := ipv4Packet(testServer, testUE4, 0x02, 64, udpPayload(150))
	send(ethernet(0x0800, downlink))
	got = captureFrame(t, capture, func(frame []byte) bool {
		return len(frame) >= 50 && binary.BigEndian.Uint16(frame[12:14]) == 0x0800 && frame[23] == 17 &&
			bytes.Equal(frame[26:30], testLocal.AsSlice()) && binary.BigEndian.Uint16(frame[36:38]) == 2152
	})
	if got == nil {
		t.Fatalf("no G-PDU left xtp0; counters %+v", backend.Counters())
	}
	if got[15] != 0x88 || binary.BigEndian.Uint32(got[46:50]) != 0x2000 || checksum(got[14:34]) != 0 || got[50+8] != 63 {
		t.Fatalf("unexpected G-PDU % x", got[:60])
	}
	counters := backend.Counters()
	if counters.UplinkPackets != 1 || counters.DownlinkPackets != 1 || counters.XDPEgressPasses != 0 || counters.XDPRedirectTargets != 1 {
		t.Fatalf("unexpected counters %+v", counters)
	}

	// Without GRO on the peer, xtp0 cannot take XDP frames: the devmap
	// empties and the TCX stage forwards instead.
	if out, err := exec.Command("ethtool", "-K", "xtp1", "gro", "off").CombinedOutput(); err != nil {
		t.Fatalf("ethtool: %v: %s", err, out)
	}
	deadline := time.Now().Add(5 * XDPRefreshInterval)
	for len(backend.ports.Targets()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("xtp0 stayed a redirect target without GRO on its peer")
		}
		time.Sleep(50 * time.Millisecond)
	}
	send(uplinkFrame(testSGW, 0, 0x30, 255, 0x1000, inner))
	if captureFrame(t, capture, func(frame []byte) bool {
		return len(frame) >= 34 && bytes.Equal(frame[26:30], testUE4.AsSlice()) && frame[22] == 63
	}) == nil {
		t.Fatalf("TCX stage did not forward; counters %+v", backend.Counters())
	}
	if counters := backend.Counters(); counters.XDPEgressPasses != 1 || counters.UplinkPackets != 2 {
		t.Fatalf("unexpected counters after GRO off %+v", counters)
	}
	backend.DeleteSession(session.UPSEID)
}

func openCapture(t *testing.T, name string) int {
	t.Helper()
	device, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	all := uint16(unix.ETH_P_ALL)<<8 | uint16(unix.ETH_P_ALL)>>8
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(all))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: all, Ifindex: device.Index}); err != nil {
		t.Fatal(err)
	}
	return fd
}

func captureFrame(t *testing.T, fd int, match func([]byte) bool) []byte {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	buffer := make([]byte, 4096)
	tv := unix.NsecToTimeval(int64(100 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		t.Fatal(err)
	}
	for time.Now().Before(deadline) {
		n, from, err := unix.Recvfrom(fd, buffer, 0)
		if err != nil {
			continue
		}
		// Only frames xtp0 sent (incoming on xtp1), not our own transmits.
		if link, ok := from.(*unix.SockaddrLinklayer); ok && link.Pkttype == unix.PACKET_OUTGOING {
			continue
		}
		if match(buffer[:n]) {
			return append([]byte(nil), buffer[:n]...)
		}
	}
	return nil
}
