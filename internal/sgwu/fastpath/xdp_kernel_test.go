//go:build linux

package fastpath

import (
	"bytes"
	"encoding/binary"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/xdpdev"
)

const (
	xdpDrop     = 1
	xdpPass     = 2
	xdpRedirect = 4
	// testEgress is the loopback device of the test's network namespace: a
	// device that exists, so it can enter egress_ports.
	testEgress = 1
)

func allowXDPEgress(t *testing.T, objects *bpfObjects, ifindex uint32) {
	t.Helper()
	if err := objects.EgressPorts.Put(&ifindex, &ifindex); err != nil {
		t.Fatal(err)
	}
}

func setTestEgress(t *testing.T, objects *bpfObjects, revision uint64, mutate func(*bpfRuleValue)) {
	t.Helper()
	key := bpfRuleKey{UpSeid: 10, Revision: revision, Source: sideAccess, Teid: 100}
	var rule bpfRuleValue
	if err := objects.PacketRules.Lookup(&key, &rule); err != nil {
		t.Fatal(err)
	}
	rule.EgressIfindex = testEgress
	if mutate != nil {
		mutate(&rule)
	}
	if err := objects.PacketRules.Update(&key, &rule, ebpf.UpdateAny); err != nil {
		t.Fatal(err)
	}
}

// The XDP program takes the TCX program's decisions and produces the same
// bytes, including the incremental checksums, the transport marking (the
// ECN bits and the inner packet untouched) and an absent UDP checksum.
func TestKernelXDPRewriteMatchesTCX(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	allowXDPEgress(t, &objects, testEgress)
	for _, udpChecksum := range []bool{true, false} {
		for _, mark := range []uint32{0, 47, 1} {
			for ecn := uint8(0); ecn < 4; ecn++ {
				setTestEgress(t, &objects, 1, func(rule *bpfRuleValue) { rule.TransportMark = mark })
				input := kernelTestPacket(t, udpChecksum)
				ip := input[14:34]
				ip[1] = 0x70 | ecn
				ip[10], ip[11] = 0, 0
				binary.BigEndian.PutUint16(ip[10:12], internetChecksum(ip))
				if udpChecksum {
					binary.BigEndian.PutUint16(input[40:42], 0)
					binary.BigEndian.PutUint16(input[40:42], udpIPv4Checksum(ip[12:16], ip[16:20], input[34:]))
				}
				tcAction, tcOut, err := objects.SgwuAccessIngress.Test(input)
				if err != nil || tcAction != 0 {
					t.Fatalf("TCX action %d: %v", tcAction, err)
				}
				xdpAction, xdpOut, err := objects.SgwuAccessXdp.Test(input)
				if err != nil {
					t.Fatal(err)
				}
				if xdpAction != xdpRedirect {
					t.Fatalf("checksum %v mark %d ECN %d: XDP action %d, want XDP_REDIRECT", udpChecksum, mark, ecn, xdpAction)
				}
				if !bytes.Equal(xdpOut, tcOut) {
					t.Fatalf("checksum %v mark %d ECN %d: XDP output differs from TCX\nxdp % x\ntcx % x", udpChecksum, mark, ecn, xdpOut[:50], tcOut[:50])
				}
				assertKernelRewrite(t, xdpOut, 200, udpChecksum)
				if !udpChecksum && binary.BigEndian.Uint16(xdpOut[40:42]) != 0 {
					t.Fatal("an absent UDP checksum was filled in")
				}
				if !bytes.Equal(xdpOut[50:], input[50:]) {
					t.Fatal("inner packet changed")
				}
			}
		}
	}
	// TCX and XDP each forwarded every packet once.
	if got := kernelCounter(t, objects.Counters, counterForwardedPackets); got != 2*3*4*2 {
		t.Fatalf("forwarded %d, want %d", got, 2*3*4*2)
	}
}

// A computed UDP checksum of zero is sent as all ones (RFC 768), exactly as
// the TCX path's BPF_F_MARK_MANGLED_0 does. The payload word is chosen so
// that the rewritten datagram sums to zero.
func TestKernelXDPMangledZeroChecksumMatchesTCX(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	allowXDPEgress(t, &objects, testEgress)
	setTestEgress(t, &objects, 1, nil)
	var input []byte
	for word := 0; word <= 0xffff && input == nil; word++ {
		candidate := kernelTestPacket(t, false)
		binary.BigEndian.PutUint16(candidate[50:52], uint16(word))
		rewritten := append([]byte(nil), candidate...)
		copy(rewritten[26:30], mustTestAddr("10.253.2.1").AsSlice())
		copy(rewritten[30:34], mustTestAddr("10.253.2.2").AsSlice())
		binary.BigEndian.PutUint16(rewritten[34:36], 2152)
		binary.BigEndian.PutUint32(rewritten[46:50], 200)
		pseudo := make([]byte, 12+len(rewritten)-34)
		copy(pseudo[0:8], rewritten[26:34])
		pseudo[9] = 17
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(rewritten)-34))
		copy(pseudo[12:], rewritten[34:])
		if internetChecksum(pseudo) == 0 {
			binary.BigEndian.PutUint16(candidate[40:42], udpIPv4Checksum(candidate[26:30], candidate[30:34], candidate[34:]))
			input = candidate
		}
	}
	if input == nil {
		t.Fatal("no payload word gives a zero rewritten checksum")
	}
	_, tcOut, err := objects.SgwuAccessIngress.Test(input)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(tcOut[40:42]) != 0xffff {
		t.Fatalf("TCX wrote checksum %#x, want 0xffff", binary.BigEndian.Uint16(tcOut[40:42]))
	}
	action, xdpOut, err := objects.SgwuAccessXdp.Test(input)
	if err != nil || action != xdpRedirect || !bytes.Equal(xdpOut, tcOut) {
		t.Fatalf("action %d (%v), XDP output equals TCX %v", action, err, bytes.Equal(xdpOut, tcOut))
	}
}

// Only devices that transmit XDP frames are in egress_ports. For any other
// egress the XDP stage passes the packet, unchanged, to the TCX stage.
func TestKernelXDPPassesWhenEgressCannotTransmit(t *testing.T) {
	objects := loadKernelTestObjects(t)
	configureKernelTestSide(t, &objects, true)
	installKernelTestRule(t, &objects, 1, 200)
	setTestEgress(t, &objects, 1, nil)
	input := kernelTestPacket(t, true)
	action, output, err := objects.SgwuAccessXdp.Test(input)
	if err != nil {
		t.Fatal(err)
	}
	if action != xdpPass || !bytes.Equal(output, input) {
		t.Fatalf("action %d changed %v, want unchanged XDP_PASS", action, !bytes.Equal(output, input))
	}
	if got := kernelCounter(t, objects.Counters, counterXDPEgressPasses); got != 1 {
		t.Fatalf("XDP egress passes %d, want 1", got)
	}
	if kernelCounter(t, objects.Counters, counterForwardedPackets) != 0 || kernelCounter(t, objects.Counters, counterFallbackPackets) != 0 {
		t.Fatal("an XDP pass was counted as forwarded or as a portable fallback")
	}
}

// The XDP stage drops what the TCX stage drops and passes everything else
// unchanged. Fallbacks and route misses are counted once, by the TCX stage
// that sees the packet next.
func TestKernelXDPOwnershipMatchesTCX(t *testing.T) {
	t.Run("unauthorized peer", func(t *testing.T) {
		objects := loadKernelTestObjects(t)
		configureKernelTestSide(t, &objects, false)
		action, _, err := objects.SgwuAccessXdp.Test(kernelTestPacket(t, false))
		if err != nil || action != xdpDrop {
			t.Fatalf("action %d (%v), want XDP_DROP", action, err)
		}
		if kernelCounter(t, objects.Counters, counterUnauthorized) != 1 {
			t.Fatal("unauthorized peer not counted")
		}
	})
	t.Run("other eNB's bearer", func(t *testing.T) {
		objects := loadKernelTestObjects(t)
		configureKernelTestSide(t, &objects, true)
		installKernelTestRule(t, &objects, 1, 200)
		allowXDPEgress(t, &objects, testEgress)
		setTestEgress(t, &objects, 1, func(rule *bpfRuleValue) {
			rule.Flags = ruleFlagBindAccessPeer
			rule.AccessPeer = ipv4Native(mustTestAddr("10.253.1.9"))
		})
		action, _, err := objects.SgwuAccessXdp.Test(kernelTestPacket(t, true))
		if err != nil || action != xdpDrop {
			t.Fatalf("action %d (%v), want XDP_DROP", action, err)
		}
	})
	for name, prepare := range map[string]func(*testing.T, *bpfObjects) []byte{
		"unknown tunnel": func(t *testing.T, objects *bpfObjects) []byte {
			return kernelTestPacket(t, false)
		},
		"truncated": func(t *testing.T, objects *bpfObjects) []byte {
			installKernelTestRule(t, objects, 1, 200)
			setTestEgress(t, objects, 1, nil)
			packet := kernelTestPacket(t, false)
			return packet[:len(packet)-1]
		},
		"route miss": func(t *testing.T, objects *bpfObjects) []byte {
			source := sideAccess
			side := bpfSideConfiguration{LocalIp: ipv4Native(mustTestAddr("10.253.1.1")), Flags: 1 | sideFlagRouteLookup}
			if err := objects.SideConfigurations.Update(&source, &side, ebpf.UpdateAny); err != nil {
				t.Fatal(err)
			}
			installKernelTestRule(t, objects, 1, 200)
			return kernelTestPacket(t, true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			objects := loadKernelTestObjects(t)
			configureKernelTestSide(t, &objects, true)
			allowXDPEgress(t, &objects, testEgress)
			input := prepare(t, &objects)
			action, output, err := objects.SgwuAccessXdp.Test(input)
			if err != nil || action != xdpPass || !bytes.Equal(output, input) {
				t.Fatalf("action %d (%v), want unchanged XDP_PASS", action, err)
			}
			if kernelCounter(t, objects.Counters, counterFallbackPackets) != 0 || kernelCounter(t, objects.Counters, counterRouteMisses) != 0 {
				t.Fatal("the XDP stage counted a fallback the TCX stage counts")
			}
			if _, _, err := objects.SgwuAccessIngress.Test(input); err != nil {
				t.Fatal(err)
			}
			if kernelCounter(t, objects.Counters, counterFallbackPackets) != 1 {
				t.Fatal("the TCX stage did not count the fallback once")
			}
		})
	}
}

// testLink runs ip(8) inside the test's private network namespace.
func testLink(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
		t.Fatalf("ip %s: %v: %s", strings.Join(args, " "), err, out)
	}
}

func requireIsolatedNetns(t *testing.T) {
	t.Helper()
	// The kernel tests run under unshare -n: a namespace whose only device
	// is lo. Anywhere else, creating links would touch the host.
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, device := range interfaces {
		if device.Name != "lo" && !strings.HasPrefix(device.Name, "xt") {
			t.Skipf("requires a private network namespace (found %s)", device.Name)
		}
	}
}

// Native XDP on veths, end to end: a G-PDU sent into one veth pair leaves
// the other rewritten, through the devmap. The redirect target joins
// egress_ports only once its peer can receive XDP frames (GRO here), and
// a driver without native XDP is refused rather than run generic.
func TestBackendXDPRedirectsThroughDevmap(t *testing.T) {
	loadKernelTestObjects(t) // skips unless SGW_NEXT_EBPF_TEST=1
	requireIsolatedNetns(t)
	testLink(t, "link", "add", "xta0", "type", "veth", "peer", "name", "xta1")
	t.Cleanup(func() { testLink(t, "link", "del", "xta0") })
	testLink(t, "link", "add", "xtc0", "type", "veth", "peer", "name", "xtc1")
	t.Cleanup(func() { testLink(t, "link", "del", "xtc0") })
	testLink(t, "link", "add", "xtd0", "type", "dummy")
	t.Cleanup(func() { testLink(t, "link", "del", "xtd0") })
	for _, name := range []string{"lo", "xta0", "xta1", "xtc0", "xtc1", "xtd0"} {
		testLink(t, "link", "set", name, "up")
	}
	testLink(t, "addr", "add", "10.253.1.1/24", "dev", "xta0")
	testLink(t, "addr", "add", "10.253.2.1/24", "dev", "xtc0")
	testLink(t, "addr", "add", "10.253.3.1/24", "dev", "xtd0")
	peerMAC, err := net.InterfaceByName("xtc1")
	if err != nil {
		t.Fatal(err)
	}
	accessDevice, err := net.InterfaceByName("xta0")
	if err != nil {
		t.Fatal(err)
	}
	store := rules.NewStoreWithLimit(16)
	outerCore := rules.FTEID{TEID: 200, IP: mustTestAddr("10.253.2.2")}
	outerAccess := rules.FTEID{TEID: 400, IP: mustTestAddr("10.253.1.2")}
	if _, err := store.Create(rules.Session{
		CPSEID: 1, UPSEID: 10,
		PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: mustTestAddr("10.253.1.1")}, FARID: 1},
			2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: mustTestAddr("10.253.2.1")}, FARID: 2},
		},
		FARs: map[uint32]rules.FAR{
			1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outerCore, TransportMark: 47},
			2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &outerAccess},
		},
		QERs: map[uint32]rules.QER{}, URRs: map[uint32]rules.URR{},
	}); err != nil {
		t.Fatal(err)
	}
	config := Config{
		Mode: ModeXDP, MaxRules: 64,
		Access: Side{Interface: "xta0", LocalIP: mustTestAddr("10.253.1.1"), Neighbours: []Neighbour{{IP: mustTestAddr("10.253.1.2"), MAC: net.HardwareAddr{2, 0, 0, 0, 1, 2}}}},
		Core:   Side{Interface: "xtc0", LocalIP: mustTestAddr("10.253.2.1"), Neighbours: []Neighbour{{IP: mustTestAddr("10.253.2.2"), MAC: peerMAC.HardwareAddr}}},
	}

	refused := config
	refused.Core.Interface, refused.Core.LocalIP = "xtd0", mustTestAddr("10.253.3.1")
	refused.Core.Neighbours = []Neighbour{{IP: mustTestAddr("10.253.3.2"), MAC: net.HardwareAddr{2, 0, 0, 0, 3, 2}}}
	if backend, err := Open(refused, store); err == nil || !strings.Contains(err.Error(), "no native XDP") {
		if backend != nil {
			_ = backend.Close()
		}
		t.Fatalf("native XDP on a dummy device: %v, want refused", err)
	}
	refused.XDPAttach = xdpdev.AttachGeneric
	generic, err := Open(refused, store)
	if err != nil {
		t.Fatalf("generic XDP: %v", err)
	}
	if generic.Mode() != "ebpf-xdp-generic/ipv4" || len(generic.ports.Targets()) != 2 {
		t.Fatalf("generic mode %q targets %v", generic.Mode(), generic.ports.Targets())
	}
	if err := generic.Close(); err != nil {
		t.Fatal(err)
	}

	backend, err := Open(config, store)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	if backend.Mode() != "ebpf-xdp/ipv4" {
		t.Fatalf("mode %q", backend.Mode())
	}
	// Neither veth peer has XDP or GRO: nothing can take redirects.
	for _, peer := range []string{"xta1", "xtc1"} {
		if out, err := exec.Command("ethtool", "-K", peer, "gro", "off").CombinedOutput(); err != nil {
			t.Fatalf("ethtool: %v: %s", err, out)
		}
	}
	if err := backend.ports.Refresh(); err != nil {
		t.Fatal(err)
	}
	if targets := backend.ports.Targets(); len(targets) != 0 {
		t.Fatalf("targets before GRO %v", targets)
	}
	if out, err := exec.Command("ethtool", "-K", "xtc1", "gro", "on").CombinedOutput(); err != nil {
		t.Fatalf("ethtool: %v: %s", err, out)
	}
	deadline := time.Now().Add(5 * XDPRefreshInterval)
	for len(backend.ports.Targets()) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("xtc0 never became a redirect target: %v", backend.ports.Targets())
		}
		time.Sleep(50 * time.Millisecond)
	}

	receiver := openPacketSocket(t, "xtc1")
	sender := openPacketSocket(t, "xta1")
	frame := kernelTestPacket(t, true)
	copy(frame[0:6], accessDevice.HardwareAddr)
	senderDevice, _ := net.InterfaceByName("xta1")
	copy(frame[6:12], senderDevice.HardwareAddr)
	address := &unix.SockaddrLinklayer{Ifindex: senderDevice.Index, Halen: 6}
	copy(address.Addr[:], accessDevice.HardwareAddr)
	if err := unix.Sendto(sender, frame, 0, address); err != nil {
		t.Fatal(err)
	}
	got := receiveGTPU(t, receiver, 2*time.Second)
	if got == nil {
		counters := backend.Counters()
		t.Fatalf("no G-PDU left xtc1; counters %+v", counters)
	}
	if !bytes.Equal(got[0:6], peerMAC.HardwareAddr) || !bytes.Equal(got[6:12], mustInterfaceMAC(t, "xtc0")) {
		t.Fatalf("unexpected Ethernet header % x", got[:14])
	}
	if binary.BigEndian.Uint32(got[46:50]) != 200 || got[15] != 0xb8 || internetChecksum(got[14:34]) != 0 ||
		!udpIPv4ChecksumValid(got[26:30], got[30:34], got[34:]) || !bytes.Equal(got[50:], frame[50:]) {
		t.Fatalf("unexpected rewritten G-PDU % x", got[:50])
	}
	counters := backend.Counters()
	if counters.ForwardedPackets != 1 || counters.XDPEgressPasses != 0 || counters.XDPRedirectTargets != 1 {
		t.Fatalf("unexpected counters %+v", counters)
	}
}

func mustInterfaceMAC(t *testing.T, name string) net.HardwareAddr {
	t.Helper()
	device, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	return device.HardwareAddr
}

func openPacketSocket(t *testing.T, name string) int {
	t.Helper()
	device, err := net.InterfaceByName(name)
	if err != nil {
		t.Fatal(err)
	}
	protocol := int(htons(unix.ETH_P_ALL))
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, protocol)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: htons(unix.ETH_P_ALL), Ifindex: device.Index}); err != nil {
		t.Fatal(err)
	}
	return fd
}

// receiveGTPU returns the first IPv4/UDP frame to port 2152 within timeout.
func receiveGTPU(t *testing.T, fd int, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	buffer := make([]byte, 2048)
	for time.Now().Before(deadline) {
		tv := unix.NsecToTimeval(int64(100 * time.Millisecond))
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			t.Fatal(err)
		}
		n, _, err := unix.Recvfrom(fd, buffer, 0)
		if err != nil {
			continue
		}
		frame := buffer[:n]
		if n >= 50 && binary.BigEndian.Uint16(frame[12:14]) == 0x0800 && frame[23] == 17 &&
			binary.BigEndian.Uint16(frame[36:38]) == 2152 {
			return append([]byte(nil), frame...)
		}
	}
	return nil
}

func htons(value uint16) uint16 { return value<<8 | value>>8 }
