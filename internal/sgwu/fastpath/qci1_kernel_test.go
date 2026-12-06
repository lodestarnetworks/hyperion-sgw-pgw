//go:build linux

package fastpath

import (
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"regexp"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"golang.org/x/sys/unix"
)

// TS 29.244 §5.4.13. A QCI 1 FAR explicitly marked for the egress voice
// queue must reach that queue after TCX rewrites and redirects the packet.
// Exercise an actual, bandwidth-limited HTB device with queued best effort.
func TestKernelQCI1OvertakesBulkOnShapedEgress(t *testing.T) {
	if os.Getenv("SGW_NEXT_EBPF_TEST") != "1" {
		t.Skip("requires root and a private network namespace")
	}
	devices, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, dev := range devices {
		if dev.Name != "lo" {
			t.Skip("requires an empty network namespace")
		}
	}
	t.Run("S5-U uplink", func(t *testing.T) { testShapedVoice(t, rules.SourceAccess) })
	t.Run("S1-U downlink", func(t *testing.T) { testShapedVoice(t, rules.SourceCore) })
}

func testShapedVoice(t *testing.T, source rules.SourceInterface) {
	run := func(command string, args ...string) {
		t.Helper()
		if out, err := exec.Command(command, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s %v: %v: %s", command, args, err, out)
		}
	}
	dev := func(name string) *net.Interface {
		t.Helper()
		link, err := net.InterfaceByName(name)
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	pair := func(name, peer, ip string) Side {
		t.Helper()
		run("ip", "link", "add", name, "type", "veth", "peer", "name", peer)
		t.Cleanup(func() { _ = exec.Command("ip", "link", "del", name).Run() })
		run("ip", "addr", "add", ip+".1/24", "dev", name)
		run("ip", "link", "set", name, "up")
		run("ip", "link", "set", peer, "up")
		return Side{Interface: name, LocalIP: mustTestAddr(ip + ".1"), Neighbours: []Neighbour{{IP: mustTestAddr(ip + ".2"), MAC: dev(peer).HardwareAddr}}}
	}
	ingress := pair("q1in", "q1sender", "10.253.1")
	egress := pair("q1out", "q1receive", "10.253.2")
	access, core := ingress, egress
	destination := rules.DestinationCore
	if source == rules.SourceCore {
		access, core = egress, ingress
		destination = rules.DestinationAccess
	}
	run("tc", "qdisc", "add", "dev", egress.Interface, "root", "handle", "1:", "htb", "default", "20")
	htb := func(parent, class, rate, ceiling, priority string) {
		t.Helper()
		run("tc", "class", "add", "dev", egress.Interface, "parent", parent, "classid", class, "htb", "rate", rate, "ceil", ceiling, "prio", priority, "burst", "1600b", "cburst", "1600b")
	}
	htb("1:", "1:1", "128kbit", "128kbit", "0")
	htb("1:1", "1:10", "96kbit", "128kbit", "0")
	htb("1:1", "1:20", "32kbit", "128kbit", "7")
	run("tc", "filter", "add", "dev", egress.Interface, "parent", "1:", "protocol", "ip", "pref", "1", "flower", "ip_proto", "udp", "dst_port", "2152", "ip_tos", "0xb8/0xfc", "classid", "1:10")

	store := rules.NewStoreWithLimit(4)
	create := func(seid uint64, teid uint32, qci uint8, mark pfcp.TransportMark) {
		t.Helper()
		session := rules.Session{UPSEID: seid, CPSEID: seid + 10, PDRs: map[uint16]rules.PDR{1: {ID: 1, SourceInterface: source, LocalFTEID: rules.FTEID{TEID: teid, IP: ingress.LocalIP}, FARID: 1, QERIDs: []uint32{1}}},
			FARs: map[uint32]rules.FAR{1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: destination, OuterHeader: &rules.FTEID{IP: egress.Neighbours[0].IP, TEID: teid + 100}, TransportMark: mark}},
			QERs: map[uint32]rules.QER{1: {ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, QCI: qci, ARP: 2}}}
		if qci == 1 {
			// A negotiated GBR voice bearer always has an MBR; the kernel
			// polices it.
			session.QERs[1] = rules.QER{ID: 1, UplinkGateOpen: true, DownlinkGateOpen: true, QCI: 1, ARP: 2,
				MaxUplinkBitsPerSecond: 128_000, MaxDownlinkBitsPerSecond: 128_000,
				GuaranteedUplinkBPS: 64_000, GuaranteedDownlinkBPS: 64_000}
		}
		if _, err := store.Create(session); err != nil {
			t.Fatal(err)
		}
	}
	create(1, 100, 9, 1)
	create(2, 101, 1, 47)
	backend, err := Open(Config{Access: access, Core: core, MaxRules: 16, Mode: ModeTCX, QCI1EgressDSCP: 46}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()

	open := func(index int) int {
		t.Helper()
		var protoBytes [2]byte
		binary.BigEndian.PutUint16(protoBytes[:], unix.ETH_P_IP)
		proto := binary.NativeEndian.Uint16(protoBytes[:])
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(proto))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = unix.Close(fd) })
		if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: index}); err != nil {
			t.Fatal(err)
		}
		return fd
	}
	sender := dev("q1sender")
	sendFD := open(sender.Index)
	recvFD := open(dev("q1receive").Index)
	timeout := unix.NsecToTimeval(int64(time.Second))
	if err := unix.SetsockoptTimeval(recvFD, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout); err != nil {
		t.Fatal(err)
	}
	frame := kernelTestPacket(t, false)
	copy(frame[:6], dev(ingress.Interface).HardwareAddr)
	copy(frame[6:12], sender.HardwareAddr)
	target := unix.SockaddrLinklayer{Ifindex: sender.Index, Halen: 6}
	copy(target.Addr[:], frame[:6])
	const bulk = 300
	for range bulk {
		if err := unix.Sendto(sendFD, frame, 0, &target); err != nil {
			t.Fatal(err)
		}
	}
	binary.BigEndian.PutUint32(frame[46:50], 101)
	if err := unix.Sendto(sendFD, frame, 0, &target); err != nil {
		t.Fatal(err)
	}

	bulkReceived, beforeVoice := 0, -1
	var pkt [2048]byte
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) && (bulkReceived < bulk || beforeVoice < 0) {
		n, _, err := unix.Recvfrom(recvFD, pkt[:], 0)
		if err != nil {
			if err == unix.EAGAIN || err == unix.EINTR {
				continue
			}
			t.Fatal(err)
		}
		if n < 50 || pkt[23] != 17 || binary.BigEndian.Uint16(pkt[36:38]) != 2152 {
			continue
		}
		switch binary.BigEndian.Uint32(pkt[46:50]) {
		case 200:
			if pkt[15]>>2 != 0 {
				t.Fatal("best effort marked as voice")
			}
			bulkReceived++
		case 201:
			if pkt[15]>>2 != 46 || beforeVoice >= 0 {
				t.Fatalf("unexpected voice frame (DSCP %d, previous index %d)", pkt[15]>>2, beforeVoice)
			}
			beforeVoice = bulkReceived
		}
	}
	if beforeVoice < 0 || beforeVoice >= bulk-10 || bulkReceived != bulk {
		t.Fatalf("voice arrived after %d bulk packets, %d of %d bulk received", beforeVoice, bulkReceived, bulk)
	}
	if f := backend.Counters().ForwardedPackets; f != bulk+1 {
		t.Fatalf("fast path forwarded %d of %d", f, bulk+1)
	}
	stats, err := exec.Command("tc", "-s", "class", "show", "dev", egress.Interface, "classid", "1:10").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`Sent [0-9]+ bytes 1 pkt \(dropped 0,`).Match(stats) {
		t.Fatalf("unexpected voice class counters: %s", stats)
	}
	t.Logf("voice arrived after %d of %d bulk packets; all were delivered", beforeVoice, bulk)
}
