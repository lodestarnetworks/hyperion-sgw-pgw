//go:build linux

package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// Fixed-duration, fixed-endpoint qualification. Run only inside a fresh
// no-NIC guest or netns. Both receivers independently verify the same loaned
// bearer identifiers and the finite per-flow sequence space.
func TestClosedPGWPolicyLoad(t *testing.T) {
	mode := os.Getenv("LODESTAR_PGW_CLOSED_MODE")
	if mode == "" {
		t.Skip("requires private namespace")
	}
	uncapped := strings.HasSuffix(mode, "-headroom")
	mode = strings.TrimSuffix(mode, "-headroom")
	if !slices.Contains([]string{"portable4", "portable46", "kernel4"}, mode) {
		t.Fatal("unknown closed test mode")
	}
	nics, err := net.Interfaces()
	if err != nil || len(nics) != 1 || nics[0].Name != "lo" {
		t.Fatal("requires loopback-only namespace")
	}
	ip := func(a ...string) {
		t.Helper()
		o, e := exec.Command("ip", a...).CombinedOutput()
		if e != nil {
			t.Fatalf("ip %v: %v: %s", a, e, o)
		}
	}
	ip("link", "set", "lo", "up")
	local := netip.MustParseAddr("10.219.1.2")
	peer := netip.MustParseAddr("10.219.1.3")
	second := netip.MustParseAddr("10.219.1.4")
	srv4, srv6 := netip.MustParseAddr("10.219.3.9"), netip.MustParseAddr("fd33:219:3::9")
	for _, a := range []netip.Addr{local, peer, second, srv4} {
		ip("addr", "add", a.String()+"/32", "dev", "lo")
	}
	ip("-6", "addr", "add", srv6.String()+"/128", "dev", "lo", "nodad")
	pool := netip.MustParsePrefix("10.219.7.0/24")
	pool6 := netip.MustParsePrefix("fd33:219:200::/60")
	gateway := pool.Addr().Next()
	for _, n := range []string{"all", "default", "lo"} {
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+n+"/rp_filter", []byte("0"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var b Backend
	var store *rules.Store
	const workers = 4
	if mode == "kernel4" {
		k, err := OpenKernel(KernelConfig{S5: netip.AddrPortFrom(local, 2152), QCI1S5: netip.AddrPortFrom(second, 2152), AllowedSGWPeers: []netip.Addr{peer}, TunnelName: "pcap4", QCI1TunnelName: "pcap41", OwnershipFile: filepath.Join(t.TempDir(), "main"), QCI1OwnershipFile: filepath.Join(t.TempDir(), "ded"), UEPoolPrefix: pool, UEGateway: gateway, HashSize: 4096, MTU: 1400, SocketBufferBytes: 4 << 20, MaxSessions: 16, MaxPolicyFilters: 1024, QERBurstDuration: 25 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		b = k
		store = rules.NewStoreWithApplier(16, k)
	} else {
		g := PortableOwnership{IPv4: pool, IPv6: pool6, Gateway: gateway, Local: local, Peers: []netip.Addr{peer}}
		store = rules.NewStoreWithApplier(16, g)
		f, err := Listen(Config{S5: netip.AddrPortFrom(local, 2152), Workers: workers, LinkMTU: 1400, TunnelName: "pcap4", AllowedSGWPeers: []netip.Addr{peer}, SocketBufferBytes: 4 << 20, QERBurstDuration: 25 * time.Millisecond}, store)
		if err != nil {
			t.Fatal(err)
		}
		b = f
		store.SetObserver(f)
		ip("link", "set", "pcap4", "up")
		ip("route", "add", pool.String(), "dev", "pcap4")
		ip("-6", "route", "add", pool6.String(), "dev", "pcap4")
	}
	defer b.Close()
	const flows, innerSize = 8, 1200
	perFlow := 1500
	if uncapped {
		perFlow = 3000
	}
	const timespan = time.Second
	var pa [flows]netip.Addr
	var wire [flows][][]byte
	for i := range flows {
		s := rules.Session{CPSEID: uint64(60 + i), UPSEID: uint64(80 + i), UEIPv4: netip.AddrFrom4([4]byte{10, 219, 7, byte(i + 2)}), Local: rules.Tunnel{TEID: uint32(101 + i), IP: local}, Remote: rules.Tunnel{TEID: uint32(201 + i), IP: peer}, UplinkGateOpen: true, DownlinkGateOpen: true, QERID: 1, URRID: 2, MeasureVolume: true, MeasureDuration: true, MaxUplinkBitsPerSecond: 9_000_000, MaxDownlinkBitsPerSecond: 5_000_000}
		if uncapped {
			s.MaxUplinkBitsPerSecond, s.MaxDownlinkBitsPerSecond = 100_000_000, 100_000_000
		}
		pa[i] = s.UEIPv4
		if mode == "portable46" && i%2 == 1 {
			s.UEIPv6Prefix = netip.MustParsePrefix(fmt.Sprintf("fd33:219:200:%x::/64", i))
			a := s.UEIPv6Prefix.Addr().As16()
			a[15] = 44
			pa[i] = netip.AddrFrom16(a)
		}
		if _, err := store.Create(s); err != nil {
			t.Fatal(err)
		}
		for j := range perFlow {
			data := make([]byte, innerSize-20)
			if pa[i].Is6() {
				data = make([]byte, innerSize-40)
			}
			data[0] = 8
			binary.BigEndian.PutUint16(data[4:6], uint16(120+i))
			binary.BigEndian.PutUint16(data[6:8], uint16(j))
			copy(data[8:], []byte("pgw-closed"))
			var packet []byte
			if pa[i].Is4() {
				binary.BigEndian.PutUint16(data[2:], pgwEchoSum(data))
				packet = ipv4Packet(pa[i], srv4, data)
				packet[9] = 1
				binary.BigEndian.PutUint16(packet[10:], pgwEchoSum(packet[:20]))
			} else {
				data[0] = 128
				binary.BigEndian.PutUint16(data[2:], icmp6Checksum(pa[i], srv6, data))
				packet = v6packet(pa[i], srv6, 58, 64, data)
			}
			msg, err := gtpu.Marshal(gtpu.Header{TEID: s.Local.TEID, MessageType: gtpu.MessageGPDU}, packet)
			if err != nil {
				t.Fatal(err)
			}
			wire[i] = append(wire[i], msg)
		}
	}
	out, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(peer, 2152)))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err = out.SetReadBuffer(4 << 20); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.Serve(ctx)
	type accepted struct {
		count [flows]int
		err   error
	}
	result := make(chan accepted, 1)
	deadline := time.Now().Add(timespan + 400*time.Millisecond)
	go func() {
		var a accepted
		seen := [flows][3000]bool{}
		var buf [2048]byte
		_ = out.SetReadDeadline(deadline)
		for {
			n, from, e := out.ReadFromUDPAddrPort(buf[:])
			if e != nil {
				if neterr, ok := e.(net.Error); !ok || !neterr.Timeout() {
					a.err = e
				}
				result <- a
				return
			}
			h, body, e := gtpu.Parse(buf[:n])
			id := int(h.TEID) - 201
			if e != nil || from != b.S5Addr() || id < 0 || id >= flows || len(body) != innerSize {
				a.err = fmt.Errorf("unexpected reply from %v, tunnel %v, length %d", from, h, len(body))
				result <- a
				return
			}
			start := 20
			if pa[id].Is4() {
				if body[20] != 0 || !slices.Equal(body[12:16], srv4.AsSlice()) || !slices.Equal(body[16:20], pa[id].AsSlice()) {
					a.err = fmt.Errorf("wrong IPv4 response")
					result <- a
					return
				}
			} else {
				start = 40
				if body[40] != 129 || !slices.Equal(body[8:24], srv6.AsSlice()) || !slices.Equal(body[24:40], pa[id].AsSlice()) {
					a.err = fmt.Errorf("wrong IPv6 response")
					result <- a
					return
				}
			}
			seq := int(binary.BigEndian.Uint16(body[start+6:]))
			if seq >= perFlow || seen[id][seq] || binary.BigEndian.Uint16(body[start+4:]) != uint16(120+id) || string(body[start+8:start+18]) != "pgw-closed" {
				a.err = fmt.Errorf("invalid echo token")
				result <- a
				return
			}
			seen[id][seq] = true
			a.count[id]++
		}
	}()
	start := time.Now()
	for j := 0; j < perFlow; j += 3 {
		if pause := time.Until(start.Add(time.Duration(j) * timespan / time.Duration(perFlow))); pause > 0 {
			time.Sleep(pause)
		}
		for k := 0; k < 3; k++ {
			for i := range flows {
				if _, err := out.WriteToUDPAddrPort(wire[i][j+k], b.S5Addr()); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	end := time.Since(start)
	a := <-result
	if a.err != nil {
		t.Fatal(a.err)
	}
	observed := b.Counters()
	var sent, received uint64
	usage := b.Usage()
	if len(usage) != flows {
		t.Fatalf("missing URRs: %d", len(usage))
	}
	for _, u := range usage {
		id := int(u.UPSEID) - 80
		if id < 0 || id >= flows || u.URRID != 2 || u.DownlinkPackets != uint64(a.count[id]) || u.DownlinkBytes != u.DownlinkPackets*innerSize || u.UplinkBytes != u.UplinkPackets*innerSize || u.UplinkPackets < u.DownlinkPackets || u.UplinkPackets > uint64(perFlow) || (!uncapped && (u.UplinkPackets == u.DownlinkPackets || u.UplinkPackets == uint64(perFlow))) || u.DownlinkPackets < 50 {
			t.Fatalf("incorrect QER/URR reconciliation: %v, receiver %v", u, a.count)
		}
		sent += u.UplinkPackets
		received += u.DownlinkPackets
	}
	if !uncapped && observed.QERRateDrops == 0 {
		t.Fatal("expected QER policing above configured cap")
	}
	if mode != "kernel4" && slices.Contains(observed.WorkerUplinkPackets, 0) {
		t.Fatalf("idle uplink worker: %v", observed.WorkerUplinkPackets)
	}
	t.Logf("mode=%s headroom=%v flows=%d inner=%d offer_packets=%d elapsed=%v S5_to_SGi_mbps=%.3f SGi_to_S5_delivered_mbps=%.3f per_user_replies=%v qer_drops=%d UL_workers=%v DL_workers=%v URR_reconciled=true", mode, uncapped, flows, innerSize, flows*perFlow, end, float64(sent*innerSize*8)/end.Seconds()/1e6, float64(received*innerSize*8)/end.Seconds()/1e6, a.count, observed.QERRateDrops, observed.WorkerUplinkPackets, observed.WorkerDownlinkPackets)
}
func pgwEchoSum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
