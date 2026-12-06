//go:build linux

package dataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Run in an empty private network namespace. The real kernel IP stacks at
// SGi receive and answer echo requests; the simulated SGW holds only its
// ordinary UDP/GTP socket and the two delegated UE packet addresses.
func TestPortableDualStackWire(t *testing.T) {
	if os.Getenv("LODESTAR_DUALSTACK_WIRE_TEST") != "1" {
		t.Skip("requires isolated Linux netns")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("requires an empty network namespace")
	}
	ip := func(args ...string) {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v: %v: %s", args, err, out)
		}
	}
	cfg := v6session()
	ue6 := netip.MustParseAddr("2001:db8:1234:1:a23:44:cc:e54")
	srv6 := netip.MustParseAddr("2001:db8:77::9")
	srv4 := netip.MustParseAddr("10.19.3.9")
	ip("link", "set", "lo", "up")
	ip("addr", "add", srv4.String()+"/32", "dev", "lo")
	ip("-6", "addr", "add", srv6.String()+"/128", "dev", "lo", "nodad")
	store := rules.NewStore()
	f, err := Listen(Config{S5: netip.AddrPortFrom(cfg.Local.IP, 2152), AllowedSGWPeers: []netip.Addr{cfg.Remote.IP}, TunnelName: "dualsgi", Workers: 4}, store)
	if err != nil {
		t.Fatal(err)
	}
	store.SetObserver(f)
	current, err := store.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip("link", "set", "dualsgi", "up")
	ip("route", "add", cfg.UEIPv4.String()+"/32", "dev", "dualsgi")
	ip("-6", "route", "add", cfg.UEIPv6Prefix.String(), "dev", "dualsgi")
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(cfg.Remote.IP, 2152)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx) }()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("portable dataplane did not stop")
		}
	}()
	exchange := func(p []byte) []byte {
		t.Helper()
		wire := uplinkWire(t, 71, p)
		if _, err := conn.WriteToUDPAddrPort(wire, f.S5Addr()); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		raw := make([]byte, 2048)
		n, remote, err := conn.ReadFromUDPAddrPort(raw)
		if err != nil {
			t.Fatalf("no SGi response: %v counters=%+v", err, f.Counters())
		}
		h, out, err := gtpu.Parse(raw[:n])
		if err != nil || h.TEID != 72 || remote != f.S5Addr() {
			t.Fatalf("wrong S5-U response %v %v", h, err)
		}
		return out
	}
	token := []byte("dualstack-wire")
	echo := append([]byte{8, 0, 0, 0, 9, 7, 0, 1}, token...)
	checksum := func(b []byte) uint16 {
		var sum uint32
		for len(b) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(b))
			b = b[2:]
		}
		if len(b) > 0 {
			sum += uint32(b[0]) << 8
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		return ^uint16(sum)
	}
	binary.BigEndian.PutUint16(echo[2:4], checksum(echo))
	p4 := ipv4Packet(cfg.UEIPv4, srv4, echo)
	p4[9] = 1
	binary.BigEndian.PutUint16(p4[10:], checksum(p4[:20]))
	a := exchange(p4)
	parsed, ok := gtpv2.ParseIPPacket(a)
	if !ok || parsed.Source != srv4 || parsed.Destination != cfg.UEIPv4 || a[parsed.Transport] != 0 || !bytes.Equal(a[parsed.Transport+8:], token) {
		t.Fatalf("invalid IPv4 echo: %x", a)
	}
	rs := make([]byte, 8)
	rs[0] = 133
	binary.BigEndian.PutUint16(rs[2:], icmp6Checksum(handsetLocal, allRouters, rs))
	a = exchange(v6packet(handsetLocal, allRouters, 58, 255, rs))
	if len(a) != 96 || a[40] != 134 || a[59] != 0x40 || a[88] != 5 || binary.BigEndian.Uint32(a[92:]) != 1400 || netip.AddrFrom16([16]byte(a[72:])) != cfg.UEIPv6Prefix.Addr() {
		t.Fatal("missing delegated /64 in RA")
	}
	echo[0], echo[2], echo[3] = 128, 0, 0
	binary.BigEndian.PutUint16(echo[2:], icmp6Checksum(ue6, srv6, echo))
	a = exchange(v6packet(ue6, srv6, 58, 64, echo))
	parsed, ok = gtpv2.ParseIPPacket(a)
	if !ok || parsed.Source != srv6 || parsed.Destination != ue6 || a[40] != 129 || !bytes.Equal(a[48:], token) || icmp6Checksum(srv6, ue6, a[40:]) != 0 {
		t.Fatalf("invalid IPv6 echo: %x", a)
	}
	if f.Counters().UplinkTXPackets != 2 || f.Counters().DownlinkTXPackets != 3 || f.Counters().SpoofedSources != 0 {
		t.Fatalf("wrong PDN counters: %+v", f.Counters())
	}
	if err := store.Delete(current.UPSEID, current.Revision); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.LookupDownlink(ue6); ok {
		t.Fatal("deleted IPv6 PDN retained")
	}
	// The same physical worker also admits IPv6-only PDNs with no IPv4 owner.
	cfg.UEIPv4 = netip.Addr{}
	v6Only, err := store.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a = exchange(v6packet(ue6, srv6, 58, 64, echo))
	if len(a) < 48 || a[40] != 129 || !bytes.Equal(a[48:], token) {
		t.Fatal("IPv6-only bidirectional echo failed")
	}
	if _, err = conn.WriteToUDPAddrPort(uplinkWire(t, 71, p4), f.S5Addr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for f.Counters().SpoofedSources == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if f.Counters().SpoofedSources != 1 {
		t.Fatal("IPv6-only bearer accepted unowned IPv4 source")
	}
	if os.Getenv("LODESTAR_UNSOLICITED_RA") == "1" {
		var body [1024]byte
		conn.SetReadDeadline(time.Now().Add(17 * time.Second))
		n, peer, err := conn.ReadFromUDPAddrPort(body[:])
		if err != nil {
			t.Fatal(err)
		}
		h, p, err := gtpu.Parse(body[:n])
		if err != nil || peer != f.S5Addr() || h.TEID != cfg.Remote.TEID || len(p) != 96 || p[40] != 134 || p[59] != 0x40 || !bytes.Equal(p[24:40], allNodes.AsSlice()) || !bytes.Equal(p[72:88], cfg.UEIPv6Prefix.Addr().AsSlice()) || icmp6Checksum(routerLocal, allNodes, p[40:]) != 0 {
			t.Fatal("invalid unsolicited per-UE advertisement")
		}
		t.Log("received unsolicited all-nodes RA on the restored/active IPv6-only EPS link")
	}
	if err = store.Delete(v6Only.UPSEID, v6Only.Revision); err != nil {
		t.Fatal(err)
	}
}
