//go:build linux

package dataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// The SGi receiver and the simulated SGW-U are real Linux IPv6 sockets in a
// fresh namespace. The only route to the subscriber is the PGW-U's TUN.
func TestPortableECNIPv6Wire(t *testing.T) {
	if os.Getenv("LODESTAR_ECN_WIRE_TEST") != "1" {
		t.Skip("requires a private empty network namespace")
	}
	links, err := net.Interfaces()
	if err != nil || len(links) != 1 || links[0].Name != "lo" {
		t.Fatal("expected an empty network namespace", err)
	}
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("ip", args...).CombinedOutput(); err != nil {
			t.Fatalf("ip %v: %v %s", args, err, out)
		}
	}
	local, sgw, application, ue := netip.MustParseAddr("fd06::1"), netip.MustParseAddr("fd06::2"), netip.MustParseAddr("2001:db8:77::9"), netip.MustParseAddr("2001:db8:1234:1::23")
	ip("link", "set", "lo", "up")
	for _, addr := range []netip.Addr{local, sgw, application} {
		ip("-6", "addr", "add", addr.String()+"/128", "dev", "lo", "nodad")
	}
	session := v6session()
	session.Local.IP, session.Remote.IP, session.DownlinkMark = local, sgw, pfcp.TransportMark(47)
	store := rules.NewStore()
	f, err := Listen(Config{S5: netip.AddrPortFrom(local, 2152), AllowedSGWPeers: []netip.Addr{sgw}, ECN: gtpuecn.Profile{Decapsulate: true, NormalSGWUPeers: []netip.Addr{sgw}}, Workers: 2, PacketBatchSize: 8, TunnelName: "ecntun"}, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	store.SetObserver(f)
	row, err := store.Create(session)
	if err != nil {
		t.Fatal(err)
	}
	ip("link", "set", "ecntun", "up")
	ip("-6", "route", "add", session.UEIPv6Prefix.String(), "dev", "ecntun")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(2 * time.Second):
			t.Error("PGW-U did not stop")
		}
	})
	type endpoint struct {
		conn   *net.UDPConn
		reader *udpstats.Reader
		batch  *udpstats.Batch
	}
	listen := func(addr netip.AddrPort) endpoint {
		t.Helper()
		c, err := net.ListenUDP("udp6", net.UDPAddrFromAddrPort(addr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		r, err := udpstats.NewReader(c)
		if err != nil {
			t.Fatal(err)
		}
		if err = r.EnableReceiveTOS(); err != nil {
			t.Fatal(err)
		}
		b, err := r.NewBatch(1, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return endpoint{c, r, b}
	}
	receive := func(ep endpoint, timeout time.Duration) ([]byte, byte, error) {
		t.Helper()
		if err := ep.conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
			t.Fatal(err)
		}
		n, drops, err := ep.reader.ReadBatch(ep.batch)
		if err != nil {
			return nil, 0, err
		}
		if n != 1 || drops != 0 {
			t.Fatalf("unexpected receive count %d drops %d", n, drops)
		}
		d := ep.batch.Datagrams[0]
		return d.Buffer[:d.N], d.TOS, nil
	}
	app := listen(netip.AddrPortFrom(application, 43000))
	tunnel := listen(netip.AddrPortFrom(sgw, 2152))
	for inner, row := range ecnEgress {
		for outer, want := range row {
			tag := []byte{0xe1, byte(inner), byte(outer), 0x42}
			udp := make([]byte, 8+len(tag))
			binary.BigEndian.PutUint16(udp, 42000)
			binary.BigEndian.PutUint16(udp[2:], 43000)
			binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
			copy(udp[8:], tag)
			pseudo := make([]byte, 40, 40+len(udp))
			copy(pseudo, ue.AsSlice())
			copy(pseudo[16:], application.AsSlice())
			binary.BigEndian.PutUint32(pseudo[32:], uint32(len(udp)))
			pseudo[39] = 17
			sum := ecnChecksum(append(pseudo, udp...))
			if sum == 0 {
				sum = 0xffff
			}
			binary.BigEndian.PutUint16(udp[6:], sum)
			p := v6packet(ue, application, 17, 64, udp)
			p[0], p[1], p[2], p[3] = 0x6a, 0xc9|byte(inner<<4), 0xad, 0x1e
			if _, err = udpstats.WriteToS(tunnel.conn, uplinkWire(t, session.Local.TEID, p), f.S5Addr(), 0x48|byte(outer)); err != nil {
				t.Fatal(err)
			}
			timeout := time.Second
			if want < 0 {
				timeout = 150 * time.Millisecond
			}
			got, traffic, err := receive(app, timeout)
			if want < 0 {
				if !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("CE/Not-ECT reached SGi: %x %v", got, err)
				}
				continue
			}
			if err != nil || !bytes.Equal(tag, got) || traffic != 0xac|byte(want) {
				t.Fatalf("SGi inner=%d outer=%d traffic=%02x payload=%x %v", inner, outer, traffic, got, err)
			}
		}
	}
	for inner := range 4 {
		tag := []byte("0123")[inner : inner+1]
		if _, err = udpstats.WriteToS(app.conn, tag, netip.AddrPortFrom(ue, 42000), 0x54|byte(inner)); err != nil {
			t.Fatal(err)
		}
		wire, tos, err := receive(tunnel, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		h, body, err := gtpu.Parse(wire)
		if err != nil || h.TEID != session.Remote.TEID || tos != 0xb8|byte(inner) {
			t.Fatalf("outer traffic class %02x or tunnel: %v %v", tos, h, err)
		}
		packet, ok := gtpv2.ParseIPPacket(body)
		if !ok || packet.TrafficClass != 0x54|byte(inner) || !bytes.Equal(body[packet.Transport+8:], tag) {
			t.Fatal("inner datagram changed")
		}
	}
	c := f.Counters()
	if c.ECNDecapUnexpected != 5 || c.ECNDecapDrops != 1 || c.ECNDecapMarked != 3 || c.UplinkTXPackets != 15 || c.DownlinkTXPackets != 4 || c.S5SocketDrops != 0 || c.WriteErrors != 0 {
		t.Fatalf("bad matrix counters %+v", c)
	}
	rs := make([]byte, 8)
	rs[0] = 133
	binary.BigEndian.PutUint16(rs[2:], icmp6Checksum(handsetLocal, allRouters, rs))
	if _, err = udpstats.WriteToS(tunnel.conn, uplinkWire(t, session.Local.TEID, v6packet(handsetLocal, allRouters, 58, 255, rs)), f.S5Addr(), 3); err != nil {
		t.Fatal(err)
	}
	if _, _, err = receive(tunnel, 150*time.Millisecond); !errors.Is(err, os.ErrDeadlineExceeded) || f.Counters().ECNDecapDrops != 2 {
		t.Fatal("Not-ECT router solicitation with outer CE reached link control", err)
	}
	if err = store.Delete(row.UPSEID, row.Revision); err != nil {
		t.Fatal(err)
	}
	t.Log("IPv6 outer/inner: 16 uplinks, 15 SGi deliveries, 3 rewritten, 1 CE/Not-ECT discard, 4 downlinks preserved, PDN deleted")
}
