//go:build linux

package dataplane

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"testing"
	"time"

	pt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	pc "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	pu "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// The two SGW-U boundary sockets receive the actual UDP source and outer
// traffic class. Run in a fresh Linux namespace with loopback up and TUN.
func TestPortableSxbEndMarkersAtOldSGW(t *testing.T) {
	if os.Getenv("LSN_G1_END_MARKER_WIRE") != "1" {
		t.Skip("requires isolated loopback/TUN namespace")
	}
	ifs, err := net.Interfaces()
	if err != nil || len(ifs) != 1 || ifs[0].Name != "lo" {
		t.Fatal("test requires loopback-only namespace")
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		t.Run(family, func(t *testing.T) { checkPortableSxbEndMarkers(t, family == "ipv6") })
	}
}

func checkPortableSxbEndMarkers(t *testing.T, ipv6 bool) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ap := func(n byte, port uint16) netip.AddrPort {
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 222, 99, n}), port)
	}
	local, old, next := ap(1, 2152), ap(2, 2152), ap(3, 2152)
	if ipv6 {
		local = netip.MustParseAddrPort("[fd22:99::1]:2152")
		old = netip.MustParseAddrPort("[fd22:99::2]:2152")
		next = netip.MustParseAddrPort("[fd22:99::3]:2152")
		for _, a := range []netip.AddrPort{local, old, next} {
			must(exec.Command("ip", "-6", "addr", "replace", a.Addr().String()+"/128", "dev", "lo", "nodad").Run())
		}
	}
	listen := func(a netip.AddrPort) *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(a))
		must(err)
		t.Cleanup(func() { c.Close() })
		return c
	}
	oldSGW, newSGW := listen(old), listen(next)
	rd, err := udpstats.NewReader(oldSGW)
	must(err)
	must(rd.EnableReceiveTOS())
	batch, err := rd.NewBatch(1, 2048)
	must(err)
	st := rules.NewStore()
	f, err := Listen(Config{InterSGWEndMarkers: true, S5: local, AllowedSGWPeers: []netip.Addr{old.Addr(), next.Addr()}, TunnelName: "g1markers", Workers: 2}, st)
	must(err)
	defer f.Close()
	st.SetObserver(f)
	trans := pt.DefaultConfig()
	s, err := pu.New(pu.Config{Listen: ap(4, 8805), Advertise: ap(4, 0).Addr(), UserIP: local.Addr(), AllowedCP: []netip.Addr{ap(5, 0).Addr()}, Transport: trans, EndMarkers: f}, st)
	must(err)
	defer s.Close()
	c, err := pc.New(pc.Config{Listen: ap(5, 8805), Advertise: ap(5, 0).Addr(), Remote: s.LocalAddr(), Transport: trans, QCIDSCP: pfcp.QCIDSCP{9: 8, 1: 46}})
	must(err)
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go s.Serve(ctx)
	go c.Serve(ctx)
	must(c.Associate(ctx))
	if !c.SupportsEndMarkers() {
		t.Fatal("Sxb Setup did not grant EMPU")
	}
	ue := netip.MustParseAddr("10.234.0.17")
	sess, err := c.Establish(ctx, pc.Establishment{CPSEID: 9, UEIPv4: ue, Local: pc.Tunnel{TEID: 110, IP: local.Addr()}, Remote: pc.Tunnel{TEID: 210, IP: old.Addr()}, QCI: 9, ARP: 8, APNAMBRUplinkBPS: 1000000, APNAMBRDownlinkBPS: 2000000})
	must(err)
	ded := pc.BearerPlan{Rules: pc.RuleIDs{UplinkPDRs: []uint16{21}, DownlinkPDRs: []uint16{22}, UplinkFAR: 11, DownlinkFAR: 12, QER: 2, URR: 2}, Local: pc.Tunnel{TEID: 111, IP: local.Addr()}, Remote: pc.Tunnel{TEID: 211, IP: old.Addr()}, QCI: 1, ARP: 2, UplinkBitrate: 128000, DownlinkBitrate: 256000,
		TFT: gtpv2.TrafficFlowTemplate{Operation: gtpv2.TFTOperationCreate, Filters: []gtpv2.PacketFilter{{ID: 1, Direction: gtpv2.TFTDirectionBidirectional, Precedence: 10, Components: []gtpv2.PacketFilterComponent{{Type: gtpv2.TFTComponentProtocol, Value: []byte{17}}, {Type: gtpv2.TFTComponentSingleLocalPort, Value: []byte{0x13, 0xc4}}}}}}}
	must(c.AddBearer(ctx, &sess, ded))
	moves := []pc.DownlinkMove{{FAR: sess.DefaultRules.DownlinkFAR, Remote: pc.Tunnel{TEID: 310, IP: next.Addr()}}, {FAR: 12, Remote: pc.Tunnel{TEID: 311, IP: next.Addr()}}}
	must(c.SwitchDownlinks(ctx, sess, moves))
	must(c.SwitchDownlinks(ctx, sess, moves))
	expected := map[uint32]uint8{210: 8 << 2, 211: 46 << 2}
	must(oldSGW.SetReadDeadline(time.Now().Add(time.Second)))
	for len(expected) > 0 {
		n, _, err := rd.ReadBatch(batch)
		must(err)
		if n != 1 {
			t.Fatal("missing source packet")
		}
		got := batch.Datagrams[0]
		h, p, err := gtpu.Parse(got.Buffer[:got.N])
		must(err)
		want, ok := expected[h.TEID]
		if !ok || got.N != 8 || got.Buffer[0] != 0x30 || h.MessageType != 254 || len(p) != 0 || got.Peer != local || got.TOS != want {
			t.Fatal("bad S5-U marker source, old tunnel, DSCP or payload", h, got.Peer, got.TOS)
		}
		delete(expected, h.TEID)
	}
	for _, c := range []*net.UDPConn{oldSGW, newSGW} {
		must(c.SetReadDeadline(time.Now().Add(30 * time.Millisecond)))
		_, _, err := c.ReadFromUDP(make([]byte, 128))
		if e, ok := err.(net.Error); !ok || !e.Timeout() {
			t.Fatal("unexpected marker on replay or target", err)
		}
	}
	counters := s.Counters()
	if counters.EndMarkersSent != 2 || counters.EndMarkerSendErrors != 0 {
		t.Fatal("unexpected marker counts", counters)
	}
	t.Log("two native receive queues; default and dedicated old S5-U TEIDs, source UDP/2152 and DSCP 8/46 verified, zero target or replay markers")
}
