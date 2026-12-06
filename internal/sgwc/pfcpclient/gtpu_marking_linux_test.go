//go:build linux

package pfcpclient_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestSXATransportMarkingThroughGTP(t *testing.T) {
	for _, mode := range []string{"legacy", "batch", "scheduler"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			loop := netip.MustParseAddr("127.0.0.1")
			access, core := netip.MustParseAddr("127.226.51.1"), netip.MustParseAddr("127.226.51.2")
			enb, pgw := netip.MustParseAddr("127.226.51.3"), netip.MustParseAddr("127.226.51.4")
			peerSocket := func(ip netip.Addr) (*net.UDPConn, *udpstats.Reader) {
				conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 2152)))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = conn.Close() })
				reader, err := udpstats.NewReader(conn)
				if err != nil {
					t.Fatal(err)
				}
				if err = reader.EnableReceiveTOS(); err != nil {
					t.Fatal(err)
				}
				return conn, reader
			}
			ran, ranRX := peerSocket(enb)
			remote, remoteRX := peerSocket(pgw)
			store := rules.NewStore()
			cfg := dataplane.Config{Access: netip.AddrPortFrom(access, 2152), Core: netip.AddrPortFrom(core, 2152), AllowedAccessPeers: []netip.Addr{enb}, AllowedCorePeers: []netip.Addr{pgw}}
			if mode == "scheduler" {
				cap := config.SGWUSchedulerDirection{CapacityBPS: 10_000_000, VoiceBudgetBPS: 500_000, SignallingBPS: 500_000}
				cfg.Scheduler = &config.SGWUScheduler{Uplink: cap, Downlink: cap, QueuePacketsPerClass: 32, QueueBytesPerClass: 65536}
			}
			f, err := dataplane.Listen(cfg, store)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			server, err := pfcpserver.New(pfcpserver.Config{Listen: netip.AddrPortFrom(loop, 0), Advertise: loop, AccessUserIP: access, CoreUserIP: core, AllowedCP: []netip.Addr{loop}, Transport: testTransportConfig()}, store)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			server.SetSessionObserver(f)
			m := pfcp.QCIDSCP{1: 46, 9: 10}
			if mode == "legacy" {
				m = nil
			}
			c, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(loop, 0), Advertise: loop, Remote: server.LocalAddr(), Transport: testTransportConfig(), QCIDSCP: m})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			serve(t, ctx, server.Serve)
			serve(t, ctx, c.Serve)
			serve(t, ctx, f.Serve)
			defer cancel()
			if err = c.Associate(ctx); err != nil {
				t.Fatal(err)
			}
			s, err := c.Establish(ctx, pfcpclient.Establishment{CPSEID: 783, AccessLocal: pfcpclient.Tunnel{TEID: 100, IP: access}, CoreLocal: pfcpclient.Tunnel{TEID: 300, IP: core}, CoreRemote: pfcpclient.Tunnel{TEID: 200, IP: pgw}, QCI: 9, ARP: 8})
			if err != nil {
				t.Fatal(err)
			}
			uplink := make([]byte, 20)
			uplink[0], uplink[1], uplink[3] = 0x45, 0xe3, 20
			downlink := make([]byte, 40)
			downlink[0], downlink[1], downlink[6] = 0x6a, 0xf1, 59
			send := func(conn *net.UDPConn, dst netip.AddrPort, teid uint32, inner []byte, tos byte) {
				t.Helper()
				wire, err := gtpu.Marshal(gtpu.Header{Version: 1, ProtocolType: true, MessageType: gtpu.MessageGPDU, TEID: teid}, inner)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = udpstats.WriteToS(conn, wire, dst, tos); err != nil {
					t.Fatal(err)
				}
			}
			check := func(reader *udpstats.Reader, teid uint32, inner []byte, tos byte) {
				t.Helper()
				if mode == "legacy" {
					tos = 0
				}
				batch, _ := reader.NewBatch(1, 512)
				reader.SetReadDeadline(time.Now().Add(time.Second))
				n, _, err := reader.ReadBatch(batch)
				if err != nil || n != 1 {
					t.Fatalf("receive: count %d error %v", n, err)
				}
				packet := batch.Datagrams[0]
				wire := packet.Buffer[:packet.N]
				if len(wire) < 8 || binary.BigEndian.Uint32(wire[4:8]) != teid || !bytes.Equal(wire[8:], inner) || packet.TOS != tos {
					t.Fatalf("expected TEID %d, DS field %#x, original inner packet; received DS %#x packet %x", teid, tos, packet.TOS, wire)
				}
			}
			send(ran, cfg.Access, 100, uplink, 0x83)
			check(remoteRX, 200, uplink, 10<<2|3)
			send(remote, cfg.Core, 300, downlink, 0xc2)
			for f.Counters().BufferedPackets != 1 {
				if ctx.Err() != nil {
					t.Fatal("downlink never buffered")
				}
				time.Sleep(time.Millisecond)
			}
			if err = c.ActivateDownlink(ctx, &s, pfcpclient.Tunnel{TEID: 400, IP: enb}); err != nil {
				t.Fatal(err)
			}
			check(ranRX, 400, downlink, 10<<2|2)
			ids := pfcpclient.RuleIDs{UplinkPDR: 3, DownlinkPDR: 4, UplinkFAR: 3, DownlinkFAR: 4, QER: 2, URR: 2}
			p := pfcpclient.BearerPlan{Rules: ids, AccessLocal: pfcpclient.Tunnel{TEID: 101, IP: access}, CoreLocal: pfcpclient.Tunnel{TEID: 301, IP: core}, CoreRemote: pfcpclient.Tunnel{TEID: 201, IP: pgw}, QCI: 1, ARP: 2}
			if err = c.AddBearer(ctx, &s, p); err != nil {
				t.Fatal(err)
			}
			if err = c.ActivateBearer(ctx, &s, ids, pfcpclient.Tunnel{TEID: 401, IP: enb}); err != nil {
				t.Fatal(err)
			}
			send(remote, cfg.Core, 301, downlink, 0xd1)
			check(ranRX, 401, downlink, 46<<2|1)
			send(ran, cfg.Access, 101, uplink, 0x40)
			check(remoteRX, 201, uplink, 46<<2)
			if err = c.UpdateBearerQoS(ctx, &s, ids, 6, 5, false, false, 0, 0); err != nil {
				t.Fatal(err)
			}
			send(ran, cfg.Access, 101, uplink, 0x97)
			check(remoteRX, 201, uplink, 3)
			send(remote, cfg.Core, 301, downlink, 0x56)
			check(ranRX, 401, downlink, 2)
			send(remote, cfg.Core, 300, downlink, 0x11)
			check(ranRX, 400, downlink, 10<<2|1)
		})
	}
}
