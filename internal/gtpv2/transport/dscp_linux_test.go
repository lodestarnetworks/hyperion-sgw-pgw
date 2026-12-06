//go:build linux

package transport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"golang.org/x/net/ipv6"
)

func TestWirePriorityDSCPOnRetriesAndCachedReplies(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			addr := netip.AddrPortFrom(netip.MustParseAddr(host), 0)
			peer, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			var read func() ([]byte, uint8)
			if addr.Addr().Is4() {
				r, err := udpstats.NewReader(peer)
				if err != nil {
					t.Fatal(err)
				}
				if err = r.EnableReceiveTOS(); err != nil {
					t.Fatal(err)
				}
				batch, err := r.NewBatch(1, 512)
				if err != nil {
					t.Fatal(err)
				}
				read = func() ([]byte, uint8) {
					if _, _, err := r.ReadBatch(batch); err != nil {
						t.Fatal(err)
					}
					item := batch.Datagrams[0]
					return item.Buffer[:item.N], item.TOS
				}
			} else {
				r := ipv6.NewPacketConn(peer)
				if err := r.SetControlMessage(ipv6.FlagTrafficClass, true); err != nil {
					t.Fatal(err)
				}
				read = func() ([]byte, uint8) {
					buf := make([]byte, 512)
					n, cm, _, err := r.ReadFrom(buf)
					if err != nil || cm == nil {
						t.Fatal("receiving IPv6 traffic class", err)
					}
					return buf[:n], uint8(cm.TrafficClass)
				}
			}
			cfg := DefaultConfig()
			cfg.DSCP = 10
			cfg.PriorityDSCP = gtpv2.PriorityDSCP{0: 46, 8: 0}
			cfg.RetransmitTimeout = 30 * time.Millisecond
			cfg.MaxRetransmits = 1
			e, err := Listen(addr, func(_ context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
				return &gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageModifyBearerResponse, HasTEID: true, TEID: 51}}, nil
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go e.Serve(ctx)
			for i, tc := range []struct {
				mp             bool
				priority, dscp uint8
			}{{true, 0, 46}, {true, 8, 0}, {true, 15, 10}, {false, 0, 10}} {
				req := gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageModifyBearerRequest, HasTEID: true, TEID: 71, SequenceNumber: uint32(i + 20), HasPriority: tc.mp, MessagePriority: tc.priority}}
				wire, err := req.MarshalBinary()
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if _, err := peer.WriteToUDPAddrPort(wire, e.LocalAddr()); err != nil {
						t.Fatal(err)
					}
					peer.SetReadDeadline(time.Now().Add(time.Second))
					b, ds := read()
					h, _, err := gtpv2.Parse(b)
					if err != nil || h.MessageType != gtpv2.MessageModifyBearerResponse || h.HasPriority != tc.mp || h.MessagePriority != tc.priority || ds != tc.dscp<<2 {
						t.Fatalf("cached or direct response: header=%+v DS=%#x err=%v", h, ds, err)
					}
				}
			}
			if e.Counters().CacheHits != 4 {
				t.Fatalf("duplicate cache hits %d", e.Counters().CacheHits)
			}
			req := gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageModifyBearerRequest, HasTEID: true, TEID: 93, HasPriority: true, MessagePriority: 0}}
			_, err = e.Do(ctx, peer.LocalAddr().(*net.UDPAddr).AddrPort(), req)
			if err != ErrTimeout {
				t.Fatalf("expected timeout after retry, got %v", err)
			}
			peer.SetReadDeadline(time.Now().Add(time.Second))
			var seq uint32
			for i := range 2 {
				b, ds := read()
				h, _, err := gtpv2.Parse(b)
				if err != nil || ds != 46<<2 || !h.HasPriority || h.MessageType != gtpv2.MessageModifyBearerRequest || (i > 0 && seq != h.SequenceNumber) {
					t.Fatalf("request transmission %d: header=%+v DS=%#x err=%v", i, h, ds, err)
				}
				seq = h.SequenceNumber
			}
		})
	}
}
