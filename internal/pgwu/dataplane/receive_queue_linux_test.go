//go:build linux

package dataplane

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// Linux delivers the cumulative overflow count on a later successfully queued
// datagram. The reader must include it once across successive receive batches.
func TestPortableS5ReceiveQueueAccounting(t *testing.T) {
	for _, size := range []int{1, 16} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			loopback := netip.MustParseAddr("127.0.0.1")
			rx, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
			if err != nil {
				t.Fatal(err)
			}
			defer rx.Close()
			if err := rx.SetReadBuffer(4096); err != nil {
				t.Fatal(err)
			}
			reader, err := udpstats.NewReader(rx)
			if err != nil {
				t.Fatal(err)
			}
			tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Close()
			wire, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageEndMarker, TEID: 500}, nil)
			if err != nil {
				t.Fatal(err)
			}
			sent := uint64(0)
			send := func() {
				t.Helper()
				if _, err := tx.Write(wire); err != nil {
					t.Fatal(err)
				}
				sent++
			}
			for range 128 {
				send()
			}
			w := &portableWorker{conn: rx, reader: reader}
			f := &Forwarder{maxSize: 2048, packetBatchSize: size, allowed: map[netip.Addr]struct{}{loopback: {}}}
			done := make(chan error, 1)
			go func() { done <- f.readGTP(w) }()
			defer func() {
				_ = rx.Close()
				<-done
			}()
			limit := time.Now().Add(2 * time.Second)
			for time.Now().Before(limit) {
				if f.metrics.endMarkers.Load() != 0 {
					send()
				}
				time.Sleep(time.Millisecond)
				processed, lost := f.metrics.endMarkers.Load(), f.metrics.s5SocketDrops.Load()
				if lost > 0 && processed+lost == sent {
					if got := f.metrics.droppedPackets.Load(); got != lost {
						t.Fatalf("drop total %d, S5 socket drops %d", got, lost)
					}
					return
				}
			}
			t.Fatalf("sent %d processed %d kernel drops %d", sent, f.metrics.endMarkers.Load(), f.metrics.s5SocketDrops.Load())
		})
	}
}
