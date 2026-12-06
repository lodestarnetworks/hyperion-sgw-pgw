//go:build linux

package udpstats

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv6"
)

func TestControlDSCPOnIPDatagrams(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			loop := netip.MustParseAddr(addr)
			listen := func() *net.UDPConn {
				c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loop, 0)))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			tx, rx := listen(), listen()
			if err := SetControlDSCP(tx, loop, 64); err == nil {
				t.Fatal("accepted DSCP 64")
			}
			var receive func() (uint8, error)
			if loop.Is4() {
				r, err := NewReader(rx)
				if err != nil {
					t.Fatal(err)
				}
				if err = r.EnableReceiveTOS(); err != nil {
					t.Fatal(err)
				}
				batch, err := r.NewBatch(1, 16)
				if err != nil {
					t.Fatal(err)
				}
				receive = func() (uint8, error) { _, _, err := r.ReadBatch(batch); return batch.Datagrams[0].TOS, err }
			} else {
				r := ipv6.NewPacketConn(rx)
				if err := r.SetControlMessage(ipv6.FlagTrafficClass, true); err != nil {
					t.Fatal(err)
				}
				receive = func() (uint8, error) {
					_, cm, _, err := r.ReadFrom(make([]byte, 16))
					if err != nil {
						return 0, err
					}
					if cm == nil || cm.TrafficClass < 0 {
						t.Fatal("missing IPv6 traffic class")
					}
					return uint8(cm.TrafficClass), nil
				}
			}
			for _, mark := range []uint8{0, 40, 63} {
				if err := SetControlDSCP(tx, loop, mark); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.WriteToUDP([]byte{1}, rx.LocalAddr().(*net.UDPAddr)); err != nil {
					t.Fatal(err)
				}
				rx.SetReadDeadline(time.Now().Add(time.Second))
				actual, err := receive()
				if err != nil || actual != mark<<2 {
					t.Fatalf("DSCP %d: received field %#x, error %v", mark, actual, err)
				}
			}
		})
	}
}
