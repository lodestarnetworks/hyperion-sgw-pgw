//go:build linux

package dataplane

import (
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestWorkersUseStableTunnelQueues(t *testing.T) {
	const count = 4
	workers, err := openWorkers(netip.MustParseAddrPort("127.0.0.1:0"), count, 65536)
	if err != nil {
		t.Fatal(err)
	}
	defer closeWorkers(workers)
	sender, err := net.DialUDP("udp4", nil, workers[0].conn.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	observed := make(map[int]bool)
	for teid := uint32(1); teid <= 8; teid++ {
		expected := int(teid * 2654435761 >> 30)
		for _, message := range []byte{255, 254} {
			packet := []byte{0x30, message, 0, 0, 0, 0, 0, 0}
			binary.BigEndian.PutUint32(packet[4:], teid)
			if _, err := sender.Write(packet); err != nil {
				t.Fatal(err)
			}
			conn := workers[expected].conn
			if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			var data [16]byte
			n, _, err := conn.ReadFromUDP(data[:])
			if err != nil || n != 8 || binary.BigEndian.Uint32(data[4:]) != teid || data[1] != message {
				t.Fatalf("worker %d tunnel %d: length %d, err %v", expected, teid, n, err)
			}
		}
		observed[expected] = true
	}
	if len(observed) != count {
		t.Fatalf("only %d queues observed", len(observed))
	}
}
