//go:build linux

package udpstats

import (
	"net"
	"testing"
	"time"
)

func TestPerDatagramDSFieldOnWire(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			loopback := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				loopback = net.IPv6loopback
			}
			testPerDatagramDSField(t, network, loopback)
		})
	}
}

func testPerDatagramDSField(t *testing.T, network string, loopback net.IP) {
	rx, err := net.ListenUDP(network, &net.UDPAddr{IP: loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.ListenUDP(network, &net.UDPAddr{IP: loopback})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	reader, err := NewReader(rx)
	if err != nil {
		t.Fatal(err)
	}
	if err = reader.EnableReceiveTOS(); err != nil {
		t.Fatal(err)
	}
	writer, err := NewReader(tx)
	if err != nil {
		t.Fatal(err)
	}
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	batch, _ := NewSendBatch(2)
	if !batch.AppendTOS([]byte{0}, dst, 0xbb) || !batch.AppendTOS([]byte{1}, dst, 0x02) {
		t.Fatal("cannot append marked datagrams")
	}
	if n, err := writer.WriteBatch(batch); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	batch.Reset()
	batch.Append([]byte{2}, dst)
	if _, err = writer.WriteBatch(batch); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteToS(tx, []byte{3}, dst, 0x41); err != nil {
		t.Fatal(err)
	}
	receive, _ := reader.NewBatch(4, 8)
	rx.SetReadDeadline(time.Now().Add(time.Second))
	want := []byte{0xbb, 0x02, 0, 0x41}
	for count := 0; count < len(want); {
		n, _, err := reader.ReadBatch(receive)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range receive.Datagrams[:n] {
			if p.N != 1 || int(p.Buffer[0]) != count || p.TOS != want[count] {
				t.Fatalf("index %d: bytes %x TOS %02x", count, p.Buffer[:p.N], p.TOS)
			}
			count++
		}
	}
}
