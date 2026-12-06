package dataplane

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// RFC 6040 Figure 4; indices are the two bits on the wire (ECT(1)=1).
// Rows are inner, columns are outer.
var ecnEgress = [4][4]int{
	{0, 0, 0, -1},
	{1, 1, 1, 3},
	{2, 1, 2, 3},
	{3, 3, 3, 3},
}

func ecnChecksum(b []byte) uint16 {
	var sum uint32
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) != 0 {
		sum += uint32(b[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func TestECNMatrixAndHeaderIntegrity(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		packet := func(ecn uint8) []byte {
			if v6 {
				p := v6packet(netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"), 17, 60, []byte("testpayload"))
				p[0], p[1], p[2], p[3] = 0x6a, 0xcb|(ecn<<4), 0x91, 0xed
				return p
			}
			p := ipv4Packet(netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), []byte{1, 1, 1, 0, 1, 2, 3, 4, 5})
			p[0], p[1] = 0x46, 0xac|ecn
			binary.BigEndian.PutUint16(p[10:], ecnChecksum(p[:24]))
			return p
		}
		for i, row := range ecnEgress {
			for o, want := range row {
				p := packet(uint8(i))
				decode := outgoingECN(uplinkWire(t, 1, p))
				changed, send := decapsulateECN(p, 0xac|uint8(i), 0x54|uint8(o))
				if decode != uint8(i) || send != (want >= 0) || changed != (send && i != want) {
					t.Fatalf("v6=%v i=%d o=%d decode=%d changed=%v forward=%v", v6, i, o, decode, changed, send)
				}
				if !send {
					want = i
				}
				if !bytes.Equal(p, packet(uint8(want))) || (!v6 && ecnChecksum(p[:24]) != 0) {
					t.Fatalf("v6=%v i=%d o=%d DS field, checksum, options, flow label or payload changed unexpectedly", v6, i, o)
				}
			}
		}
	}
	echo, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageEchoResponse, Sequence: true, SequenceNumber: 7}, []byte{14, 0})
	if err != nil || outgoingECN(echo) != 0 {
		t.Fatal("control datagram marked", err)
	}
}
