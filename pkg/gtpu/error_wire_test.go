package gtpu

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestErrorIndicationGoldenVector(t *testing.T) {
	want := []byte{0x36, 26, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0x40, 1, 0x12, 0x34, 0, 16, 1, 2, 3, 4, 133, 0, 4, 192, 0, 2, 7}
	e := ErrorIndication{TEID: 0x01020304, Address: netip.MustParseAddr("192.0.2.7"), UDPPort: 0x1234}
	wire, err := e.Marshal()
	if err != nil || !bytes.Equal(wire, want) {
		t.Fatalf("got %x %v; want %x", wire, err, want)
	}
	h, body, err := Parse(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseErrorIndication(h, body); err != nil || got != e {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := ParseErrorIndication(h, append(body, 133, 0, 4, 127, 0, 0, 1)); err == nil {
		t.Fatal("accepted duplicate peer address")
	}
}
