package gtpu

import (
	"bytes"
	"testing"
)

func TestParseForForwardingExtensionChain(t *testing.T) {
	extensions := []ExtensionHeader{{Type: 0x85, Content: []byte{1, 2}}, {Type: 0x40, Content: []byte{8, 104}}}
	data := []byte("subscriber payload")
	packet, err := Marshal(Header{MessageType: MessageGPDU, TEID: 123, ExtensionHeaders: extensions}, data)
	if err != nil {
		t.Fatal(err)
	}
	if n := testing.AllocsPerRun(100, func() {
		h, body, err := ParseForForwarding(packet)
		if err != nil || h.FrameLength != len(packet) || h.TEID != 123 || len(h.ExtensionHeaders) != 0 || !bytes.Equal(body, data) {
			t.Fatal("bad forwarded frame")
		}
	}); n != 0 {
		t.Fatalf("G-PDU with two extensions incurred %v allocations", n)
	}
	decoded, _, err := Parse(packet)
	if err != nil || len(decoded.ExtensionHeaders) != 2 {
		t.Fatal("missing full decode")
	}
	packet[13]++
	if decoded.ExtensionHeaders[0].Content[0] != 1 {
		t.Fatal("full decode lost ownership of extension contents")
	}
	packet, err = Marshal(Header{MessageType: MessageErrorIndication, ExtensionHeaders: extensions[1:]}, nil)
	if err != nil {
		t.Fatal(err)
	}
	h, _, err := ParseForForwarding(packet)
	if err != nil || len(h.ExtensionHeaders) != 1 || !bytes.Equal(h.ExtensionHeaders[0].Content, extensions[1].Content) {
		t.Fatal("path management lost UDP port extension")
	}
}
