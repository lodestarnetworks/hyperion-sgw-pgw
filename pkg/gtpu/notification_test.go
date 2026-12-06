package gtpu

import (
	"bytes"
	"testing"
)

func TestComprehensionAtRelayAndEndpoint(t *testing.T) {
	for _, tc := range []struct {
		message, kind, relay, endpoint byte
	}{
		{MessageGPDU, 0x20, 0, 0}, {MessageGPDU, 0x48, 0, 0},
		{MessageGPDU, 0x85, 0, 0x85}, {MessageGPDU, 0xc0, 0, 0xc0},
		{MessageGPDU, 0xce, 0xce, 0xce}, {MessageEchoRequest, 0xc0, 0xc0, 0xc0},
	} {
		wire, err := Marshal(Header{MessageType: tc.message, ExtensionHeaders: []ExtensionHeader{{Type: tc.kind, Content: []byte{1, 2}}}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		h, _, err := ParseForForwarding(wire)
		if err != nil || h.UnsupportedRequiredExtension(true) != tc.relay || h.UnsupportedRequiredExtension(false) != tc.endpoint {
			t.Fatalf("message=%d type=%x header=%+v err=%v", tc.message, tc.kind, h, err)
		}
	}
	want := []byte{0x32, 31, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 141, 1, 0x40}
	if got := SupportedExtensionsNotification(); !bytes.Equal(got, want) {
		t.Fatalf("notification %x want %x", got, want)
	}
}
