package gtpu

import (
	"bytes"
	"testing"
)

func TestMarshalToResetsNextExtensionInReusedBuffer(t *testing.T) {
	for _, h := range []Header{
		{MessageType: MessageEchoResponse, Sequence: true, SequenceNumber: 90},
		{MessageType: MessageGPDU, TEID: 1, ExtensionHeaders: []ExtensionHeader{{Type: 0x03, Content: []byte{1, 2}}, {Type: 0x82, Content: []byte{1, 2, 3, 4, 5, 6}}}},
	} {
		body := []byte{9, 8, 7}
		want, err := Marshal(h, body)
		if err != nil {
			t.Fatal(err)
		}
		buf := bytes.Repeat([]byte{0xaa}, len(want))
		n, err := MarshalTo(buf, h, body)
		if err != nil || n != len(want) || !bytes.Equal(buf, want) {
			t.Fatalf("wire=%x want=%x err=%v", buf, want, err)
		}
		_, decoded, err := Parse(buf)
		if err != nil || !bytes.Equal(decoded, body) {
			t.Fatalf("payload=%x err=%v", decoded, err)
		}
	}
}

func TestMarshalExtensionFlagRequiresHeader(t *testing.T) {
	if _, err := Marshal(Header{MessageType: MessageGPDU, Extension: true}, nil); err == nil {
		t.Fatal("empty extension chain accepted")
	}
}
