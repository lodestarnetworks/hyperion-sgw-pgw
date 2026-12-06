package gtpu

import (
	"bytes"
	"testing"
)

func TestRelayExtensionChains(t *testing.T) {
	payload := []byte{11, 21, 31, 41, 51}
	headers := func(kinds []byte) []ExtensionHeader {
		var out []ExtensionHeader
		for _, kind := range kinds {
			out = append(out, ExtensionHeader{Type: kind, Content: []byte{kind, kind, 1, 2, 3, 4}})
		}
		return out
	}
	for _, chain := range []struct{ in, out []byte }{
		{[]byte{0x47}, nil},
		{[]byte{0x40, 0x41}, nil},
		{[]byte{0x48, 0x03}, []byte{0x03}},
		{[]byte{0x20, 0x49}, []byte{0x20}},
		{[]byte{0x20, 0x49, 0x85, 0x40, 0xc0}, []byte{0x20, 0x85, 0xc0}},
		{[]byte{0x20, 0x85}, []byte{0x20, 0x85}},
	} {
		for _, flags := range []byte{0, 1, 2, 3} {
			h := Header{MessageType: MessageGPDU, TEID: 31, Sequence: flags&2 != 0, NPDU: flags&1 != 0,
				SequenceNumber: 19, NPDUNumber: 7, ExtensionHeaders: headers(chain.in)}
			input, err := Marshal(h, payload)
			if err != nil {
				t.Fatal(err)
			}
			h.ExtensionHeaders = headers(chain.out)
			want, err := Marshal(h, payload)
			if err != nil {
				t.Fatal(err)
			}
			frame := make([]byte, len(input))
			allocs := testing.AllocsPerRun(10, func() {
				copy(frame, input)
				got, body, err := ParseForRelay(frame)
				if err != nil || !bytes.Equal(body, payload) || !bytes.Equal(frame[:got.FrameLength], want) {
					t.Fatalf("chain=%x flags=%d wire=%x want=%x err=%v", chain.in, flags, frame[:got.FrameLength], want, err)
				}
			})
			if allocs != 0 {
				t.Fatalf("allocated %v times", allocs)
			}
		}
	}
}
