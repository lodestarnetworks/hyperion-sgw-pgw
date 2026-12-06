package gtpu

import "testing"

func TestEchoResponseRecoveryAndExtensions(t *testing.T) {
	h := Header{MessageType: MessageEchoResponse, Sequence: true}
	for _, tc := range []struct {
		body  []byte
		valid bool
	}{
		{[]byte{14, 0}, true},
		{[]byte{3, 0, 0, 0, 0, 0, 0, 14, 0, 141, 1, 0x40, 232, 0, 0}, true},
		{[]byte{14, 0, 30, 99, 101}, true}, {[]byte{6, 14, 0}, false},
		{[]byte{14, 0, 141, 2, 0x40}, false}, {[]byte{14, 0, 3, 0, 0, 0, 0, 0, 0}, false}, {[]byte{14, 77, 231, 0, 4, 0, 0, 0, 1, 255, 0, 2, 0, 1}, true},
		{[]byte{14, 0, 231, 0, 3, 0, 0, 1}, true}, {[]byte{14, 0, 255, 0, 0}, true},
		{[]byte{14, 0, 14, 0}, true}, {[]byte{231, 0, 4, 0, 0, 0, 1}, false},
	} {
		if got := ValidEchoResponse(h, tc.body); got != tc.valid {
			t.Fatalf("Echo %x: %v", tc.body, got)
		}
	}
	h.ExtensionHeaders = []ExtensionHeader{{Type: 0x40}}
	if !ValidEchoResponse(h, []byte{14, 0}) {
		t.Fatal("optional extension not skipped")
	}
	h.ExtensionHeaders[0].Type = 0x90
	if ValidEchoResponse(h, []byte{14, 0}) {
		t.Fatal("accepted unknown required extension")
	}
	h.ExtensionHeaders = nil
	h.TEID = 4
	if ValidEchoResponse(h, []byte{14, 0}) {
		t.Fatal("non-zero Echo TEID")
	}
	h.TEID = 0
	h.Sequence = false
	if ValidEchoResponse(h, []byte{14, 0}) {
		t.Fatal("missing S flag")
	}
}

func TestEchoRequestPathHeaderAndOptionalIEs(t *testing.T) {
	h := Header{MessageType: MessageEchoRequest, Sequence: true, SequenceNumber: 90}
	for _, tc := range []struct {
		body  []byte
		valid bool
	}{
		{nil, true}, {[]byte{231, 0, 4, 1, 2, 3, 4, 255, 0, 2, 0, 10}, true},
		{[]byte{231, 0, 4, 1, 2, 3}, false}, {[]byte{255, 0, 1, 0}, true},
	} {
		if ValidEchoRequest(h, tc.body) != tc.valid {
			t.Fatalf("request IEs %x", tc.body)
		}
	}
	h.Sequence = false
	if ValidEchoRequest(h, nil) {
		t.Fatal("missing path sequence")
	}
	h.Sequence, h.TEID = true, 3
	if ValidEchoRequest(h, nil) {
		t.Fatal("nonzero Echo TEID")
	}
}
