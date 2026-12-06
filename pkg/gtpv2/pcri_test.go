package gtpv2

import "testing"

// PCRI is bit 3 of the Indication IE's octet 9 (TS 29.274 clause 8.12).
func TestPCSCFRestorationIndicated(t *testing.T) {
	for _, c := range []struct {
		value []byte
		want  bool
	}{
		{[]byte{0, 0, 0, 0, 0x04}, true},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xfb, 0xff}, false}, // every flag but PCRI
		{[]byte{0, 0, 0, 0}, false},                         // too short to carry it
	} {
		m := Message{IEs: []IE{{Type: IEIndication, Value: c.value}}}
		if got := PCSCFRestorationIndicated(m); got != c.want {
			t.Fatalf("%x: %v, want %v", c.value, got, c.want)
		}
	}
	if PCSCFRestorationIndicated(Message{}) {
		t.Fatal("PCRI without an Indication IE")
	}
}
