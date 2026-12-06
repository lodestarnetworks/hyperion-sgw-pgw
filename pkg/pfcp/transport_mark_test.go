package pfcp

import (
	"bytes"
	"testing"
)

func TestTransportLevelMarking(t *testing.T) {
	table := QCIDSCP{1: 46}
	if err := table.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, v := range []QCIDSCP{{0: 1}, {255: 0}, {1: 64}} {
		if v.Validate() == nil {
			t.Fatalf("accepted invalid map %v", v)
		}
	}
	if n := len(QCIDSCP(nil).For(1).AppendTo(nil)); n != 0 {
		t.Fatal("unconfigured map sent an IE")
	}
	for _, tc := range []struct{ qci, want uint8 }{{1, 0xb8}, {9, 0}} {
		m := table.For(tc.qci)
		ie := m.AppendTo(nil)[0]
		if ie.Type != 30 || !bytes.Equal(ie.Value, []byte{tc.want, 0xfc}) {
			t.Fatalf("IE=%+v", ie)
		}
		decoded, err := ie.TransportLevelMarking()
		if err != nil || decoded != m {
			t.Fatalf("%v %v", decoded, err)
		}
		for ecn := uint8(0); ecn < 4; ecn++ {
			if got := decoded.Apply(0xa0 | ecn); got != tc.want|ecn {
				t.Fatalf("DS field=%x", got)
			}
		}
	}
	for _, ie := range []IE{{Type: 30}, {Type: 30, Value: []byte{0x04, 0xff}}, {Type: 31, Value: []byte{0x04, 0xfc}}} {
		if _, err := ie.TransportLevelMarking(); err == nil {
			t.Fatalf("accepted malformed IE %+v", ie)
		}
	}
}
