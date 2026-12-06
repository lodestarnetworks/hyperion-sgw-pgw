package gtpv2

import (
	"bytes"
	"testing"
)

func TestPacketRetainsIEsInASingleWireAllocation(t *testing.T) {
	value := []byte{4, 3, 2, 1}
	m := Message{Header: Header{MessageType: 1, SequenceNumber: 7}, IEs: []IE{{Type: 1, Value: value}, {Type: 2, Value: []byte{8, 9}}}}
	payload, err := MarshalIEs(m.IEs)
	if err != nil {
		t.Fatal(err)
	}
	want, err := Marshal(m.Header, payload)
	if err != nil {
		t.Fatal(err)
	}
	var packet []byte
	allocations := testing.AllocsPerRun(100, func() {
		packet, err = m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
	})
	if allocations > 1 {
		t.Fatalf("packet plus IE encoding allocated %.2f objects, expected one owned wire slice", allocations)
	}
	value[0] = 17
	if !bytes.Equal(packet, want) {
		t.Fatalf("encoded packet changed or aliased a caller's IE")
	}
}
