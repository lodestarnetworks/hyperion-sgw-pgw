package gtpv2

import (
	"bytes"
	"testing"
)

func TestNestedPeerARPTranslationPreservesUnrelatedWire(t *testing.T) {
	qos := append([]byte{0x20, 9}, make([]byte, 21)...)
	qos[22] = 0xbc
	info := []byte{IEBearerQoS, 0, 23, 0xa9}
	info = append(info, qos...)
	info = append(info, IEARP, 0, 2, 0xff, 0xa0, 0x7e, 202, 0, 3, 0xb6, 0x40, 0x01, 0x41)
	group := []byte{IEBearerContext, 0, byte(len(info)), 0x85}
	group = append(group, info...)
	m := Message{IEs: []IE{{Type: IEBearerContext, Instance: 3, Value: group}}}
	original := m.Clone()
	if err := m.InvertARPPreemption(); err != nil {
		t.Fatal(err)
	}
	want := append([]byte(nil), original.IEs[0].Value...)
	want[8] = 0x61  // PL8, PCI/PVI both disabled as sent by the legacy canary peer.
	want[35] = 0xe1 // standalone ARP; spare and extension octets remain untouched.
	if !bytes.Equal(group, want) {
		t.Fatalf("converted %x; want %x", group, want)
	}
	if err := m.InvertARPPreemption(); err != nil || !bytes.Equal(group, original.IEs[0].Value) {
		t.Fatalf("round-trip %x: %v", group, err)
	}
}

func TestPeerARPTranslationRejectsInvalidGroups(t *testing.T) {
	for _, raw := range [][]byte{{1}, {IEARP, 0, 2, 0, 3}, {0, 0, 0, 0}, {IEBearerQoS, 0, 1, 0, 3}} {
		if err := (Message{IEs: []IE{{Type: IEBearerContext, Value: raw}}}).InvertARPPreemption(); err == nil {
			t.Fatalf("accepted %x", raw)
		}
	}
	v := []byte{IEARP, 0, 1, 0, 0x20}
	for i := 0; i < maxGroupedDepth; i++ {
		v = append([]byte{IEBearerContext, 0, byte(len(v)), 0}, v...)
	}
	if err := (Message{IEs: []IE{{Type: IEBearerContext, Value: v}}}).InvertARPPreemption(); err != ErrGroupedDepth {
		t.Fatalf("depth: %v", err)
	}
}
