package gtpv2

import (
	"net/netip"
	"testing"
)

// TestTraceInformation is the layout of TS 29.274 clause 8.31 with the TS
// 32.422 NE type and interface bits for the SGW and PDN GW.
func TestTraceInformation(t *testing.T) {
	value := []byte{0x00, 0xf1, 0x10, 0x00, 0x00, 0x2a} // MCC 001, MNC 01, Trace ID 42
	value = append(value, make([]byte, 9)...)           // triggering events
	value = append(value, 0x80, 0x01)                   // NE types: SGW, PDN GW
	value = append(value, 0)                            // minimum depth
	interfaces := make([]byte, 12)
	interfaces[9] = 1<<3 | 1<<1 // SGW: S11, S5
	interfaces[10] = 1 << 3     // PDN GW: S5
	value = append(value, interfaces...)
	for _, collector := range []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("fd00::7")} {
		info, err := IE{Type: IETraceInformation, Value: append(append([]byte(nil), value...), collector.AsSlice()...)}.TraceInformation()
		if err != nil {
			t.Fatal(err)
		}
		if info.Collector != collector || !info.TracesSGW() || !info.TracesPGW() || !info.SGWTracesS11() || !info.SGWTracesS5() || !info.PGWTracesS5() {
			t.Fatalf("decoded %+v", info)
		}
		if TraceReferenceString(info.Reference) != "00f11000002a" {
			t.Fatalf("reference %s", TraceReferenceString(info.Reference))
		}
	}
	if _, err := (IE{Type: IETraceInformation, Value: value}).TraceInformation(); err == nil {
		t.Fatal("accepted a Trace Information without a collector address")
	}
	reference, err := NewTraceReferenceIE([6]byte{0x00, 0xf1, 0x10, 0, 0, 0x2a}).TraceReference()
	if err != nil || reference[5] != 0x2a {
		t.Fatalf("trace reference %x %v", reference, err)
	}
}
