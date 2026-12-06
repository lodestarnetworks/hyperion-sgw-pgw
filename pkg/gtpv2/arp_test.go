package gtpv2

import "testing"

func withARPEncoding(t *testing.T, encoding ARPEncoding) {
	t.Helper()
	previous := CurrentARPEncoding()
	SetARPEncoding(encoding)
	t.Cleanup(func() { SetARPEncoding(previous) })
}

// A VoLTE bearer at priority level 2 that may pre-empt others and cannot be
// pre-empted. TS 29.274 clause 8.86 with TS 29.212 clauses 5.3.46/5.3.47 puts
// PCI=0 (enabled) and PVI=1 (disabled) on the wire: 0x09. The legacy encoding
// shared with the VectorCore MME writes the inverse: 0x48.
func TestARPPreemptionGoldenBytes(t *testing.T) {
	for _, tc := range []struct {
		encoding ARPEncoding
		octet    uint8
	}{
		{ARPEncodingLegacy, 0x48},
		{ARPEncoding3GPP, 0x09},
	} {
		withARPEncoding(t, tc.encoding)
		arp, err := NewARPIE(0, 2, true, false)
		if err != nil || arp.Value[0] != tc.octet {
			t.Fatalf("%s ARP IE = %#x, %v; want %#x", tc.encoding, arp.Value, err, tc.octet)
		}
		decoded, err := arp.AllocationRetentionPriority()
		if err != nil || decoded != (AllocationRetentionPriority{Priority: 2, PreemptionCapable: true}) {
			t.Fatalf("%s ARP decode = %+v, %v", tc.encoding, decoded, err)
		}
		qos, err := NewBearerQoSIEWithBitrates(0, 1, 2, 128_000, 128_000, 128_000, 128_000)
		if err != nil {
			t.Fatal(err)
		}
		qos.Value[0] = qos.Value[0]&0x3c | PreemptionBits(true, false)
		if qos.Value[0] != tc.octet {
			t.Fatalf("%s Bearer QoS ARP octet = %#x, want %#x", tc.encoding, qos.Value[0], tc.octet)
		}
		details, err := qos.BearerQoSDetails()
		if err != nil || !details.PreemptionCapable || details.PreemptionVulnerable || details.Priority != 2 || details.QCI != 1 {
			t.Fatalf("%s Bearer QoS decode = %+v, %v", tc.encoding, details, err)
		}
		// An originated Bearer QoS without explicit flags means "may not
		// pre-empt, may not be pre-empted" in either encoding.
		plain, err := NewBearerQoSIE(0, 9, 8)
		if err != nil {
			t.Fatal(err)
		}
		if details, err := plain.BearerQoSDetails(); err != nil || details.PreemptionCapable || details.PreemptionVulnerable {
			t.Fatalf("%s plain Bearer QoS decode = %+v, %v", tc.encoding, details, err)
		}
	}
}

func TestParseARPEncoding(t *testing.T) {
	for value, want := range map[string]ARPEncoding{"": ARPEncoding3GPP, "legacy": ARPEncodingLegacy, "3gpp": ARPEncoding3GPP} {
		if got, err := ParseARPEncoding(value); err != nil || got != want {
			t.Fatalf("ParseARPEncoding(%q) = %v, %v", value, got, err)
		}
	}
	if _, err := ParseARPEncoding("standard"); err == nil {
		t.Fatal("unknown encoding accepted")
	}
}
