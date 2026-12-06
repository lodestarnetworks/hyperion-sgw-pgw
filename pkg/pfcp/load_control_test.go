package pfcp

import (
	"bytes"
	"testing"
	"time"
)

// TS 29.244 tables 7.5.3.3-1 and 7.5.3.4-1, clauses 8.2.33-8.2.35 and 8.2.76.
func TestLoadAndOverloadControlInformationWire(t *testing.T) {
	lci, err := NewLoadControlIE(LoadControl{Sequence: 0x01020304, Metric: 55})
	if err != nil {
		t.Fatal(err)
	}
	wire, err := MarshalIEs([]IE{lci})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0, 51, 0, 13, 0, 52, 0, 4, 1, 2, 3, 4, 0, 53, 0, 1, 55}
	if !bytes.Equal(wire, want) {
		t.Fatalf("LCI wire %x, want %x", wire, want)
	}
	parsed, err := ParseIEs(wire)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := parsed[0].LoadControl(); err != nil || got != (LoadControl{Sequence: 0x01020304, Metric: 55}) {
		t.Fatalf("LCI decode %+v %v", got, err)
	}
	oci, err := NewOverloadControlIE(OverloadControl{Sequence: 9, Reduction: 40, Validity: 2 * time.Minute, AssociateWithNode: true})
	if err != nil {
		t.Fatal(err)
	}
	wire, _ = MarshalIEs([]IE{oci})
	want = []byte{0, 54, 0, 23, 0, 52, 0, 4, 0, 0, 0, 9, 0, 53, 0, 1, 40, 0, 55, 0, 1, 1<<5 | 2, 0, 110, 0, 1, 1}
	if !bytes.Equal(wire, want) {
		t.Fatalf("OCI wire %x, want %x", wire, want)
	}
	parsed, _ = ParseIEs(wire)
	if got, err := parsed[0].OverloadControl(); err != nil || got != (OverloadControl{Sequence: 9, Reduction: 40, Validity: 2 * time.Minute, AssociateWithNode: true}) {
		t.Fatalf("OCI decode %+v %v", got, err)
	}
	// A metric above 100 counts as 0; a missing member is malformed.
	odd, _ := NewGroupedIE(IELoadControlInformation, newSequenceNumberIE(1), IE{Type: IEMetric, Value: []byte{180}})
	if got, err := odd.LoadControl(); err != nil || got.Metric != 0 {
		t.Fatalf("out-of-range metric %+v %v", got, err)
	}
	missing, _ := NewGroupedIE(IELoadControlInformation, newSequenceNumberIE(1))
	if _, err := missing.LoadControl(); err == nil {
		t.Fatal("LCI without a metric accepted")
	}
	if _, err := NewLoadControlIE(LoadControl{Metric: 101}); err == nil {
		t.Fatal("metric 101 encoded")
	}
}

func TestTimerUnits(t *testing.T) {
	for _, tc := range []struct {
		in   time.Duration
		code byte
		back time.Duration
	}{
		{0, 0, 0}, {6 * time.Second, 3, 6 * time.Second}, {61 * time.Second, 31, 62 * time.Second},
		{63 * time.Second, 1<<5 | 2, 2 * time.Minute}, {5 * time.Hour, 2<<5 | 30, 5 * time.Hour}, {6 * time.Hour, 3<<5 | 6, 6 * time.Hour}, {-1, 7 << 5, -1},
	} {
		ie, err := NewTimerIE(tc.in)
		if err != nil || ie.Value[0] != tc.code {
			t.Fatalf("%s: code %x %v, want %x", tc.in, ie.Value, err, tc.code)
		}
		if back, err := ie.Timer(); err != nil || back != tc.back {
			t.Fatalf("%s: decoded %s %v", tc.in, back, err)
		}
	}
	if d, _ := (IE{Type: IETimer, Value: []byte{5<<5 | 3}}).Timer(); d != 3*time.Minute {
		t.Fatalf("undefined unit must count minutes, got %s", d)
	}
	features := NewCPFunctionFeaturesIE(CPFeatureLoad | CPFeatureOverload)
	if v, err := features.CPFunctionFeatures(); err != nil || v != 3 {
		t.Fatal("CP Function Features LOAD and OVRL")
	}
}
