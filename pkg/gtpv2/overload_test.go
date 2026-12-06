package gtpv2

import (
	"testing"
	"time"
)

func TestOverloadControlRoundTrip(t *testing.T) {
	for _, validity := range []time.Duration{20 * time.Second, 10 * time.Minute} {
		ie, err := NewOverloadControlIE(0, OverloadControl{Sequence: 7, Reduction: 40, Validity: validity})
		if err != nil {
			t.Fatal(err)
		}
		oc, err := ie.OverloadControl()
		if err != nil || oc.Sequence != 7 || oc.Reduction != 40 || oc.Validity != validity {
			t.Fatalf("decoded %+v %v", oc, err)
		}
	}
	if _, err := (IE{Type: IEOverloadControlInformation, Value: []byte{IEMetric, 0, 1, 0, 101}}).OverloadControl(); err == nil {
		t.Fatal("accepted an incomplete or out-of-range Overload Control Information")
	}
}
