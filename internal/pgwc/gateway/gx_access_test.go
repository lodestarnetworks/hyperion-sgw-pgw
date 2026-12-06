package gateway

import (
	"bytes"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"testing"
)

func TestS5PolicyContextRejectsAmbiguousAndInvalidAttributes(t *testing.T) {
	network := gtpv2.IE{Type: gtpv2.IEServingNetwork, Value: []byte{0x13, 0x00, 0x62}}
	rat := gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{8}}
	zone := gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 0xf2, 0}}
	access := policyAccess([]gtpv2.IE{rat, network, zone}, gtpv2.FTEID{}, false)
	if access.RAT != 8 || access.ServingPLMN != "310260" || !bytes.Equal(access.TimeZone, []byte{0x40, 2}) {
		t.Fatal("extendable or spare field handling")
	}
	zone.Value[1] = 3
	access = policyAccess([]gtpv2.IE{rat, rat, network, network, zone}, gtpv2.FTEID{}, false)
	if access.RAT != 0 || access.ServingPLMN != "" || access.TimeZone != nil {
		t.Fatal("ambiguous or invalid access context accepted")
	}
}

func TestInitialEUTRANLocationEligibility(t *testing.T) {
	rat := gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}
	location := gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x08, 0x00, 0xf1, 0x10, 0x31, 0x29}}
	otherRAT := gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{1}}
	otherLocation := location
	otherLocation.Instance = 1
	for _, tc := range []struct {
		name          string
		enabled, want bool
		ies           []gtpv2.IE
	}{
		{"off", false, false, []gtpv2.IE{rat, location}},
		{"enabled", true, true, []gtpv2.IE{rat, location}},
		{"missing location", true, false, []gtpv2.IE{rat}},
		{"missing RAT", true, false, []gtpv2.IE{location}},
		{"other access", true, false, []gtpv2.IE{otherRAT, location}},
		{"ambiguous RAT", true, false, []gtpv2.IE{rat, rat, location}},
		{"ambiguous location", true, false, []gtpv2.IE{rat, location, location}},
		{"other instance only", true, false, []gtpv2.IE{rat, otherLocation}},
		{"distinct instances", true, true, []gtpv2.IE{rat, location, otherLocation}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := policyAccess(tc.ies, gtpv2.FTEID{}, tc.enabled)
			if present := len(a.InitialEUTRANLocation()) != 0; present != tc.want {
				t.Fatal("incorrect initial policy context eligibility")
			}
		})
	}
}
