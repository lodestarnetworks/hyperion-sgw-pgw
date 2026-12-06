package pfcpclient

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestEndMarkerProtocolContract(t *testing.T) {
	if ie := pfcp.EndMarkerFeaturesIE(); ie.Type != 43 || len(ie.Value) != 2 || ie.Value[0] != 0 || ie.Value[1] != 1 || !ie.SupportsEndMarkers() {
		t.Fatal("incorrect EMPU IE")
	}
	for _, ie := range []pfcp.IE{{Type: 43, Value: []byte{1, 0}}, {Type: 43, Value: []byte{1}}, {Type: 89, Value: []byte{0, 1}}} {
		if ie.SupportsEndMarkers() {
			t.Fatal("wrong octet/type was recognized")
		}
	}
	c := &Client{association: &Association{}}
	if err := c.SwitchDownlinks(context.Background(), Session{CPSEID: 22, UPSEID: 11}, nil); !errors.Is(err, ErrEndMarkersUnavailable) {
		t.Fatal(err)
	}
	remote := Tunnel{TEID: 44, IP: netip.MustParseAddr("192.0.2.5")}
	check := func(marked bool) {
		g := downlinkUpdate(19, remote, 0, marked)
		ies, _ := g.Children()
		if g.Type != pfcp.IEUpdateFAR || len(ies) != 3 {
			t.Fatal("unexpected FAR")
		}
		params, _ := ies[2].Children()
		outer, _ := params[1].OuterHeaderCreation()
		if outer.TEID != remote.TEID || outer.IPv4 != remote.IP {
			t.Fatal("wrong absolute target")
		}
		flags, ok := pfcp.FindIE(params, pfcp.IEPFCPSMReqFlags)
		bits, _ := flags.PFCPSMReqFlags()
		if ok != marked || marked && bits != 2 {
			t.Fatal("SNDEM missing or not nested")
		}
		if _, ok := pfcp.FindIE(params, pfcp.IETransportLevelMarking); ok {
			t.Fatal("move reset DSCP")
		}
	}
	check(false)
	check(true)
	for _, tc := range []struct {
		seid            uint64
		has             bool
		cause           uint8
		reject, success bool
	}{
		{22, true, pfcp.CauseSystemFailure, false, false},
		{22, true, pfcp.CauseRequestAccepted, false, true}, {22, true, pfcp.CauseRuleCreationFailure, true, false},
		{0, true, pfcp.CauseSessionNotFound, true, false}, {0, true, pfcp.CauseRequestAccepted, false, false},
		{3, true, pfcp.CauseSessionNotFound, false, false}, {22, false, pfcp.CauseRuleCreationFailure, false, false},
	} {
		reply := pfcp.Message{Header: pfcp.Header{SEID: tc.seid, HasSEID: tc.has}, IEs: []pfcp.IE{pfcp.NewCauseIE(tc.cause)}}
		err := switchResult(reply, 22)
		var reject *SwitchRejected
		if (err == nil) != tc.success || errors.As(err, &reject) != tc.reject {
			t.Fatalf("unexpected outcome %+v: %v", tc, err)
		}
	}
}
