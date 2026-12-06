package pfcp

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestEndpointFSEIDWireFamilies(t *testing.T) {
	for _, example := range []struct {
		addr string
		flag byte
	}{{"10.1.2.3", 2}, {"fd01::123", 1}} {
		a := netip.MustParseAddr(example.addr)
		ie, err := EndpointFSEIDIE(23, a)
		if err != nil || ie.Value[0] != example.flag || !bytes.Equal(ie.Value[9:], a.AsSlice()) {
			t.Fatalf("F-SEID for %s: %x, %v", a, ie.Value, err)
		}
		f, err := ie.FSEID()
		if err != nil || !f.HasEndpoint(a) || f.HasEndpoint(netip.Addr{}) || f.HasEndpoint(netip.MustParseAddr("fd01::888")) {
			t.Fatalf("wrong F-SEID peer match for %s", a)
		}
	}
}
