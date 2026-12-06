package gtpv2

import (
	"bytes"
	"net/netip"
	"testing"
)

// TS 24.008 10.5.6.3 permits three P-CSCF instances per family. Each address
// has a separate logical unit, including in a single response to a UE.
func TestThreePCSCFDiscoveryAddresses(t *testing.T) {
	profile := PCOResponseProfile{}
	for _, ip := range []string{"192.0.2.3", "192.0.2.4", "192.0.2.5"} {
		profile.PCSCFIPv4 = append(profile.PCSCFIPv4, netip.MustParseAddr(ip))
	}
	for _, ip := range []string{"2001:db8::3", "2001:db8::4", "2001:db8::5"} {
		profile.PCSCFIPv6 = append(profile.PCSCFIPv6, netip.MustParseAddr(ip))
	}
	req := PCO{Extension: true, Containers: []PCOContainer{{ID: PCOContainerPCSCFIPv6}, {ID: PCOContainerPCSCFIPv4}, {ID: PCOContainerPCSCFIPv6}}}
	response, err := BuildPCOResponse(req, profile)
	if err != nil {
		t.Fatal(err)
	}
	ie, err := NewPCOIE(0, response)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := ie.PCO()
	if err != nil || len(decoded.Containers) != 6 {
		t.Fatalf("unexpected wire response %+v, %v", decoded, err)
	}
	for i, addr := range append(append([]netip.Addr{}, profile.PCSCFIPv6...), profile.PCSCFIPv4...) {
		id := PCOContainerPCSCFIPv6
		if addr.Is4() {
			id = PCOContainerPCSCFIPv4
		}
		c := decoded.Containers[i]
		if c.ID != id || !bytes.Equal(c.Contents, addr.AsSlice()) {
			t.Fatalf("wrong address in container %d", i)
		}
	}
	for _, field := range []*[]netip.Addr{&profile.PCSCFIPv4, &profile.PCSCFIPv6} {
		old := *field
		*field = append(append([]netip.Addr{}, old...), old[0])
		if _, err := BuildPCOResponse(req, profile); err == nil {
			t.Fatal("a fourth P-CSCF exceeded the supported profile")
		}
		*field = old
	}
}
