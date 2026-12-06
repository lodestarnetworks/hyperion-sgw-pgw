package gtpv2

import (
	"net/netip"
	"slices"
	"testing"
)

// TS 24.008 10.5.6.3 permits repeated P-CSCF address containers. Preserve
// both independently configured proxy endpoints per requested address family.
func TestPCSCFPairInPCOAndExtendedPCO(t *testing.T) {
	v4 := []netip.Addr{netip.MustParseAddr("10.30.1.1"), netip.MustParseAddr("10.30.2.1")}
	v6 := []netip.Addr{netip.MustParseAddr("fd30:1::1"), netip.MustParseAddr("fd30:2::1")}
	q := PCO{Containers: []PCOContainer{{ID: PCOContainerPCSCFIPv4}, {ID: PCOContainerPCSCFIPv6}}}
	for name, encode := range map[string]func(uint8, PCO) (IE, error){"PCO": NewPCOIE, "ePCO": NewEPCOIE} {
		t.Run(name, func(t *testing.T) {
			req, err := encode(0, q)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := req.PCO()
			if err != nil {
				t.Fatal(err)
			}
			result, err := BuildPCOResponse(decoded, PCOResponseProfile{PCSCFIPv4: v4, PCSCFIPv6: v6})
			if err != nil {
				t.Fatal(err)
			}
			wire, err := encode(0, result)
			if err != nil {
				t.Fatal(err)
			}
			reply, err := wire.DownlinkPCO()
			if err != nil {
				t.Fatal(err)
			}
			var got4, got6 []netip.Addr
			for _, c := range reply.Containers {
				addr, ok := netip.AddrFromSlice(c.Contents)
				if !ok {
					t.Fatal("invalid P-CSCF container size")
				}
				switch c.ID {
				case PCOContainerPCSCFIPv4:
					got4 = append(got4, addr)
				case PCOContainerPCSCFIPv6:
					got6 = append(got6, addr)
				default:
					t.Fatal("unexpected option", c.ID)
				}
			}
			if !slices.Equal(got4, v4) || !slices.Equal(got6, v6) {
				t.Fatal("proxy addresses or ordering changed", got4, got6)
			}
		})
	}
}
