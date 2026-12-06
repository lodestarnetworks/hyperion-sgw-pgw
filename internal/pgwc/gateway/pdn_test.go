package gateway

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestRequestedPDNFamily(t *testing.T) {
	v4, _ := ipam.New(netip.MustParsePrefix("10.204.3.0/30"), netip.MustParseAddr("10.204.3.1"), 1)
	v6, _ := ipam.NewPrefixPool(netip.MustParsePrefix("fd00:204:3::/64"), 1)
	dual := APNProfile{Pool: v4, PrefixPool: v6}
	for _, tt := range []struct {
		name                  string
		profile               APNProfile
		want, selected, cause uint8
		daf                   bool
	}{
		{"v4", dual, 1, 1, 16, false}, {"v6", dual, 2, 2, 16, false}, {"dual", dual, 3, 3, 16, true}, {"single-bearer", dual, 3, 1, 19, false},
		{"v4-policy", APNProfile{Pool: v4}, 3, 1, 18, true}, {"v6-policy", APNProfile{PrefixPool: v6}, 3, 2, 18, true}, {"no-family", APNProfile{Pool: v4}, 2, 0, 83, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := gtpv2.Message{}
			family, _ := gtpv2.NewPDNTypeIE(0, tt.want)
			r.IEs = append(r.IEs, family)
			if tt.daf {
				r.IEs = append(r.IEs, gtpv2.IE{Type: indicationIE, Value: []byte{0x80}})
			}
			sel, c, err := selectPDN(r, tt.profile)
			if sel != tt.selected || c != tt.cause || (err != nil) != (sel == 0) {
				t.Fatalf("selection %d/%d %v", sel, c, err)
			}
		})
	}
	dynamic := gtpv2.IE{Type: gtpv2.IEPAA, Value: append([]byte{2}, make([]byte, 17)...)}
	r := gtpv2.Message{IEs: []gtpv2.IE{dynamic}}
	if family, _, err := selectPDN(r, dual); err != nil || family != 2 {
		t.Fatalf("PAA without PDN type: %d %v", family, err)
	}
	r.IEs[0].Value[4] = 1
	if _, _, err := selectPDN(r, dual); err == nil {
		t.Fatal("static PAA was silently reassigned")
	}
	for _, iedef := range [][]gtpv2.IE{{dynamic, dynamic}, {{Type: gtpv2.IEPAA, Value: []byte{3, 0}}}, {{Type: indicationIE}}, {{Type: gtpv2.IEPDNType, Value: []byte{1}}, dynamic}} {
		if _, _, err := selectPDN(gtpv2.Message{IEs: iedef}, dual); err == nil {
			t.Fatal("malformed or inconsistent PAA accepted")
		}
	}
	w := Worker{Pool: v4, PrefixPool: v6}
	if _, err := w.acquire("ipv6-only", 2); err != nil {
		t.Fatal(err)
	}
	if _, err := w.acquire("dual-failure", 3); !errors.Is(err, ipam.ErrExhausted) {
		t.Fatalf("dual reserve %v", err)
	}
	if v4.Used() != 0 {
		t.Fatal("failed dual reservation leaked IPv4")
	}
	if _, err := w.acquire("ipv4-only", 1); err != nil {
		t.Fatal(err)
	}
}

// MMEs commonly send a dynamic IPv6 request PAA with prefix length 64 and a
// zero address; only non-zero address octets ask for a static address.
func TestDynamicPAAWithPrefixLength(t *testing.T) {
	v4, _ := ipam.New(netip.MustParsePrefix("10.204.4.0/30"), netip.MustParseAddr("10.204.4.1"), 1)
	v6, _ := ipam.NewPrefixPool(netip.MustParsePrefix("fd00:204:4::/64"), 1)
	dual := APNProfile{Pool: v4, PrefixPool: v6}
	daf := gtpv2.IE{Type: indicationIE, Value: []byte{0x80}}
	ipv6 := append([]byte{gtpv2.PDNTypeIPv6, 64}, make([]byte, 16)...)
	ipv4v6 := append([]byte{gtpv2.PDNTypeIPv4v6, 64}, make([]byte, 20)...)
	for name, paa := range map[string][]byte{"ipv6": ipv6, "ipv4v6": ipv4v6} {
		request := gtpv2.Message{IEs: []gtpv2.IE{{Type: gtpv2.IEPAA, Value: paa}, daf}}
		if selected, cause, err := selectPDN(request, dual); err != nil || selected != paa[0] || cause != gtpv2.CauseRequestAccepted {
			t.Fatalf("%s: dynamic request rejected: %d/%d %v", name, selected, cause, err)
		}
	}
	static := append([]byte(nil), ipv6...)
	static[17] = 1
	request := gtpv2.Message{IEs: []gtpv2.IE{{Type: gtpv2.IEPAA, Value: static}}}
	if _, cause, err := selectPDN(request, dual); err == nil || cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("static IPv6 request accepted: cause %d", cause)
	}
}
