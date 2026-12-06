package config

import (
	"os"
	"strings"
	"testing"
)

func TestGTPUPathMTU(t *testing.T) {
	v4, v6, short, big := uint16(1412), uint16(1392), uint16(1335), uint16(9000)
	for _, tc := range []struct {
		name               string
		p                  *GTPUPathMTU
		request, max, want uint32
	}{
		{"legacy-default", nil, 0, 1500, 1400}, {"legacy-cp-explicit", nil, 1500, 1500, 1500}, {"legacy-up-maximum", nil, 1453, 1452, 0},
		{"IPv4-36-bytes", &GTPUPathMTU{IPv4: &v4}, 0, 1452, 1376}, {"IPv6-56-bytes", &GTPUPathMTU{IPv6: &v6}, 0, 1452, 1336},
		{"both-estimate-with-extra-headers", &GTPUPathMTU{IPv4: &v4, IPv6: &v6, ExtraOverhead: 8}, 0, 1500, 1328},
		{"explicit-lower", &GTPUPathMTU{IPv4: &v4}, 1300, 1452, 1300}, {"explicit-over-budget", &GTPUPathMTU{IPv4: &v4}, 1377, 1500, 0},
		{"undersize-IPv6", &GTPUPathMTU{IPv6: &short}, 0, 1452, 0}, {"overhead-underflow", &GTPUPathMTU{IPv4: &v4, ExtraOverhead: 65535}, 0, 1452, 0},
		{"empty-profile", &GTPUPathMTU{}, 0, 1452, 0}, {"larger-path-does-not-enlarge-default", &GTPUPathMTU{IPv4: &big}, 0, 1500, 1400},
		{"explicit-exceeds-available-worker", &GTPUPathMTU{IPv4: &big}, 1500, 1500, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.p.innerMTU(tc.request, tc.max)
			if got != tc.want || (err != nil) != (tc.want == 0) {
				t.Fatalf("got %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

func TestPGWPathBudgetThroughStrictConfig(t *testing.T) {
	cp, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile("../../configs/gateway-lab/pgw-u.yaml")
	if err != nil {
		t.Fatal(err)
	}
	base := strings.Replace(string(cp), "ipv4_link_mtu: 1400\n", "", 1)
	const limits = "\ngtpu_path_mtu: {ipv4: 1396, ipv6: 1416}\n"
	c, err := LoadPGWC(writeConfig(t, "pgwc.yaml", base+limits))
	if err != nil {
		t.Fatal(err)
	}
	u, err := LoadPGWU(writeConfig(t, "pgwu.yaml", string(up)+limits))
	if err != nil {
		t.Fatal(err)
	}
	if c.IPv4LinkMTU != 1360 || c.APNProfiles[0].IPv4LinkMTU != 1360 || u.KernelGTPMTU != 1360 {
		t.Fatalf("PGW-C MTUs %d/%d; worker %d", c.IPv4LinkMTU, c.APNProfiles[0].IPv4LinkMTU, u.KernelGTPMTU)
	}
	if _, err := LoadPGWC(writeConfig(t, "oversize.yaml", string(cp)+limits)); err == nil {
		t.Fatal("accepted an advertised MTU above the tunnel budget")
	}
	if _, err := LoadPGWU(writeConfig(t, "oversize.yaml", string(up)+limits+"kernel_gtp_mtu: 1400\n")); err == nil {
		t.Fatal("accepted an oversized UP MTU")
	}
}
