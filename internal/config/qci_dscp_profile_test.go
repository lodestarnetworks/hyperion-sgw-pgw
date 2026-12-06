package config

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestQCITransportProfileInBothGateways(t *testing.T) {
	for _, role := range []string{"sgw-c", "pgw-c"} {
		t.Run(role, func(t *testing.T) {
			template, err := os.ReadFile(filepath.Join("..", "..", "configs", "gateway-lab", role+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			load := func(extra string) (pfcp.QCIDSCP, error) {
				p := writeConfig(t, role+".yaml", string(template)+"\n"+extra)
				if role == "sgw-c" {
					c, e := LoadSGWC(p)
					return c.QCIDSCP, e
				}
				c, e := LoadPGWC(p)
				return c.QCIDSCP, e
			}
			for _, tc := range []struct {
				extra string
				want  pfcp.QCIDSCP
			}{
				{"", nil},
				{"qci_dscp: {5: 24}", pfcp.QCIDSCP{5: 24}},
				{"qci_dscp_profile: rfc4594", pfcp.QCIDSCP{1: 46, 2: 34, 3: 32, 4: 26, 5: 40}},
				{"qci_dscp_profile: rfc4594\nqci_dscp: {1: 0, 5: 24, 65: 46}", pfcp.QCIDSCP{1: 0, 2: 34, 3: 32, 4: 26, 5: 24, 65: 46}},
			} {
				got, err := load(tc.extra)
				if err != nil || !maps.Equal(got, tc.want) || got.For(9) != tc.want.For(9) {
					t.Errorf("configuration %q: got %v, error %v, want %v", tc.extra, got, err, tc.want)
				}
			}
			for _, invalid := range []string{"qci_dscp_profile: unknown", "qci_dscp_profile: rfc4594\nqci_dscp: {0: 1}", "qci_dscp_profile: rfc4594\nqci_dscp: {5: 64}"} {
				if _, err := load(invalid); err == nil {
					t.Errorf("accepted %q", invalid)
				}
			}
		})
	}
}
