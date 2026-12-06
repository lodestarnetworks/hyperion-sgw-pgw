package config

import (
	"gopkg.in/yaml.v3"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestPairedSiteControlPrefixes(t *testing.T) {
	for _, role := range []string{"sgw-c", "sgw-u"} {
		base, err := os.ReadFile(filepath.Join("..", "..", "configs", "gateway-lab", role+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err = yaml.Unmarshal(base, &fields); err != nil {
			t.Fatal(err)
		}
		if role == "sgw-c" {
			fields["s11_listen"] = "172.22.10.1:2123"
			fields["s11_advertise"] = "172.22.10.1"
			fields["allowed_mme"] = []string{"172.22.10.2"}
			fields["pfcp_listen"] = "192.168.230.1:8805"
			fields["pfcp_advertise"] = "192.168.230.1"
			fields["pfcp_remote"] = "192.168.230.2:8805"
			fields["drain_inventory_listen"] = "127.0.0.1:18802"
		} else {
			fields["pfcp_listen"] = "192.168.230.2:8805"
			fields["pfcp_advertise"] = "192.168.230.2"
			fields["allowed_sgwc"] = []string{"192.168.230.1"}
		}
		for _, tc := range []struct {
			name   string
			prefix []string
			want   bool
		}{{"off", nil, false}, {"explicit", []string{"172.22.10.0/24", "192.168.230.0/24"}, true}, {"wrong private network", []string{"172.22.10.0/24", "192.168.231.0/24"}, false}, {"public cover", []string{"0.0.0.0/0"}, false}, {"crosses private boundary", []string{"172.0.0.0/8"}, false}} {
			t.Run(role+"/"+tc.name, func(t *testing.T) {
				fields["site_control_prefixes"] = tc.prefix
				b, err := yaml.Marshal(fields)
				if err != nil {
					t.Fatal(err)
				}
				f := writeConfig(t, "site.yaml", string(b))
				if role == "sgw-c" {
					_, err = LoadSGWC(f)
				} else {
					_, err = LoadSGWU(f)
				}
				if (err == nil) != tc.want {
					t.Fatalf("unexpected result: %v", err)
				}
			})
		}
	}
	p := []netip.Prefix{netip.MustParsePrefix("172.22.10.0/24")}
	if err := validateGTPCInterface("172.22.10.1:2123", "172.22.10.1", []string{"172.22.11.2"}, "s11", false, p...); err == nil {
		t.Fatal("unlisted peer address")
	}
}
