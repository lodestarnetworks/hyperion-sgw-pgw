package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"gopkg.in/yaml.v3"
)

// S1-U on an ordinary LAN is opt-in, and an eNodeB subnet stays within it.
func TestSiteAccessPrefixes(t *testing.T) {
	lan := map[string]any{
		"site_access_prefixes": []string{"192.168.0.0/16"},
		"access_gtpu_listen":   "192.168.1.10:2152", "allowed_access_peers": []string{"192.168.1.0/24", "10.9.0.7"},
	}
	for _, tc := range []struct {
		name, role string
		change     map[string]any
		ok         bool
	}{
		{"LAN subnet and one address", "sgw-u", nil, true},
		{"subnet inside the default profile", "sgw-u", map[string]any{"site_access_prefixes": nil, "access_gtpu_listen": "10.9.0.1:2152", "allowed_access_peers": []string{"10.9.0.0/24"}}, true},
		{"LAN not enabled", "sgw-u", map[string]any{"site_access_prefixes": nil}, false},
		{"with the bearer check", "sgw-u", map[string]any{"require_bearer_access_peer": true}, true},
		{"host bits set", "sgw-u", map[string]any{"allowed_access_peers": []string{"192.168.1.10/24"}}, false},
		{"subnet that extends past the site", "sgw-u", map[string]any{"site_access_prefixes": []string{"192.168.0.0/24"}, "access_gtpu_listen": "192.168.0.10:2152", "allowed_access_peers": []string{"192.168.0.0/16"}}, false},
		{"widest subnet", "sgw-u", map[string]any{"allowed_access_peers": []string{"10.9.0.0/16"}}, true},
		{"too wide for the per-sender records", "sgw-u", map[string]any{"allowed_access_peers": []string{"10.8.0.0/15"}}, false},
		{"everything", "sgw-u", map[string]any{"allowed_access_peers": []string{"0.0.0.0/0"}}, false},
		{"another private network", "sgw-u", map[string]any{"allowed_access_peers": []string{"172.16.0.9"}}, false},
		{"IPv6 subnet", "sgw-u", map[string]any{"access_gtpu_listen": "[fd27:11::1]:2152", "allowed_access_peers": []string{"fd27:11::/64"}}, false},
		{"public site", "sgw-u", map[string]any{"site_access_prefixes": []string{"203.0.113.0/24"}}, false},
		{"S5-U stays in the default profile", "sgw-u", map[string]any{"core_gtpu_listen": "192.168.1.11:2152", "allowed_core_peers": []string{"192.168.1.12"}}, false},
		{"fast path needs exact addresses", "sgw-u", map[string]any{"fast_path": map[string]any{"mode": "tcx", "access_interface": "a0", "core_interface": "c0", "route_lookup": true}}, false},
		{"controller advertises the LAN address", "sgw-c", map[string]any{"site_access_prefixes": []string{"192.168.0.0/16"}, "sgwu_access_ip": "192.168.1.10"}, true},
		{"controller without the opt-in", "sgw-c", map[string]any{"sgwu_access_ip": "192.168.1.10"}, false},
		{"controller core address", "sgw-c", map[string]any{"site_access_prefixes": []string{"192.168.0.0/16"}, "sgwu_core_ip": "192.168.1.10"}, false},
	} {
		t.Run(tc.role+"/"+tc.name, func(t *testing.T) {
			base, err := os.ReadFile(filepath.Join("..", "..", "configs", "single-host", tc.role+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var fields map[string]any
			if err := yaml.Unmarshal(base, &fields); err != nil {
				t.Fatal(err)
			}
			if tc.role == "sgw-u" {
				for key, value := range lan {
					fields[key] = value
				}
			}
			for key, value := range tc.change {
				fields[key] = value
			}
			raw, err := yaml.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			path := writeConfig(t, tc.role+".yaml", string(raw))
			if tc.role == "sgw-c" {
				_, err = LoadSGWC(path)
			} else {
				_, err = LoadSGWU(path)
			}
			if (err == nil) != tc.ok {
				t.Fatalf("accepted=%v, want %v: %v", err == nil, tc.ok, err)
			}
		})
	}
}

func TestAccessPeersSeparatesAddressesAndSubnets(t *testing.T) {
	addresses, subnets, err := SGWU{
		AccessGTPUListen:   "192.168.1.10:2152",
		SiteAccessPrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")},
		AllowedAccessPeers: []string{"10.77.0.3", "192.168.1.0/24", "192.168.7.4"},
	}.AccessPeers()
	if err != nil {
		t.Fatal(err)
	}
	if want := []netip.Addr{netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("192.168.7.4")}; !slices.Equal(addresses, want) {
		t.Errorf("addresses %v, want %v", addresses, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}; !slices.Equal(subnets, want) {
		t.Errorf("subnets %v, want %v", subnets, want)
	}
}
