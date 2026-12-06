package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFleetValidatesActualPGWPools(t *testing.T) {
	dir := t.TempDir()
	put := func(name, data string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	const inventory = `owners:
  - site: west
    pgw: anchor
    apns:
      internet: [10.90.0.0/24, "fd20:1::/56", 10.90.1.0/24, "fd20:1:0:100::/56"]
  - site: east
    pgw: anchor
    apns:
      internet: [10.91.0.0/24]
      ims: ["fd20:2::/56"]
`
	const policy = `
management_listen: 10.1.1.1:8180
s5_listen: 10.2.1.1:2123
s5_advertise: 10.2.1.1
allowed_sgw: [10.2.1.2]
subscriber_salt: this-is-a-test-salt
`
	const west = policy + `
pool_ownership: {site: west, pgw: anchor, inventory: pools.yaml}
apn: internet
dns_ipv4: [10.3.0.1, 10.3.0.2]
apn_ambr_uplink_bps: 1000000
apn_ambr_downlink_bps: 1000000
pgwu_workers:
  - {pfcp_listen: "10.4.1.1:8805", pfcp_advertise: 10.4.1.1, pfcp_remote: "10.4.1.2:8805", pgwu_user_ip: 10.5.1.1, ue_pool_prefix: 10.90.0.0/24, ue_gateway: 10.90.0.1, ue_ipv6_pool_prefix: "fd20:1::/56"}
  - {pfcp_listen: "10.4.2.1:8805", pfcp_advertise: 10.4.2.1, pfcp_remote: "10.4.2.2:8805", pgwu_user_ip: 10.5.2.1, ue_pool_prefix: 10.90.1.0/24, ue_gateway: 10.90.1.1, ue_ipv6_pool_prefix: "fd20:1:0:100::/56"}
`
	const east = policy + `
pool_ownership: {site: east, pgw: anchor, inventory: pools.yaml}
pfcp_listen: 10.4.3.1:8805
pfcp_advertise: 10.4.3.1
pfcp_remote: 10.4.3.2:8805
pgwu_user_ip: 10.5.3.1
apn_profiles:
  - {apn: internet, ue_pool_prefix: 10.91.0.0/24, ue_gateway: 10.91.0.1, dns_ipv4: [10.3.0.1, 10.3.0.2], apn_ambr_uplink_bps: 1000000, apn_ambr_downlink_bps: 1000000}
  - {apn: ims, ue_ipv6_pool_prefix: "fd20:2::/56", apn_ambr_uplink_bps: 1000000, apn_ambr_downlink_bps: 1000000}
`
	put("pools.yaml", inventory)
	w, e := put("west.yaml", west), put("east.yaml", east)
	if err := CheckPGWPoolFleet([]string{e, w}); err != nil {
		t.Fatal(err)
	}
	for _, paths := range [][]string{nil, {e}, {w, w, e}} {
		if err := CheckPGWPoolFleet(paths); err == nil {
			t.Fatal("accepted incomplete or duplicate PGW configurations")
		}
	}
	put("different.yaml", strings.Replace(inventory, "10.91.0.0", "10.92.0.0", 1))
	wOther := put("west-different.yaml", strings.Replace(west, "pools.yaml", "different.yaml", 1))
	if err := CheckPGWPoolFleet([]string{e, wOther}); err == nil {
		t.Fatal("accepted inconsistent views of the fleet")
	}
	for _, tc := range []struct{ from, to string }{
		{"10.91.0.0/24", "10.90.1.128/25"}, {"fd20:2::/56", "fd20:1:0:100::/64"},
		{"10.91.0.0/24", "10.90.1.0/24"}, {"10.91.0.0/24", "10.91.0.1/24"},
		{"fd20:2::/56", "ff00::/56"}, {"site: east", "site: west"},
		{"10.90.1.0/24, ", ""}, {"fd20:1:0:100::/56", "fd20:1:0:200::/56"}, {"internet: [10.90", "ims: [10.90"},
	} {
		put("pools.yaml", strings.Replace(inventory, tc.from, tc.to, 1))
		if _, err := LoadPGWC(w); err == nil {
			t.Errorf("startup accepted change %q into %q", tc.from, tc.to)
		}
	}
	put("pools.yaml", inventory)
	legacy := put("legacy.yaml", strings.Replace(east, "pool_ownership: {site: east, pgw: anchor, inventory: pools.yaml}", "", 1))
	if _, err := LoadPGWC(legacy); err != nil {
		t.Fatal(err)
	}
	if err := CheckPGWPoolFleet([]string{w, legacy}); err == nil {
		t.Fatal("accepted undeclared PGW-C")
	}
}
