package config

import (
	"strings"
	"testing"
)

func TestGTPUFamilyFencesAtBackendAndPeer(t *testing.T) {
	cases := []struct {
		listen, peer string
		portable, ok bool
	}{
		{"[fd24::1]:2152", "fd24::2", true, true},
		{"10.1.2.1:2152", "10.1.2.2", false, true},
		{"[fd24::1]:2152", "fd24::2", false, false},
		{"[fd24::1]:2152", "10.1.2.2", true, false},
		{"10.1.2.1:2152", "fd24::2", true, false},
		{"[fd24::1]:2152", "fe80::2%eth0", true, false},
		{"[fd24::1]:2152", "::ffff:10.1.2.2", true, false},
		{"[2001:db8::1]:2152", "2001:db8::2", true, false},
	}
	for _, c := range cases {
		err := validateGTPUInterface(c.listen, "s5_gtpu_listen", []string{c.peer}, c.portable)
		if (err == nil) != c.ok {
			t.Errorf("listen=%s peer=%s portable=%t: %v", c.listen, c.peer, c.portable, err)
		}
	}
}

func TestPortableEndMarkerS5Family(t *testing.T) {
	const config = `management_listen: 10.22.30.1:8181
apn: internet
pfcp_listen: 10.22.31.1:8805
pfcp_advertise: 10.22.31.1
allowed_pgwc: [10.22.31.2]
s5_gtpu_listen: "[fd22:32::1]:2152"
allowed_sgwu: ["fd22:32::2"]
tunnel_name: markers
datapath_backend: tun-multiqueue
gtpu_workers: 2
state_file: /var/lib/sgw-next/marker.wal
production: true
ue_pool_prefix: 10.201.0.0/24
ue_gateway: 10.201.0.1
inter_sgw_end_markers: true
`
	for _, c := range []struct {
		name, from, to string
		want           bool
	}{
		{"ipv6", "fd22:32::2", "fd22:32::3", true},
		{"wrong port", "]:2152", "]:2153", false},
		{"mismatched peer", "fd22:32::2", "10.22.32.2", false},
		{"kernel backend", "tun-multiqueue", "kernel-gtp", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg, err := LoadPGWU(writeConfig(t, "pgw-u.yaml", strings.Replace(config, c.from, c.to, 1)))
			if (err == nil) != c.want || c.want && !cfg.InterSGWEndMarkers {
				t.Fatalf("marker admission: enabled=%t error=%v", cfg.InterSGWEndMarkers, err)
			}
		})
	}
}
