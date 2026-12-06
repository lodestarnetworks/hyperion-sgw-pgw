package config

import "testing"

func TestGTPUPathEchoBounds(t *testing.T) {
	base := SGWU{CoreGTPUListen: "10.3.0.1:2152", AllowedCorePeers: []string{"10.3.1.1"}, AllowedSGWC: []string{"10.3.0.2"}}
	for _, tc := range []struct {
		name string
		cfg  GTPUPathEcho
		ok   bool
	}{
		{"defaults", GTPUPathEcho{CorePeers: []string{"10.3.1.1"}}, true},
		{"unconfigured neighbour", GTPUPathEcho{CorePeers: []string{"10.3.1.2"}}, false},
		{"short interval", GTPUPathEcho{CorePeers: []string{"10.3.1.1"}, Interval: "59s"}, false},
		{"too many retries", GTPUPathEcho{CorePeers: []string{"10.3.1.1"}, Retransmits: 6}, false},
		{"duplicate", GTPUPathEcho{CorePeers: []string{"10.3.1.1", "10.3.1.1"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate(base)
			if (err == nil) != tc.ok {
				t.Fatalf("config returned %v", err)
			}
		})
	}
	c := GTPUPathEcho{CorePeers: []string{"10.3.1.1"}}
	base.FastPath.Mode = "tcx"
	if c.validate(base) == nil {
		t.Fatal("unsupported backend")
	}
}

func TestPGWUPathEchoAcceptsPortableS5Only(t *testing.T) {
	s := PGWU{S5GTPUListen: "10.20.0.8:2152", AllowedSGWU: []string{"10.20.0.9"}, AllowedPGWC: []string{"10.21.0.8"}, DatapathBackend: "tun-multiqueue"}
	c := GTPUPathEcho{AccessPeers: []string{"10.20.0.9"}}
	if err := c.validatePGWU(s); err != nil {
		t.Fatal(err)
	}
	s.DatapathBackend = "kernel-gtp"
	if c.validatePGWU(s) == nil {
		t.Fatal("kernel backend unexpectedly enabled")
	}
	s.DatapathBackend = "tun-multiqueue"
	c.CorePeers = c.AccessPeers
	c.AccessPeers = nil
	if c.validatePGWU(s) == nil {
		t.Fatal("accepted wrong PGW interface")
	}
}

func TestPathEchoUsesOwningInterfaceFamily(t *testing.T) {
	const listen = "[fd42:5::1]:2152"
	const peer = "fd42:5::2"
	sgw := SGWU{CoreGTPUListen: listen, AllowedCorePeers: []string{peer}, AllowedSGWC: []string{"10.1.1.1"}}
	pgw := PGWU{S5GTPUListen: listen, AllowedSGWU: []string{peer}, AllowedPGWC: []string{"10.1.1.2"}, DatapathBackend: "tun-multiqueue"}
	if err := (&GTPUPathEcho{CorePeers: []string{peer}}).validate(sgw); err != nil {
		t.Fatal(err)
	}
	if err := (&GTPUPathEcho{AccessPeers: []string{peer}}).validatePGWU(pgw); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"10.1.1.3", "::ffff:10.1.1.3", "fe80::2%lo", "ff02::1", "fd42:5::1"} {
		sgw.AllowedCorePeers = []string{bad}
		if err := (&GTPUPathEcho{CorePeers: []string{bad}}).validate(sgw); err == nil {
			t.Errorf("accepted invalid monitor peer %q on %s", bad, listen)
		}
	}
}
