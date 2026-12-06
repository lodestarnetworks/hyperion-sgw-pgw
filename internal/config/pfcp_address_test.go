package config

import "testing"

func TestPFCPPrivateAddressFamilies(t *testing.T) {
	for _, tc := range []struct {
		name, listen, advertise, remote string
		allowed                         []string
		ok                              bool
	}{
		{"IPv4 control", "10.1.0.1:8805", "10.1.0.1", "10.1.0.2:8805", nil, true},
		{"IPv6 control", "[fd01::1]:8805", "fd01::1", "[fd01::2]:8805", nil, true},
		{"IPv6 worker", "[fd01::2]:8805", "fd01::2", "", []string{"fd01::1"}, true},
		{"mixed control", "[fd01::1]:8805", "fd01::1", "10.1.0.2:8805", nil, false},
		{"mixed allowlist", "[fd01::1]:8805", "fd01::1", "", []string{"10.1.0.2"}, false},
		{"missing remote", "[fd01::1]:8805", "fd01::1", "", nil, false},
		{"other IPv6 identity", "[fd01::1]:8805", "fd01::3", "[fd01::2]:8805", nil, false},
		{"public IPv4", "192.0.2.1:8805", "192.0.2.1", "192.0.2.2:8805", nil, false},
		{"zoned IPv6", "[fd01::1%eth0]:8805", "fd01::1", "[fd01::2]:8805", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validatePFCPProfile("", tc.listen, tc.advertise, tc.remote, tc.allowed); (err == nil) != tc.ok {
				t.Fatalf("validation returned %v, expected success %t", err, tc.ok)
			}
		})
	}
}
