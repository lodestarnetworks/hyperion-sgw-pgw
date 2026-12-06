package config

import (
	"strings"
	"testing"
	"time"
)

const gySection = `
gy:
  origin_host: pgw-c.lodestar.test
  origin_realm: lodestar.test
  bind_ip: 10.200.50.1
  peers:
    - {host: ocs1.lodestar.test, realm: lodestar.test, address: 10.200.50.2:3868}
  failure_handling: continue
  apns:
    lodestartest:
      - {rating_group: 100, service_identifier: 1}
`

// Online charging is off unless gy: is present, and then strictly checked.
func TestLoadPGWCGy(t *testing.T) {
	base := mustRead(t, writeConfig(t, "base.yaml", strings.Join([]string{
		"management_listen: 10.200.60.1:8180", "s5_listen: 10.200.10.1:2123", "s5_advertise: 10.200.10.1",
		"allowed_sgw: [10.200.10.2]", "pfcp_listen: 10.200.20.1:8805", "pfcp_advertise: 10.200.20.1",
		"pfcp_remote: 10.200.20.2:8805", "pgwu_user_ip: 10.200.30.1", "apn: lodestartest",
		"ue_pool_prefix: 10.90.0.0/24", "ue_gateway: 10.90.0.1", "dns_ipv4: [10.200.40.1, 10.200.40.2]",
		"ipv4_link_mtu: 1400", "apn_ambr_uplink_bps: 1000000000", "apn_ambr_downlink_bps: 2000000000",
		"subscriber_salt: this-is-a-test-salt", "state_file: /var/lib/sgw-next/pgw-c.wal", "",
	}, "\n")))
	plain, err := LoadPGWC(writeConfig(t, "plain.yaml", base))
	if err != nil || plain.Gy != nil {
		t.Fatalf("Gy without a gy section: %+v %v", plain.Gy, err)
	}
	value, err := LoadPGWC(writeConfig(t, "gy.yaml", base+gySection))
	if err != nil {
		t.Fatal(err)
	}
	if value.Gy == nil || value.Gy.GyTx() != 10*time.Second || len(value.Gy.APNs["lodestartest"]) != 1 || value.Gy.SendIMSI {
		t.Fatalf("Gy defaults %+v", value.Gy)
	}
	for name, mutate := range map[string]func(string) string{
		"public OCS":        func(s string) string { return strings.Replace(s, "10.200.50.2:3868", "8.8.8.8:3868", 1) },
		"two rating groups": func(s string) string { return s + "      - {rating_group: 200}\n" },
		"unserved APN":      func(s string) string { return strings.Replace(s, "    lodestartest:", "    other:", 1) },
		"failure handling":  func(s string) string { return strings.Replace(s, "continue", "maybe", 1) },
		"tx out of range": func(s string) string {
			return strings.Replace(s, "  failure_handling", "  tx: 2m\n  failure_handling", 1)
		},
		"same host as peer": func(s string) string {
			return strings.Replace(s, "host: ocs1.lodestar.test", "host: pgw-c.lodestar.test", 1)
		},
		"no state_file":      func(s string) string { return strings.Replace(s, "state_file: /var/lib/sgw-next/pgw-c.wal\n", "", 1) },
		"unknown gy setting": func(s string) string { return s + "  send_everything: true\n" },
	} {
		if _, err := LoadPGWC(writeConfig(t, "bad.yaml", mutate(base+gySection))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	identities, err := LoadPGWC(writeConfig(t, "ids.yaml", base+gySection+"  send_imsi: true\n  send_msisdn: true\n"))
	if err != nil || !identities.Gy.SendIMSI || !identities.Gy.SendMSISDN || identities.Gy.SendIMEISV {
		t.Fatalf("identity switches %+v %v", identities.Gy, err)
	}
	// Online charging stays out of the state identity: enabling it must not
	// make the PGW-C refuse its journal.
	before, _ := PGWCStateIdentity(plain)
	after, _ := PGWCStateIdentity(value)
	if string(before) != string(after) {
		t.Fatal("gy changed the PGW-C state identity")
	}
}
