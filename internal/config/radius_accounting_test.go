package config

import (
	"strings"
	"testing"
	"time"
)

const radiusSection = `
radius_accounting:
  servers:
    - {address: 10.200.50.10:1813, secret_file: /etc/hyperion/radius-1.secret}
    - {address: 10.200.50.11:1813, secret_file: /etc/hyperion/radius-2.secret}
  nas_ip_address: 10.200.10.1
  nas_identifier: pgw-c-test
  interim_interval: 15m
  apns: [lodestartest]
`

func TestLoadPGWCRadiusAccounting(t *testing.T) {
	base := mustRead(t, writeConfig(t, "base.yaml", strings.Join([]string{
		"management_listen: 10.200.60.1:8180", "s5_listen: 10.200.10.1:2123", "s5_advertise: 10.200.10.1",
		"allowed_sgw: [10.200.10.2]", "pfcp_listen: 10.200.20.1:8805", "pfcp_advertise: 10.200.20.1",
		"pfcp_remote: 10.200.20.2:8805", "pgwu_user_ip: 10.200.30.1", "apn: lodestartest",
		"ue_pool_prefix: 10.90.0.0/24", "ue_gateway: 10.90.0.1", "dns_ipv4: [10.200.40.1, 10.200.40.2]",
		"ipv4_link_mtu: 1400", "apn_ambr_uplink_bps: 1000000000", "apn_ambr_downlink_bps: 2000000000",
		"subscriber_salt: this-is-a-test-salt", "state_file: /var/lib/sgw-next/pgw-c.wal", "",
	}, "\n")))
	value, err := LoadPGWC(writeConfig(t, "radius.yaml", base+radiusSection))
	if err != nil {
		t.Fatal(err)
	}
	r := value.RadiusAccounting
	if r == nil || len(r.Servers) != 2 || r.Interim() != 15*time.Minute || r.RequestTimeout() != 3*time.Second || r.NeedsIdentities() {
		t.Fatalf("radius accounting %+v", r)
	}
	for name, mutate := range map[string]func(string) string{
		"relative secret": func(s string) string { return strings.Replace(s, "/etc/hyperion/radius-1.secret", "radius.secret", 1) },
		"no port":         func(s string) string { return strings.Replace(s, "10.200.50.10:1813", "10.200.50.10:0", 1) },
		"IPv6 NAS address": func(s string) string {
			return strings.Replace(s, "nas_ip_address: 10.200.10.1", "nas_ip_address: fd00::1", 1)
		},
		"short interim":     func(s string) string { return strings.Replace(s, "15m", "10s", 1) },
		"unserved APN":      func(s string) string { return strings.Replace(s, "apns: [lodestartest]", "apns: [other]", 1) },
		"bad user name":     func(s string) string { return s + "  user_name: imei\n" },
		"identity, no key":  func(s string) string { return s + "  send_imsi: true\n" },
		"relative key file": func(s string) string { return s + "  send_imsi: true\ncharging_identity_key_file: key\n" },
	} {
		if _, err := LoadPGWC(writeConfig(t, "bad.yaml", mutate(base+radiusSection))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	identities, err := LoadPGWC(writeConfig(t, "ids.yaml", base+radiusSection+"  user_name: imsi\n  send_msisdn: true\ncharging_identity_key_file: /etc/hyperion/identity.key\n"))
	if err != nil || !identities.RadiusAccounting.NeedsIdentities() {
		t.Fatalf("identity accounting %v", err)
	}
	before, _ := PGWCStateIdentity(identities)
	plain, _ := LoadPGWC(writeConfig(t, "plain.yaml", base))
	after, _ := PGWCStateIdentity(plain)
	if string(before) != string(after) {
		t.Fatal("radius_accounting changed the PGW-C state identity")
	}
}

// The earlier Start/Stop-only client's form still loads and means Start and
// Stop to that one collector; with servers it is refused. Ported from its
// TestConfigurationAndSecretFile.
func TestLoadPGWCRadiusCollector(t *testing.T) {
	base := mustRead(t, writeConfig(t, "base.yaml", strings.Join([]string{
		"management_listen: 10.200.60.1:8180", "s5_listen: 10.200.10.1:2123", "s5_advertise: 10.200.10.1",
		"allowed_sgw: [10.200.10.2]", "pfcp_listen: 10.200.20.1:8805", "pfcp_advertise: 10.200.20.1",
		"pfcp_remote: 10.200.20.2:8805", "pgwu_user_ip: 10.200.30.1", "apn: lodestartest",
		"ue_pool_prefix: 10.90.0.0/24", "ue_gateway: 10.90.0.1", "dns_ipv4: [10.200.40.1, 10.200.40.2]",
		"ipv4_link_mtu: 1400", "apn_ambr_uplink_bps: 1000000000", "apn_ambr_downlink_bps: 2000000000",
		"subscriber_salt: this-is-a-test-salt", "state_file: /var/lib/sgw-next/pgw-c.wal", "",
	}, "\n")))
	const collector = "radius_accounting:\n  collector: \"127.0.0.1:1813\"\n  nas_identifier: \"lab-pgw-a\"\n  secret_file: \"/run/credentials/pgw-c/radius-accounting-secret\"\n"
	value, err := LoadPGWC(writeConfig(t, "collector.yaml", base+collector))
	if err != nil {
		t.Fatal(err)
	}
	// Like the client it comes from, the collector form needs no state_file.
	if _, err := LoadPGWC(writeConfig(t, "volatile.yaml", strings.Replace(base, "state_file: /var/lib/sgw-next/pgw-c.wal", "", 1)+collector)); err != nil {
		t.Fatalf("collector without state_file: %v", err)
	}
	r := value.RadiusAccounting
	if r == nil || !r.SessionOnly() || r.RequestTimeout() != time.Second || r.NeedsIdentities() ||
		len(r.Targets()) != 1 || r.Targets()[0] != (RadiusServer{Address: "127.0.0.1:1813", SecretFile: "/run/credentials/pgw-c/radius-accounting-secret"}) {
		t.Fatalf("collector form %+v", r)
	}
	for name, config := range map[string]string{
		"collector and servers": base + collector + "  servers:\n    - {address: 10.200.50.10:1813, secret_file: /etc/hyperion/radius-1.secret}\n",
		"unspecified collector": base + strings.Replace(collector, "127.0.0.1", "0.0.0.0", 1),
		"no secret file":        base + strings.Replace(collector, "  secret_file: \"/run/credentials/pgw-c/radius-accounting-secret\"\n", "", 1),
		"no NAS identifier":     base + strings.Replace(collector, "  nas_identifier: \"lab-pgw-a\"\n", "", 1),
		"NAS identifier space":  base + strings.Replace(collector, "lab-pgw-a", "lab pgw", 1),
		"interim updates":       base + collector + "  interim_interval: 15m\n",
		"UE address":            base + collector + "  send_ue_address: true\ncharging_identity_key_file: /etc/hyperion/identity.key\n",
		"servers secret_file":   base + strings.Replace(radiusSection, "  nas_ip_address:", "  secret_file: /etc/hyperion/radius.secret\n  nas_ip_address:", 1),
		"servers, volatile":     strings.Replace(base, "state_file: /var/lib/sgw-next/pgw-c.wal", "", 1) + radiusSection,
	} {
		if _, err := LoadPGWC(writeConfig(t, "bad.yaml", config)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
