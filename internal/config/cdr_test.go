package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoadPGWCCDR(t *testing.T) {
	base := mustRead(t, writeConfig(t, "base.yaml", strings.Join([]string{
		"management_listen: 10.200.60.1:8180", "s5_listen: 10.200.10.1:2123", "s5_advertise: 10.200.10.1",
		"allowed_sgw: [10.200.10.2]", "pfcp_listen: 10.200.20.1:8805", "pfcp_advertise: 10.200.20.1",
		"pfcp_remote: 10.200.20.2:8805", "pgwu_user_ip: 10.200.30.1", "apn: lodestartest",
		"ue_pool_prefix: 10.90.0.0/24", "ue_gateway: 10.90.0.1", "dns_ipv4: [10.200.40.1, 10.200.40.2]",
		"ipv4_link_mtu: 1400", "apn_ambr_uplink_bps: 1000000000", "apn_ambr_downlink_bps: 2000000000",
		"subscriber_salt: this-is-a-test-salt", "state_file: /var/lib/sgw-next/pgw-c.wal", "",
	}, "\n")))
	const section = "cdr:\n  directory: /var/lib/sgw-next/cdr\n  node_id: pgwc1\n  tariff_times: [\"08:00\", \"20:30\"]\n  volume_limit_bytes: 1000000000\n  time_limit: 1h\n"
	value, err := LoadPGWC(writeConfig(t, "cdr.yaml", base+section))
	if err != nil {
		t.Fatal(err)
	}
	c := value.CDR
	if c == nil || c.FileBytes() != 10<<20 || c.FileAge() != 15*time.Minute || c.RecordTimeLimit() != time.Hour ||
		!reflect.DeepEqual(c.TariffMinutes(), []int{480, 1230}) || c.NeedsIdentities() {
		t.Fatalf("cdr %+v", c)
	}
	for name, mutate := range map[string]func(string) string{
		"relative directory": func(s string) string { return strings.Replace(s, "/var/lib/sgw-next/cdr", "cdr", 1) },
		"node id with dot":   func(s string) string { return strings.Replace(s, "node_id: pgwc1", "node_id: pgw.c1", 1) },
		"bad tariff time":    func(s string) string { return strings.Replace(s, "20:30", "25:00", 1) },
		"short time limit":   func(s string) string { return strings.Replace(s, "time_limit: 1h", "time_limit: 10s", 1) },
		"location, no key":   func(s string) string { return s + "  include_user_location: true\n" },
		"identity, no key":   func(s string) string { return s + "  include_imsi: true\n" },
	} {
		if _, err := LoadPGWC(writeConfig(t, "bad.yaml", mutate(base+section))); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := LoadPGWC(writeConfig(t, "ids.yaml", base+section+"  include_imsi: true\ncharging_identity_key_file: /etc/hyperion/identity.key\n")); err != nil {
		t.Fatal(err)
	}
}

// The SGW-C takes the same cdr section for SGW-CDRs, with the same rules.
func TestLoadSGWCCDR(t *testing.T) {
	base := strings.Join([]string{
		"management_listen: 10.200.60.1:8080", "sgwu_metrics_url: http://10.200.60.2:8081", "s11_listen: 10.200.10.1:2123", "s11_advertise: 10.200.10.1",
		"allowed_mme: [10.200.10.2]", "s5_listen: 10.200.20.1:2123", "s5_advertise: 10.200.20.1",
		"pgw_control: 10.200.20.2:2123", "pfcp_listen: 10.200.30.1:8805", "pfcp_advertise: 10.200.30.1",
		"pfcp_remote: 10.200.30.2:8805", "sgwu_access_ip: 10.200.40.1", "sgwu_core_ip: 10.200.50.1",
		"subscriber_salt: this-is-a-test-salt", "state_file: /var/lib/sgw-next/sgw-c.wal", "",
	}, "\n")
	const section = "cdr:\n  directory: /var/lib/sgw-next/cdr\n  node_id: sgwc1\n  location_change_containers: true\n"
	value, err := LoadSGWC(writeConfig(t, "sgwc-cdr.yaml", base+section))
	if err != nil {
		t.Fatal(err)
	}
	if value.CDR == nil || value.CDR.NodeID != "sgwc1" || !value.CDR.LocationChangeContainers || value.CDR.NeedsIdentities() {
		t.Fatalf("cdr %+v", value.CDR)
	}
	for name, config := range map[string]string{
		"no state file":    strings.Replace(base, "state_file: /var/lib/sgw-next/sgw-c.wal", "", 1) + section,
		"location, no key": base + section + "  include_user_location: true\n",
		"identity, no key": base + section + "  include_msisdn: true\n",
		"relative key":     base + section + "  include_msisdn: true\ncharging_identity_key_file: identity.key\n",
		"bad node id":      base + strings.Replace(section, "sgwc1", "sgw_c1", 1),
	} {
		if _, err := LoadSGWC(writeConfig(t, "bad.yaml", config)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := LoadSGWC(writeConfig(t, "ids.yaml", base+section+"  include_msisdn: true\ncharging_identity_key_file: /etc/hyperion/identity.key\n")); err != nil {
		t.Fatal(err)
	}
}
