package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// Shared secrets must be private files of at least 16 octets, with one
// trailing newline or CRLF dropped (ported from the Start/Stop-only
// client's TestConfigurationAndSecretFile); accounting metrics reach
// /metrics and the NOC model, the earlier client's three counters included.
func TestAccountingSecretsAndMetrics(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "radius.secret")
	if _, err := readSecretFile(secret); err == nil {
		t.Fatal("missing secret accepted")
	}
	if err := os.WriteFile(secret, []byte("fixture shared secret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readSecretFile(secret); err != nil || string(got) != "fixture shared secret" {
		t.Fatalf("secret %q %v", got, err)
	}
	for name, content := range map[string]string{"short": "s3cret\n", "oversized": strings.Repeat("x", 4097)} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readSecretFile(path); err == nil {
			t.Fatalf("%s secret accepted", name)
		}
	}
	loose := filepath.Join(dir, "loose.secret")
	if err := os.WriteFile(loose, []byte("fixture shared secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(loose, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := readSecretFile(loose); err == nil {
		t.Fatal("accepted a world-readable secret")
	}
	value := config.PGWC{StateFile: filepath.Join(dir, "pgw-c.wal"), StateWALMaxBytes: 1 << 20, RadiusAccounting: &config.RadiusAccounting{
		Servers: []config.RadiusServer{{Address: "127.0.0.1:1813", SecretFile: secret}}, NASIPAddress: "127.0.0.1",
	}}
	a, err := openAccounting(value, []byte("pgw-c-test"), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	got := (runtimeConfig{accounting: a, value: value}).withAccounting(pgwapi.Snapshot{Restoration: &telemetry.PGWC{}}, "internet")
	if got.Restoration.RadiusAccounting == nil || got.Restoration.RadiusAccounting.Servers != 1 || got.Restoration.RadiusAccounting.ServersUp != 1 {
		t.Fatalf("NOC model %+v", got.Restoration.RadiusAccounting)
	}
	names := map[string]bool{}
	for _, metric := range got.Metrics {
		names[metric.Name] = true
	}
	for _, name := range []string{"lodestar_pgw_radius_accounting_acknowledged_total", "lodestar_pgw_radius_accounting_unconfirmed_total",
		"lodestar_pgw_radius_accounting_queue_drops_total", "lodestar_pgw_radius_accounting_servers_up", "lodestar_pgw_radius_accounting_pending_records",
		"lodestar_pgw_radius_accounting_records_total", "lodestar_pgw_radius_accounting_requests_total", "lodestar_pgw_radius_accounting_failures_total"} {
		if !names[name] {
			t.Errorf("missing %s", name)
		}
	}
	if (runtimeConfig{}).withAccounting(pgwapi.Snapshot{}, "internet").Metrics != nil {
		t.Fatal("metrics without accounting")
	}
}
