package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// Ported from the Start/Stop-only client: its collector form loads, a
// missing secret fails -check-config, accounting does not change the WAL
// identity, and an enabled PGW-C reports accounting (with that client's
// three counters) while a disabled one has no accounting observer.
func TestRadiusConfigurationAndManagement(t *testing.T) {
	base, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "pgw.yaml")
	if err := os.WriteFile(path, base, 0600); err != nil {
		t.Fatal(err)
	}
	previous, err := parseConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	secretFile := filepath.Join(dir, "secret")
	cfg := append(bytes.Clone(base), []byte("\nradius_accounting:\n  collector: '127.0.0.1:1813'\n  nas_identifier: test-a\n  secret_file: "+secretFile+"\n")...)
	if err = os.WriteFile(path, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = parseConfig(path); err == nil {
		t.Fatal("check-config accepted missing secret")
	}
	if err = os.WriteFile(secretFile, []byte("fixture shared secret"), 0600); err != nil {
		t.Fatal(err)
	}
	next, err := parseConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	a, err := config.PGWCStateIdentity(previous.value)
	if err != nil {
		t.Fatal(err)
	}
	b, err := config.PGWCStateIdentity(next.value)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("accounting flag changed WAL identity")
	}
	// The lab's state_file is not writable here; the journal goes beside the test.
	next.value.StateFile = filepath.Join(dir, "pgw-c.wal")
	next.accounting, err = openAccounting(next.value, []byte("pgw-c-test"), nil, nil, next.accountingSecrets)
	if err != nil {
		t.Fatal(err)
	}
	defer next.accounting.close()
	snap := next.withAccounting(next.withGxHealth(pgwapi.Snapshot{Healthy: true, Restoration: &telemetry.PGWC{}}, "test"), "test")
	if !snap.Healthy || snap.Restoration.RadiusAccounting == nil || snap.Restoration.RadiusAccounting.Servers != 1 {
		t.Fatal("accounting state missing from static-policy PGW-C telemetry")
	}
	names := map[string]bool{}
	for _, metric := range snap.Metrics {
		names[metric.Name] = true
	}
	for _, name := range []string{"lodestar_pgw_radius_accounting_acknowledged_total", "lodestar_pgw_radius_accounting_unconfirmed_total",
		"lodestar_pgw_radius_accounting_queue_drops_total"} {
		if !names[name] {
			t.Fatalf("missing %s", name)
		}
	}
	if len(previous.chargingObservers()) != 0 || len(next.chargingObservers()) != 1 {
		t.Fatal("accounting observer does not follow the configuration")
	}
}
