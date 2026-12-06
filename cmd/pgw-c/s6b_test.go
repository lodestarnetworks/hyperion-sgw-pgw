package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
	"gopkg.in/yaml.v3"
)

func TestPGWCOptionalS6bConfigurationAndOwnership(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err = yaml.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "s6b.key")
	if err = os.WriteFile(key, []byte(strings.Repeat("e1", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	settings["state_file"] = filepath.Join(dir, "state.wal")
	settings["s6b"] = map[string]any{"origin_host": "pgw.test", "origin_realm": "test", "peer_host": "aaa.test", "peer_realm": "test", "bind_ip": "127.0.0.1", "peer_address": "127.0.0.2:3868", "home_plmn": "00101", "binding_key_file": key}
	raw, err = yaml.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pgwc.yaml")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadPGWC(path)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := pgwcStateIdentity(c)
	if err != nil {
		t.Fatal(err)
	}
	r := runtimeConfig{value: c}
	if err := r.openS6b(c, identity, nil); err != nil {
		t.Fatal(err)
	}
	if r.accessPeer() == nil || c.S6b.RegisterLTE {
		t.Fatal("configured peer or opt-in default lost")
	}
	snap := r.withS6bHealth(pgwapi.Snapshot{Restoration: &telemetry.PGWC{}}, "internet")
	if snap.Restoration.S6bReady == nil || *snap.Restoration.S6bReady || len(snap.Metrics) != 2 {
		t.Fatal("missing S6b readiness")
	}
	if err := r.s6bPeer.Close(); err != nil {
		t.Fatal(err)
	}
	c.S6b = nil
	r = runtimeConfig{}
	if r.accessPeer() != nil {
		t.Fatal("S6b silently enabled")
	}
	if err := r.openS6b(c, identity, nil); err == nil {
		t.Fatal("ignored existing private state")
	}
	c.StateFile = ""
	if err := r.openS6b(c, identity, []session.Session{{AAASessionID: "retained"}}); err == nil {
		t.Fatal("silently discarded an active S6b session")
	}
	if err := r.openS6b(c, identity, nil); err != nil {
		t.Fatal(err)
	}
}
