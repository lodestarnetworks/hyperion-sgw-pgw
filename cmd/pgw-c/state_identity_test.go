package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// The explanation must name every setting the identity covers, or an
// operator compares the wrong ones.
func TestStateIdentitySettingsNameTheWholeIdentity(t *testing.T) {
	value, err := config.LoadPGWC("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// Fill the optional parts so that every key appears.
	value.APNProfiles = nil
	value.UEIPv6PoolPrefix = "2001:db8:1::/48"
	value.DNSIPv6 = []string{"2001:db8::53"}
	value.PCSCFIPv6 = []string{"2001:db8::5060"}
	value.Workers = []config.PGWCWorker{{}}
	value.Gx = &config.GxPeer{}
	raw, err := pgwcStateIdentity(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	named := func(key string) {
		t.Helper()
		if !strings.Contains(pgwcIdentitySettings, key) {
			t.Errorf("the state identity covers %s, but the explanation does not name it", key)
		}
	}
	for key, field := range fields {
		switch key {
		case "schema", "component":
		case "subscriber_secret":
			named("subscriber_salt")
		case "apn_profiles":
			var profiles []map[string]json.RawMessage
			if err := json.Unmarshal(field, &profiles); err != nil || len(profiles) == 0 {
				t.Fatalf("apn_profiles = %s: %v", field, err)
			}
			for nested := range profiles[0] {
				named(nested)
			}
		default:
			named(key)
		}
	}
}

// a PGW-C refuses its state after a change to what UEs are told,
// such as the IPv4 link MTU, although --check-config passes.
func TestCheckStateBeforeARestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	running, err := config.LoadPGWC("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	running.StateFile = filepath.Join(dir, "pgw-c.wal")
	if report, err := checkState(running); err != nil || !strings.Contains(report, "no state") {
		t.Fatalf("before the first start: %q, %v", report, err)
	}
	identity, err := pgwcStateIdentity(running)
	if err != nil {
		t.Fatal(err)
	}
	wal, _, err := session.OpenWAL(running.StateFile, running.StateWALMaxBytes, identity, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	if err := wal.Start(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(running.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	// The PGW-C still holds its journal: the check runs beside it.
	if report, err := checkState(running); err != nil || !strings.Contains(report, "journal header") || !strings.Contains(report, "matches") {
		t.Fatalf("unchanged configuration: %q, %v", report, err)
	}
	candidate := running
	if len(running.APNProfiles) > 0 {
		candidate.APNProfiles = slices.Clone(running.APNProfiles)
		candidate.APNProfiles[0].IPv4LinkMTU += 8
	} else {
		candidate.IPv4LinkMTU += 8
	}
	_, err = checkState(candidate)
	if !errors.Is(err, controlstate.ErrIdentityMismatch) || errors.Is(err, controlstate.ErrCorrupt) {
		t.Fatalf("another link MTU: %v, want ErrIdentityMismatch", err)
	}
	for _, want := range []string{"replay verifies the journal records", running.StateFile, "ipv4_link_mtu", "deploy/release/state-identity.txt"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the explanation does not mention %s: %v", want, err)
		}
	}
	after, err := os.ReadFile(running.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the check changed the state")
	}
}
