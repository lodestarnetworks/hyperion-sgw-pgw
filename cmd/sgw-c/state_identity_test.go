package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// The explanation must name every setting the identity covers, or an
// operator compares the wrong ones.
func TestStateIdentitySettingsNameTheWholeIdentity(t *testing.T) {
	value, err := config.LoadSGWC("../../configs/gateway-lab/sgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	value.PGWRoutes = []config.SGWCPGWRoute{{APN: "ims", Address: "10.200.20.3:2123"}}
	value.RequireExplicitPGWRoute = true
	raw, err := sgwcStateIdentity(value)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for key := range fields {
		switch key {
		case "schema", "component":
			continue
		case "subscriber_secret":
			key = "subscriber_salt"
		}
		if !strings.Contains(sgwcIdentitySettings, key) {
			t.Errorf("the state identity covers %s, but the explanation does not name it", key)
		}
	}
}

// On 2 Dec 2026 the canary SGW-C refused its state as "corrupt" after an MME
// was added to allowed_mme, although --check-config had passed.
func TestCheckStateBeforeARestart(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	running, err := config.LoadSGWC("../../configs/gateway-lab/sgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	running.StateFile = filepath.Join(dir, "sgw-c.wal")
	if report, err := checkState(running); err != nil || !strings.Contains(report, "no state") {
		t.Fatalf("before the first start: %q, %v", report, err)
	}
	identity, err := sgwcStateIdentity(running)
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
	// The SGW-C still holds its journal: the check runs beside it.
	if report, err := checkState(running); err != nil || !strings.Contains(report, "journal header") || !strings.Contains(report, "matches") {
		t.Fatalf("unchanged configuration: %q, %v", report, err)
	}
	candidate := running
	candidate.AllowedMME = append(slices.Clone(running.AllowedMME), "10.200.10.3")
	_, err = checkState(candidate)
	if !errors.Is(err, controlstate.ErrIdentityMismatch) || errors.Is(err, controlstate.ErrCorrupt) {
		t.Fatalf("another MME allowed: %v, want ErrIdentityMismatch", err)
	}
	for _, want := range []string{"replay verifies the journal records", running.StateFile, "allowed_mme", "deploy/release/state-identity.txt"} {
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
	if err := explainStateIdentity(controlstate.ErrCorrupt); err != controlstate.ErrCorrupt {
		t.Fatalf("explained a corrupt journal as a configuration change: %v", err)
	}
}

// deploy/release/state-identity.txt: an MME joins a drained SGW-C through the
// stopped export, which keeps the advertised restart counter and the peers'
// restart counters, so no peer sees a restart.
func TestAddAnMMEToADrainedSGWC(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0o700))
	running, err := config.LoadSGWC("../../configs/gateway-lab/sgw-c.yaml")
	must(err)
	running.StateFile = filepath.Join(dir, "state", "sgw-c.wal")
	must(os.Mkdir(filepath.Dir(running.StateFile), 0o700))
	candidate := running
	candidate.AllowedMME = append(slices.Clone(running.AllowedMME), "10.200.10.3")
	candidate.StateFile = filepath.Join(dir, "state-with-mme", "sgw-c.wal")
	limit := running.StateWALMaxBytes

	id, err := sgwcStateIdentity(running)
	must(err)
	wal, _, err := session.OpenWAL(running.StateFile, limit, id, 1)
	must(err)
	must(wal.Start())
	store := session.NewStoreWithPersister(10, wal)
	pdn, err := store.Create(session.Session{SubscriberKey: "subscriber-hash", APN: "internet", State: session.StateActive,
		MMEControl: session.FTEID{TEID: 4, IP: netip.MustParseAddr(running.AllowedMME[0])}, S11Control: session.FTEID{TEID: 5, IP: netip.MustParseAddr(running.S11Advertise)},
		S5Control: session.FTEID{TEID: 10, IP: netip.MustParseAddr(running.S5Advertise)}, PGWControl: session.FTEID{TEID: 11, IP: netip.MustParseAddr("10.200.20.2")},
		PFCPControlSEID: 23, PFCPUserSEID: 24, Bearers: map[uint8]session.Bearer{5: {EBI: 5, QCI: 9, Default: true}}})
	must(err)
	_, err = controlstate.ResolveAdvertisedRecovery(running.StateFile+".recovery", true, 41)
	must(err)
	peers, err := recoverystate.Open(running.StateFile+".peers", 1<<20, sgwPeerIdentity(id))
	must(err)
	must(peers.Start())
	must(peers.Commit("s11|"+running.AllowedMME[0]+":2123", 215))
	must(peers.Close())
	usage, err := usagereport.OpenLedger(usagereport.LedgerConfig{Path: running.StateFile + ".usage", Identity: controlstate.RoleIdentity(id, "sgwc-pfcp-usage-v1"), MaxBytes: limit})
	must(err)
	must(usage.Close())

	// Restarting in place with the new MME would be refused.
	inPlace := candidate
	inPlace.StateFile = running.StateFile
	if _, err := checkState(inPlace); !errors.Is(err, controlstate.ErrIdentityMismatch) {
		t.Fatalf("in-place restart with another MME: %v, want ErrIdentityMismatch", err)
	}
	must(wal.Close())
	if err := exportSGWControl(running, candidate, filepath.Dir(candidate.StateFile)); err == nil {
		t.Fatal("moved the state of an SGW-C that still has a PDN")
	}
	wal, live, err := session.OpenWAL(running.StateFile, limit, id, 1)
	must(err)
	must(wal.Start())
	store = session.NewStoreWithPersister(10, wal)
	must(store.Restore(live))
	must(store.Delete(pdn.ID, pdn.Revision))
	must(wal.Close())

	// A drained WAL alone cannot establish that every optional journal can
	// move to the new identity. The exporter must leave both sides intact.
	for _, suffix := range []string{".cdr", ".identities", ".usage.secondary"} {
		t.Run("unsupported"+suffix, func(t *testing.T) {
			source := running.StateFile + suffix
			const sentinel = "existing sidecar"
			if err := os.WriteFile(source, []byte(sentinel), 0o600); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(source)
			dest := filepath.Dir(candidate.StateFile)
			if err := exportSGWControl(running, candidate, dest); err == nil || !strings.Contains(err.Error(), "unrecognized gateway sidecar") {
				t.Fatalf("export with %s: %v", suffix, err)
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Fatalf("destination after refusal: %v", err)
			}
			if got, err := os.ReadFile(source); err != nil || string(got) != sentinel {
				t.Fatalf("source sidecar changed: %v", err)
			}
		})
	}

	must(exportSGWControl(running, candidate, filepath.Dir(candidate.StateFile)))
	if report, err := checkState(candidate); err != nil || !strings.Contains(report, "matches") {
		t.Fatalf("moved state: %q, %v", report, err)
	}
	if report, err := checkState(running); err != nil || !strings.Contains(report, "matches") {
		t.Fatalf("the original state must stay for a rollback: %q, %v", report, err)
	}
	candidateID, err := sgwcStateIdentity(candidate)
	must(err)
	moved, remaining, err := session.OpenWAL(candidate.StateFile, limit, candidateID, 1)
	must(err)
	must(moved.Close())
	if len(remaining) != 0 {
		t.Fatalf("moved state has %d PDNs", len(remaining))
	}
	advertised, err := os.ReadFile(candidate.StateFile + ".recovery")
	must(err)
	if string(advertised) != "41\n" {
		t.Fatalf("advertised restart counter %q, want 41: peers would see a restart", advertised)
	}
	peers, err = recoverystate.Open(candidate.StateFile+".peers", 1<<20, sgwPeerIdentity(candidateID))
	must(err)
	epochs := peers.Snapshot()
	must(peers.Close())
	if epochs["s11|"+running.AllowedMME[0]+":2123"] != 215 {
		t.Fatalf("lost the MME's restart counter: %v", epochs)
	}
}
