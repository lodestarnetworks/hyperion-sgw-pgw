package cdr

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
)

// A crash after preparing a TS 32.298 record must retain the exact BER and
// local sequence for redelivery. The recorder journal by itself must not
// expose the opted-in identities, including a location in an older container.
func TestPrivateChargingJournalReplaysExactPreparedCDR(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("cd", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	vaultCfg := identity.Config{Path: filepath.Join(dir, "vault"), KeyFile: key, Identity: []byte("fixture-vault"), MaxBytes: 1 << 20}
	vault, err := identity.Open(vaultCfg)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	cfg := recorderConfig(t, dir, PGWRecord, c)
	cfg.IncludeIMSI, cfg.IncludeMSISDN, cfg.IncludeIMEISV = true, true, true
	cfg.IncludeUserLocation, cfg.LocationChanges, cfg.Vault = true, true, vault
	r, err := OpenRecorder(cfg, &usageControl{}, nil)
	if err != nil {
		t.Fatal(err)
	}

	ids := identity.Identities{IMSI: "001010000000999", MSISDN: "447700900987", IMEISV: "3534490201234567"}
	first := []byte{0x18, 0x00, 0xf1, 0x10, 0x21, 0x32, 0x10}
	second := []byte{0x18, 0x00, 0xf1, 0x10, 0x23, 0x45, 0x67}
	o := opening(77)
	o.UserLocation = first
	r.Open(o, ids)
	r.Usage(o.Key, []usagereport.Report{{URRID: 1, UplinkBytes: 137}})
	c.Add(time.Minute)
	r.LocationChanged(o.Key, second)
	select {
	case change := <-r.changes:
		r.processChange(context.Background(), change)
	default:
		t.Fatal("location change did not queue a container")
	}
	r.Usage(o.Key, []usagereport.Report{{URRID: 1, DownlinkBytes: 321}})
	c.Add(time.Minute)
	pending := r.byKey[o.Key]
	if pending == nil {
		t.Fatal("missing open record")
	}
	r.End(o.Key, CauseNormalRelease)
	// Stop in the crash window before Writer.Append. No Run goroutine is active.
	if err := r.emissionLocked(pending, "", c.Now()); err != nil {
		t.Fatal(err)
	}
	wantBER := bytes.Clone(pending.Emitting.Record)
	want, err := Decode(wantBER)
	if err != nil {
		t.Fatal(err)
	}
	if want.LocalSequence == 0 || want.IMSI != ids.IMSI || want.MSISDN != ids.MSISDN ||
		want.IMEISV != ids.IMEISV || !bytes.Equal(want.UserLocation, second) || len(want.Containers) != 2 ||
		!bytes.Equal(want.Containers[0].UserLocation, first) || want.Containers[0].Uplink != 137 ||
		!bytes.Equal(want.Containers[1].UserLocation, second) || want.Containers[1].Downlink != 321 {
		t.Fatal("prepared BER does not include the intended identifiers, locations, usage and local sequence")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if err := vault.Close(); err != nil {
		t.Fatal(err)
	}

	foundClearContainer, foundClearEmission := false, false
	var frames int
	plain, err := controlstate.OpenReplay(controlstate.Config{
		Path: cfg.JournalPath, Magic: "LSNCDRS1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes,
		ExistingOnly: true, StrictTail: true,
	}, func(_ uint64, raw []byte) error {
		frames++
		// Try the legacy unencrypted JSON form without the vault key. Inspect
		// the decoded BER as well as the container's byte field (JSON base64).
		var legacy journalRecord
		if json.Unmarshal(raw, &legacy) != nil || legacy.Record == nil {
			return nil
		}
		for _, container := range legacy.Record.Containers {
			if bytes.Equal(container.UserLocation, first) || bytes.Equal(container.UserLocation, second) {
				foundClearContainer = true
			}
		}
		if e := legacy.Record.Emitting; e != nil {
			clearCDR, err := Decode(e.Record)
			if err == nil && (clearCDR.IMSI == ids.IMSI || clearCDR.MSISDN == ids.MSISDN ||
				clearCDR.IMEISV == ids.IMEISV || bytes.Equal(clearCDR.UserLocation, second)) {
				foundClearEmission = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Close(); err != nil {
		t.Fatal(err)
	}
	if frames == 0 {
		t.Fatal("did not read any recorder journal frames")
	}
	if foundClearContainer || foundClearEmission {
		t.Errorf("recoverable from journal alone: container location=%t, identifying BER=%t", foundClearContainer, foundClearEmission)
	}

	cfg.Vault, err = identity.Open(vaultCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cfg.Vault.Close()
	restarted, stop := runRecorder(t, cfg, &usageControl{}, nil)
	waitFor(t, func() bool { return restarted.Stats().Records == 1 })
	stop()
	names, err := filepath.Glob(filepath.Join(cfg.File.Directory, cfg.File.NodeID+"_-_*"))
	if err != nil {
		t.Fatal(err)
	}
	var delivered [][]byte
	for _, name := range names {
		if strings.HasSuffix(name, ".open") {
			continue
		}
		f, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		delivered = append(delivered, f.Records...)
	}
	if len(delivered) != 1 || !bytes.Equal(delivered[0], wantBER) {
		t.Fatal("replayed CDR differs from the exact prepared bytes or sequence")
	}
}
