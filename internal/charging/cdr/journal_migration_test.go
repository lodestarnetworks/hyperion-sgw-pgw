package cdr

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

// A v1 outbox must survive upgrade byte-for-byte, including its assigned
// TS 32.298 sequence. Old location-only deployments did not have a vault.
func TestPrivateLegacyOutboxMigration(t *testing.T) {
	dir := t.TempDir()
	cfg := recorderConfig(t, dir, PGWRecord, &clock{now: opened})
	jcfg := controlstate.Config{Path: cfg.JournalPath, Magic: "LSNCDRS1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes}
	old, _, err := controlstate.Open(jcfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.Start(); err != nil {
		t.Fatal(err)
	}
	out := pgwRecord()
	out.Containers[0].UserLocation = []byte{0x18, 0x05, 0x42}
	pending, err := out.Encode()
	if err != nil {
		t.Fatal(err)
	}
	record := openRecord{ID: "synthetic", Key: 7, Closing: &closing{At: opened}, Emitting: &emission{Final: true, Record: pending}}
	for _, entry := range []journalRecord{
		{Version: 1, Op: "meta", Meta: &meta{LocalSequence: out.LocalSequence, FileSequence: 7}},
		{Version: 1, Op: "put", Record: &record},
	} {
		raw, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		if err := old.Append(raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(cfg.JournalPath)
	if err != nil {
		t.Fatal(err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(pending))
	if !bytes.Contains(before, encoded) {
		t.Fatal("legacy fixture lacks raw encoded outbox")
	}
	if r, err := OpenRecorder(cfg, &usageControl{}, nil); err == nil {
		r.Close()
		t.Fatal("private v1 data reopened without a key")
	} else if !strings.Contains(err.Error(), "charging_identity_key_file") {
		t.Fatalf("missing key error: %v", err)
	}
	after, err := os.ReadFile(cfg.JournalPath)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("missing key modified the ledger", err)
	}
	keyFile := filepath.Join(dir, "test-key")
	if err := os.WriteFile(keyFile, bytes.Repeat([]byte{0x99}, 32), 0600); err != nil {
		t.Fatal(err)
	}
	vault, err := identity.Open(identity.Config{Path: filepath.Join(dir, "vault"), KeyFile: keyFile, Identity: []byte("fixture")})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	cfg.Vault = vault
	r, err := OpenRecorder(cfg, &usageControl{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err = os.ReadFile(cfg.JournalPath)
	if err != nil || bytes.Contains(after, encoded) {
		t.Fatal("clear v1 outbox still reachable in migrated file", err)
	}
	if !bytes.Equal(r.records[record.ID].Emitting.Record, pending) {
		t.Fatal("pending CDR changed during conversion")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.Vault = nil
	if r, err := OpenRecorder(cfg, &usageControl{}, nil); err == nil {
		r.Close()
		t.Fatal("sealed outbox reopened without its key")
	}
	cfg.Vault = vault
	r, err = OpenRecorder(cfg, &usageControl{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.flush()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(cfg.File.Directory, cfg.File.NodeID+"_-_*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("CDR file count %d, error %v", len(files), err)
	}
	file, err := Read(files[0])
	if err != nil || len(file.Records) != 1 || !bytes.Equal(file.Records[0], pending) {
		t.Fatal("closed file did not retain the original pending BER", err)
	}
	// Simulate a v1-only reader on the drained, closed ledger.
	var recovered meta
	previous, err := controlstate.OpenReplay(jcfg, func(_ uint64, raw []byte) error {
		entry, err := decodeJournal(raw)
		if err == nil && entry.Meta != nil {
			recovered = *entry.Meta
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	defer previous.Close()
	if recovered.LocalSequence != out.LocalSequence || recovered.FileSequence < 7 {
		t.Fatalf("rollback lost sequence metadata: %+v", recovered)
	}
}

func TestCDRLocationOnlyKeyRequirement(t *testing.T) {
	cfg := recorderConfig(t, t.TempDir(), SGWRecord, &clock{now: opened})
	cfg.IncludeUserLocation = true
	if r, err := OpenRecorder(cfg, &usageControl{}, nil); err == nil {
		r.Close()
		t.Fatal("enabled private location recording without its storage key")
	}
}

func TestPendingCDRWaitsForJournalBeforeDelivery(t *testing.T) {
	cfg := recorderConfig(t, t.TempDir(), PGWRecord, &clock{now: opened})
	r, err := OpenRecorder(cfg, &usageControl{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.Open(opening(22), identity.Identities{})
	record := r.byKey[22]
	r.End(22, CauseNormalRelease)
	if err := r.journal.Close(); err != nil {
		t.Fatal(err)
	}
	r.flush()
	if record.Emitting == nil || r.Stats().Records != 0 {
		t.Fatal("failed journal append must hold the prepared CDR")
	}
	expected := bytes.Clone(record.Emitting.Record)
	r.journal, _, err = controlstate.Open(controlstate.Config{
		Path: cfg.JournalPath, Magic: "LSNCDRS1", Identity: cfg.JournalIdentity, MaxBytes: cfg.JournalMaxBytes,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.journal.Start(); err != nil {
		t.Fatal(err)
	}
	r.flush()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(cfg.File.Directory, cfg.File.NodeID+"_-_*"))
	if err != nil || len(files) != 1 {
		t.Fatalf("retried file count %d, error %v", len(files), err)
	}
	file, err := Read(files[0])
	if err != nil || len(file.Records) != 1 || !bytes.Equal(file.Records[0], expected) {
		t.Fatal("redelivery changed the prepared CDR", err)
	}
}
