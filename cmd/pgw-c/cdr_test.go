package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func TestChargingRecordsMetrics(t *testing.T) {
	dir := t.TempDir()
	files := filepath.Join(dir, "cdr")
	if err := os.Mkdir(files, 0o700); err != nil {
		t.Fatal(err)
	}
	value := config.PGWC{S5Advertise: "10.0.0.2", StateFile: filepath.Join(dir, "pgw-c.wal"), StateWALMaxBytes: 1 << 20,
		CDR: &config.CDR{Directory: files, NodeID: "pgwc1"}}
	records, err := openChargingRecords(value, []byte("pgw-c-test"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer records.recorder.Close()
	got := (runtimeConfig{records: records}).withRecords(pgwapi.Snapshot{Restoration: &telemetry.PGWC{}}, "internet")
	if got.Restoration.CDR == nil || len(got.Metrics) != 7 {
		t.Fatalf("CDR telemetry %+v, %d metrics", got.Restoration.CDR, len(got.Metrics))
	}
	value.CDR.IncludeIMSI = true
	if _, err := openChargingRecords(value, []byte("pgw-c-test"), nil, nil); err == nil {
		t.Fatal("identity fields without the vault")
	}
}
