package usagereport

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestControlTransportRollbackProtectsUsage(t *testing.T) {
	d := t.TempDir()
	cfg := LedgerConfig{Path: filepath.Join(d, "source"), Identity: []byte("v6"), MaxBytes: 1 << 20}
	to := filepath.Join(d, "previous")
	target := []byte("v4")
	l, err := OpenLedger(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = l.Accept(time.Now(), []Report{testReport(0)}); err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ExportDrainedLedger(cfg.Path, to, cfg.MaxBytes, cfg.Identity, target); err == nil {
		t.Fatal("outstanding usage owner admitted")
	}
	if _, err = os.Stat(to); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unresolved usage published")
	}
	l, err = OpenLedger(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.RemoveSession(testReport(0).CPSEID); err != nil {
		t.Fatal(err)
	}
	if err = l.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ExportDrainedLedger(cfg.Path, to, cfg.MaxBytes, cfg.Identity, target); err != nil {
		t.Fatal(err)
	}
	l, err = OpenLedger(LedgerConfig{Path: to, Identity: target, MaxBytes: cfg.MaxBytes})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	stats := l.Stats()
	if stats.ReportsAccepted != 1 || stats.ActiveCheckpoints != 0 || stats.UplinkBytes != 1000 || stats.DownlinkBytes != 2000 {
		t.Fatal("changed accounting totals")
	}
}
