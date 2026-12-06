package cdr

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
)

type usageControl struct {
	mu       sync.Mutex
	recorder *Recorder
	pending  uint64
	queries  int
}

func (u *usageControl) QueryUsage(_ context.Context, key uint64) error {
	u.mu.Lock()
	recorder, pending := u.recorder, u.pending
	u.pending = 0
	u.queries++
	u.mu.Unlock()
	if pending != 0 {
		recorder.Usage(key, []usagereport.Report{{URRID: 1, UplinkBytes: pending, DownlinkBytes: pending}})
	}
	return nil
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func recorderConfig(t *testing.T, dir string, kind Kind, c *clock) RecorderConfig {
	t.Helper()
	files := filepath.Join(dir, "cdr")
	if err := os.MkdirAll(files, 0o700); err != nil {
		t.Fatal(err)
	}
	return RecorderConfig{Kind: kind, File: FileConfig{Directory: files, NodeID: "pgwc1", Node: netip.MustParseAddr("10.0.0.2")},
		JournalPath: filepath.Join(dir, "pgw-c.cdr"), JournalIdentity: []byte("pgw-c-cdr-test"), JournalMaxBytes: 1 << 20, Now: c.Now}
}

func opening(key uint64) Opening {
	return Opening{Key: key, Gateway: netip.MustParseAddr("10.0.0.2"), ChargingID: uint32(key), ServingNodes: []netip.Addr{netip.MustParseAddr("10.0.0.1")},
		APN: "internet", PDNType: 1, IPv4: netip.MustParseAddr("10.45.0.2"), SubscriberKey: "salted-key", RAT: 6,
		QoS: QoS{QCI: 9, ARP: 8, APNAMBRUplinkBPS: 1_000_000, APNAMBRDownlinkBPS: 2_000_000}, UserLocation: []byte{0x18, 1}}
}

func readAll(t *testing.T, dir string) []Record {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(dir, "cdr", "pgwc1_-_*"))
	var out []Record
	for _, name := range names {
		if strings.HasSuffix(name, ".open") {
			continue
		}
		f, err := Read(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range f.Records {
			r, err := Decode(raw)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, r)
		}
	}
	return out
}

func runRecorder(t *testing.T, cfg RecorderConfig, control *usageControl, live []LiveKey) (*Recorder, func()) {
	t.Helper()
	r, err := OpenRecorder(cfg, control, live)
	if err != nil {
		t.Fatal(err)
	}
	control.mu.Lock()
	control.recorder = r
	control.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	return r, func() { cancel(); <-done; r.Close() }
}

func waitFor(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TS 32.251 clause 5.1.2.2.1: the PGW-CDR lists the volume per container,
// closed at a QoS change (after taking the usage up to it) and at record
// closure; online-charging URRs are not added twice.
func TestRecordContainersAndClosure(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
	control := &usageControl{}
	r, stop := runRecorder(t, recorderConfig(t, dir, PGWRecord, c), control, nil)
	defer stop()
	r.Open(opening(1), identity.Identities{IMSI: "001010123456789"})
	r.Usage(1, []usagereport.Report{{URRID: 1, UplinkBytes: 100, DownlinkBytes: 200}, {URRID: charging.QuotaURRBase, UplinkBytes: 100, DownlinkBytes: 200}})
	control.mu.Lock()
	control.pending = 50
	control.mu.Unlock()
	c.Add(time.Minute)
	r.QoSChanged(1, QoS{QCI: 9, ARP: 8, APNAMBRUplinkBPS: 5_000_000, APNAMBRDownlinkBPS: 9_000_000})
	waitFor(t, func() bool { control.mu.Lock(); defer control.mu.Unlock(); return control.queries == 1 })
	waitFor(t, func() bool { return r.Stats().Containers == 1 })
	r.Usage(1, []usagereport.Report{{URRID: 1, UplinkBytes: 7, DownlinkBytes: 3}})
	c.Add(time.Minute)
	r.End(1, CauseNormalRelease)
	waitFor(t, func() bool { return r.Stats().Records == 1 })
	stop()
	records := readAll(t, dir)
	if len(records) != 1 {
		t.Fatalf("records %+v", records)
	}
	got := records[0]
	if got.Kind != PGWRecord || got.ChargingID != 1 || got.CauseForClosing != CauseNormalRelease || got.Duration != 2*time.Minute ||
		got.RecordSequence != 0 || got.LocalSequence != 1 || got.IMSI != "" || got.SubscriberKey != "salted-key" || len(got.Containers) != 2 {
		t.Fatalf("record %+v", got)
	}
	first, second := got.Containers[0], got.Containers[1]
	if first.Condition != ChangeQoS || first.Uplink != 150 || first.Downlink != 250 || first.QoS.APNAMBRUplinkBPS != 1_000_000 ||
		second.Condition != ChangeRecordClosure || second.Uplink != 7 || second.Downlink != 3 || second.QoS.APNAMBRUplinkBPS != 5_000_000 {
		t.Fatalf("containers %+v %+v", first, second)
	}
	if got.UserLocation != nil || first.UserLocation != nil {
		t.Fatal("a record carries the location without the switch")
	}
}

// TS 32.251 clause 5.1.2.2.4: volume limits produce partial records with
// increasing record sequence numbers; tariff times close containers.
func TestPartialRecordsAndTariffTime(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 12, 2, 7, 59, 0, 0, time.UTC)}
	cfg := recorderConfig(t, dir, PGWRecord, c)
	cfg.VolumeLimit, cfg.TariffTimes = 1000, []int{8 * 60}
	control := &usageControl{}
	r, stop := runRecorder(t, cfg, control, nil)
	defer stop()
	r.Open(opening(2), identity.Identities{})
	r.Usage(2, []usagereport.Report{{URRID: 1, UplinkBytes: 100}})
	c.Add(2 * time.Minute) // past 08:00 UTC
	r.tick()
	r.Usage(2, []usagereport.Report{{URRID: 1, UplinkBytes: 950}})
	waitFor(t, func() bool { return r.Stats().Partials == 1 })
	r.Usage(2, []usagereport.Report{{URRID: 1, DownlinkBytes: 5}})
	r.End(2, CauseNormalRelease)
	waitFor(t, func() bool { return r.Stats().Records == 2 })
	stop()
	records := readAll(t, dir)
	if len(records) != 2 {
		t.Fatalf("records %d", len(records))
	}
	partial, final := records[0], records[1]
	if partial.LocalSequence > final.LocalSequence {
		partial, final = final, partial
	}
	if partial.CauseForClosing != CauseVolumeLimit || partial.RecordSequence != 1 || len(partial.Containers) != 2 ||
		partial.Containers[0].Condition != ChangeTariffTime || partial.Containers[0].Uplink != 100 || partial.Containers[1].Uplink != 950 {
		t.Fatalf("partial %+v", partial)
	}
	if final.CauseForClosing != CauseNormalRelease || final.RecordSequence != 2 || len(final.Containers) != 1 || final.Containers[0].Downlink != 5 {
		t.Fatalf("final %+v", final)
	}
}

// Identities enabled by the operator come from the sealed vault, never the
// recorder journal, and leave the vault with the final record. A record
// whose PDN did not survive a restart is closed abnormally.
func TestIdentitiesAndRestart(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, []byte(strings.Repeat("cd", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := identity.Open(identity.Config{Path: filepath.Join(dir, "identities"), KeyFile: key, Identity: []byte("test"), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	c := &clock{now: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)}
	cfg := recorderConfig(t, dir, SGWRecord, c)
	cfg.IncludeIMSI, cfg.IncludeMSISDN, cfg.IncludeUserLocation, cfg.Vault = true, true, true, vault
	r, stop := runRecorder(t, cfg, &usageControl{}, nil)
	r.Open(opening(3), identity.Identities{IMSI: "001010123456789", MSISDN: "447700900123", IMEISV: "3534490201234567"})
	r.Usage(3, []usagereport.Report{{URRID: 1, UplinkBytes: 10}})
	stop()
	raw, err := os.ReadFile(filepath.Join(dir, "pgw-c.cdr"))
	if err != nil || bytes.Contains(raw, []byte("001010123456789")) || bytes.Contains(raw, []byte("447700900123")) {
		t.Fatalf("recorder journal holds an identity: %v", err)
	}
	if vault.Len() != 1 {
		t.Fatalf("vault %d", vault.Len())
	}
	restarted, stopRestarted := runRecorder(t, cfg, &usageControl{}, nil)
	waitFor(t, func() bool { return restarted.Stats().Records == 1 })
	stopRestarted()
	records := readAll(t, dir)
	if len(records) != 1 {
		t.Fatalf("records %d", len(records))
	}
	got := records[0]
	if got.Kind != SGWRecord || got.CauseForClosing != CauseAbnormalRelease || got.IMSI != "001010123456789" || got.MSISDN != "447700900123" ||
		got.IMEISV != "" || got.SubscriberKey != "" || !got.ServingNodeIsMME || got.Containers[0].Uplink != 10 {
		t.Fatalf("record after restart %+v", got)
	}
	if vault.Len() != 0 {
		t.Fatal("identities kept after the final record")
	}
	if _, err := OpenRecorder(RecorderConfig{Kind: PGWRecord, IncludeIMSI: true}, &usageControl{}, nil); err == nil {
		t.Fatal("identity fields without a vault")
	}
}

// The SGW-C keeps no charging ID: a live PDN named by its key alone keeps
// its record open across a restart, and a bearer QoS change closes a
// container without losing the APN-AMBR.
func TestSGWRecordSurvivesRestartByKey(t *testing.T) {
	dir := t.TempDir()
	c := &clock{now: time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)}
	cfg := recorderConfig(t, dir, SGWRecord, c)
	control := &usageControl{}
	r, stop := runRecorder(t, cfg, control, nil)
	r.Open(opening(4), identity.Identities{})
	r.Usage(4, []usagereport.Report{{URRID: 1, UplinkBytes: 30}})
	stop()
	restarted, stopRestarted := runRecorder(t, cfg, control, []LiveKey{{Key: 4}})
	defer stopRestarted()
	if got := restarted.Stats(); got.Open != 1 || got.Records != 0 {
		t.Fatalf("after restart %+v", got)
	}
	restarted.BearerQoSChanged(4, 9, 8)
	restarted.BearerQoSChanged(4, 7, 8)
	waitFor(t, func() bool { return restarted.Stats().Containers == 1 })
	restarted.Usage(4, []usagereport.Report{{URRID: 1, DownlinkBytes: 5}})
	restarted.End(4, CauseNormalRelease)
	waitFor(t, func() bool { return restarted.Stats().Records == 1 })
	stopRestarted()
	records := readAll(t, dir)
	if len(records) != 1 || records[0].CauseForClosing != CauseNormalRelease || len(records[0].Containers) != 2 {
		t.Fatalf("records %+v", records)
	}
	first, second := records[0].Containers[0], records[0].Containers[1]
	if first.Condition != ChangeQoS || first.Uplink != 30 || first.QoS.QCI != 9 ||
		second.QoS.QCI != 7 || second.QoS.APNAMBRUplinkBPS != 1_000_000 || second.Downlink != 5 {
		t.Fatalf("containers %+v %+v", first, second)
	}
}
