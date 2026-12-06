package pfcpclient_test

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestPGWUUsageReportDeliveredAndDurablyReconciled(t *testing.T) {
	const enterpriseID uint16 = 65000
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 100 * time.Millisecond
	transport.MaxRetransmits = 1
	pgwcAddress := netip.MustParseAddr("127.126.0.1")
	pgwuAddress := netip.MustParseAddr("127.126.0.2")
	store := rules.NewStoreWithLimit(100)
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.AddrPortFrom(pgwuAddress, 0), Advertise: pgwuAddress,
		UserIP: netip.MustParseAddr("10.200.0.21"), AllowedCP: []netip.Addr{pgwcAddress},
		StartedAt: time.Unix(1_700_001_000, 0), EnterpriseID: enterpriseID, Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var usageMu sync.RWMutex
	var usage []usagereport.Measurement
	if err := server.SetUsageSource(func() []usagereport.Measurement {
		usageMu.RLock()
		defer usageMu.RUnlock()
		return append([]usagereport.Measurement(nil), usage...)
	}); err != nil {
		t.Fatalf("set usage source: %v", err)
	}
	go func() {
		if err := server.Serve(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("serve PGW-U: %v", err)
		}
	}()

	client, err := pfcpclient.New(pfcpclient.Config{
		Listen: netip.AddrPortFrom(pgwcAddress, 0), Advertise: pgwcAddress,
		Remote: server.LocalAddr(), StartedAt: time.Unix(1_700_001_100, 0),
		EnterpriseID: enterpriseID, Transport: transport,
		UsageLedger: usagereport.LedgerConfig{
			Path: filepath.Join(t.TempDir(), "pgwc-usage.wal"), Identity: []byte("pgwc-usage-e2e-v1"), MaxBytes: 1 << 20,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() {
		if err := client.Serve(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("serve PGW-C: %v", err)
		}
	}()

	operation, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatalf("associate: %v", err)
	}
	current, err := client.Establish(operation, pfcpclient.Establishment{
		CPSEID: 0x1001, UEIPv4: netip.MustParseAddr("10.90.0.2"),
		Local:         pfcpclient.Tunnel{TEID: 0x2101, IP: netip.MustParseAddr("10.200.0.21")},
		Remote:        pfcpclient.Tunnel{TEID: 0x3101, IP: netip.MustParseAddr("10.200.0.11")},
		UplinkBitrate: 100_000_000, DownlinkBitrate: 200_000_000, QCI: 9, ARP: 8,
	})
	if err != nil {
		t.Fatalf("establish: %v", err)
	}
	if current.UPSEID == 0 || current.DefaultRules.URR == 0 || store.Count() != 1 {
		t.Fatalf("invalid established PFCP session: %#v", current)
	}

	measurementAt := time.Now().UTC()
	usageMu.Lock()
	usage = []usagereport.Measurement{{
		UPSEID: current.UPSEID, URRID: current.DefaultRules.URR,
		UplinkPackets: 31, DownlinkPackets: 29,
		UplinkBytes: 31_000, DownlinkBytes: 29_000,
		ThresholdEvents: 1, FirstPacket: measurementAt.Add(-2 * time.Second), LastPacket: measurementAt,
	}}
	usageMu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for client.UsageLedgerStats().ReportsAccepted != 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	stats := client.UsageLedgerStats()
	if !stats.Durable || stats.ReportsAccepted != 1 || stats.ActiveCheckpoints != 1 ||
		stats.UplinkPackets != 31 || stats.DownlinkPackets != 29 || stats.UplinkBytes != 31_000 || stats.DownlinkBytes != 29_000 || stats.WALRecords == 0 {
		t.Fatalf("unexpected PGW-C usage ledger: %#v", stats)
	}
	deliveryDeadline := time.Now().Add(3 * time.Second)
	counters := server.Counters()
	for (counters.UsageReportsSent != 1 || counters.UsageReportsPending != 0) && time.Now().Before(deliveryDeadline) {
		time.Sleep(10 * time.Millisecond)
		counters = server.Counters()
	}
	if counters.UsageReportsGenerated != 1 || counters.UsageReportsSent != 1 || counters.UsageReportsPending != 0 {
		t.Fatalf("unexpected PGW-U report counters: %#v", counters)
	}

	if err := client.Delete(operation, current); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if store.Count() != 0 || client.UsageLedgerStats().ActiveCheckpoints != 0 || client.UsageLedgerRemoveFailures() != 0 {
		t.Fatalf("session deletion leaked state: store=%d ledger=%#v remove_failures=%d", store.Count(), client.UsageLedgerStats(), client.UsageLedgerRemoveFailures())
	}
}

// Charging needs the usage at a chosen moment and at the end of a session:
// Query URR (TS 29.244 clause 7.5.4.10) and the Session Deletion Response's
// final reports (clause 7.5.7.2), both continuing the report sequence.
func TestPGWUQueriedAndFinalUsageReachCharging(t *testing.T) {
	const enterpriseID uint16 = 65000
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 100 * time.Millisecond
	transport.MaxRetransmits = 1
	pgwcAddress := netip.MustParseAddr("127.126.1.1")
	pgwuAddress := netip.MustParseAddr("127.126.1.2")
	store := rules.NewStoreWithLimit(100)
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.AddrPortFrom(pgwuAddress, 0), Advertise: pgwuAddress,
		UserIP: netip.MustParseAddr("10.200.1.21"), AllowedCP: []netip.Addr{pgwcAddress},
		StartedAt: time.Unix(1_700_001_000, 0), EnterpriseID: enterpriseID, Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var usageMu sync.RWMutex
	var usage []usagereport.Measurement
	measure := func() []usagereport.Measurement {
		usageMu.RLock()
		defer usageMu.RUnlock()
		return append([]usagereport.Measurement(nil), usage...)
	}
	sessionCalls := 0
	if err := server.SetUsageSources(measure, func(upSEID uint64) []usagereport.Measurement {
		usageMu.Lock()
		sessionCalls++
		usageMu.Unlock()
		var out []usagereport.Measurement
		for _, m := range measure() {
			if m.UPSEID == upSEID {
				out = append(out, m)
			}
		}
		return out
	}); err != nil {
		t.Fatal(err)
	}
	go func() {
		if err := server.Serve(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("serve PGW-U: %v", err)
		}
	}()
	var chargedMu sync.Mutex
	var charged []usagereport.Report
	client, err := pfcpclient.New(pfcpclient.Config{
		Listen: netip.AddrPortFrom(pgwcAddress, 0), Advertise: pgwcAddress,
		Remote: server.LocalAddr(), StartedAt: time.Unix(1_700_001_100, 0),
		EnterpriseID: enterpriseID, Transport: transport,
		OnUsage: func(cpSEID uint64, reports []usagereport.Report) {
			chargedMu.Lock()
			defer chargedMu.Unlock()
			for _, report := range reports {
				if report.CPSEID != cpSEID {
					t.Errorf("report for %d delivered as %d", report.CPSEID, cpSEID)
				}
			}
			charged = append(charged, reports...)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go func() {
		if err := client.Serve(ctx); err != nil && ctx.Err() == nil {
			t.Errorf("serve PGW-C: %v", err)
		}
	}()
	operation, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatalf("associate: %v", err)
	}
	current, err := client.Establish(operation, pfcpclient.Establishment{
		CPSEID: 0x2001, UEIPv4: netip.MustParseAddr("10.91.0.2"),
		Local:  pfcpclient.Tunnel{TEID: 0x2201, IP: netip.MustParseAddr("10.200.1.21")},
		Remote: pfcpclient.Tunnel{TEID: 0x3201, IP: netip.MustParseAddr("10.200.1.11")},
		QCI:    9, ARP: 8,
	})
	if err != nil {
		t.Fatalf("establish: %v", err)
	}
	usageMu.Lock()
	usage = []usagereport.Measurement{{UPSEID: current.UPSEID, URRID: current.DefaultRules.URR,
		UplinkPackets: 4, DownlinkPackets: 6, UplinkBytes: 400, DownlinkBytes: 600}}
	usageMu.Unlock()
	queried, err := client.QueryUsage(operation, current)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	if len(queried) != 1 || queried[0].Sequence != 0 || queried[0].Trigger != pfcp.UsageReportTriggerImmediate ||
		queried[0].UplinkBytes != 400 || queried[0].DownlinkBytes != 600 {
		t.Fatalf("queried = %+v", queried)
	}
	usageMu.Lock()
	usage[0].UplinkBytes, usage[0].DownlinkBytes, usage[0].UplinkPackets = 1400, 650, 5
	usageMu.Unlock()
	if err := client.Delete(operation, current); err != nil {
		t.Fatalf("delete: %v", err)
	}
	chargedMu.Lock()
	defer chargedMu.Unlock()
	if len(charged) != 2 {
		t.Fatalf("charged = %+v", charged)
	}
	final := charged[1]
	if final.Sequence != 1 || final.Trigger != pfcp.UsageReportTriggerTermination || final.UplinkBytes != 1000 || final.DownlinkBytes != 50 || final.UplinkPackets != 1 {
		t.Fatalf("final = %+v", final)
	}
	stats := client.UsageLedgerStats()
	if stats.ReportsAccepted != 2 || stats.UplinkBytes != 1400 || stats.DownlinkBytes != 650 || stats.ActiveCheckpoints != 0 || client.ImmediateUsageFailures() != 0 {
		t.Fatalf("ledger = %+v failures = %d", stats, client.ImmediateUsageFailures())
	}
	if counters := server.Counters(); counters.UsageReportsImmediate != 2 || counters.UsageImmediateFailures != 0 {
		t.Fatalf("PGW-U counters %+v", counters)
	}
	usageMu.RLock()
	defer usageMu.RUnlock()
	if sessionCalls != 2 {
		t.Fatalf("per-session measurements = %d, want 2", sessionCalls)
	}
}
