package pfcpclient_test

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// SGW-CDRs need each bearer's usage at a chosen moment and at the end of a
// session: Query URR (TS 29.244 clause 7.5.4.10) and the Session Deletion
// Response's final reports (clause 7.5.7.2), both continuing the report
// sequence and both reaching OnUsage once.
func TestSGWUQueriedAndFinalUsageReachCharging(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := netip.MustParseAddr("127.131.7.1")
	user := netip.MustParseAddr("127.131.7.2")
	store := rules.NewStore()
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.AddrPortFrom(user, 0), Advertise: user,
		AccessUserIP: netip.MustParseAddr("127.10.0.1"), CoreUserIP: netip.MustParseAddr("127.20.0.1"),
		AllowedCP: []netip.Addr{control}, StartedAt: time.Unix(1_700_000_000, 0), Transport: testTransportConfig(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	var usageMu sync.Mutex
	var measured []usagereport.Measurement
	if err := server.SetUsageSources(func() []usagereport.Measurement { return nil }, func(upSEID uint64) []usagereport.Measurement {
		usageMu.Lock()
		defer usageMu.Unlock()
		return append([]usagereport.Measurement(nil), measured...)
	}); err != nil {
		t.Fatal(err)
	}
	serve(t, ctx, server.Serve)

	var deliveredMu sync.Mutex
	var delivered []usagereport.Report
	queryEntered, resumeQuery := make(chan struct{}), make(chan struct{})
	var resumeOnce sync.Once
	resume := func() { resumeOnce.Do(func() { close(resumeQuery) }) }
	defer resume()
	client, err := pfcpclient.New(pfcpclient.Config{
		Listen: netip.AddrPortFrom(control, 0), Advertise: control, Remote: server.LocalAddr(),
		StartedAt: time.Unix(1_700_000_100, 0), Transport: testTransportConfig(),
		OnUsage: func(cpSEID uint64, reports []usagereport.Report) {
			if len(reports) > 0 && reports[0].Trigger == pfcp.UsageReportTriggerImmediate {
				close(queryEntered)
				<-resumeQuery
			}
			deliveredMu.Lock()
			defer deliveredMu.Unlock()
			for _, report := range reports {
				if report.CPSEID != cpSEID {
					t.Errorf("report for CP-SEID %d delivered as %d", report.CPSEID, cpSEID)
				}
			}
			delivered = append(delivered, reports...)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serve(t, ctx, client.Serve)

	operation, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatal(err)
	}
	current, err := client.Establish(operation, pfcpclient.Establishment{
		CPSEID:      0x2001,
		AccessLocal: pfcpclient.Tunnel{TEID: 0x1101, IP: netip.MustParseAddr("127.10.0.1")},
		CoreLocal:   pfcpclient.Tunnel{TEID: 0x1201, IP: netip.MustParseAddr("127.20.0.1")},
		CoreRemote:  pfcpclient.Tunnel{TEID: 0x2201, IP: netip.MustParseAddr("127.20.0.2")},
		QCI:         9, ARP: 8, UplinkBitrate: 10_000_000, DownlinkBitrate: 20_000_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	urr := pfcpclient.DefaultRuleIDs.URR
	usageMu.Lock()
	measured = []usagereport.Measurement{{UPSEID: current.UPSEID, URRID: urr, UplinkPackets: 4, UplinkBytes: 4000, DownlinkBytes: 9000}}
	usageMu.Unlock()
	// A stale stored tuple can name a live UP-SEID belonging to a different
	// CP-SEID. Even a rejected response would already consume that peer's
	// immediate usage, so reject the stale query before sending it.
	stale := current
	stale.CPSEID++
	if _, err := client.QueryUsage(operation, stale); err == nil || server.Counters().UsageReportsImmediate != 0 {
		t.Fatalf("stale query reached the SGW-U: %v, %d immediate reports", err, server.Counters().UsageReportsImmediate)
	}
	// A delayed CDR callback from Query URR must finish before a concurrent
	// Session Deletion delivers its final delta and retires the ledger.
	queryDone := make(chan error, 1)
	go func() {
		queried, err := client.QueryUsage(operation, current)
		if err == nil && (len(queried) != 1 || queried[0].Trigger != pfcp.UsageReportTriggerImmediate || queried[0].UplinkBytes != 4000) {
			err = fmt.Errorf("unexpected query reports: %+v", queried)
		}
		queryDone <- err
	}()
	select {
	case <-queryEntered:
	case err := <-queryDone:
		t.Fatalf("query finished without delivering usage: %v", err)
	case <-operation.Done():
		t.Fatal(operation.Err())
	}
	usageMu.Lock()
	measured[0].UplinkBytes, measured[0].DownlinkBytes = 4500, 9100
	usageMu.Unlock()
	deleteDone := make(chan error, 1)
	go func() { deleteDone <- client.Delete(operation, current) }()
	select {
	case err := <-deleteDone:
		t.Fatalf("deletion finished before the interim usage was recorded: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	resume()
	if err := <-queryDone; err != nil {
		t.Fatal(err)
	}
	if err := <-deleteDone; err != nil {
		t.Fatal(err)
	}
	deliveredMu.Lock()
	defer deliveredMu.Unlock()
	if len(delivered) != 2 || delivered[0].Sequence != 0 || delivered[1].Sequence != 1 ||
		delivered[1].Trigger != pfcp.UsageReportTriggerTermination || delivered[1].UplinkBytes != 500 || delivered[1].DownlinkBytes != 100 {
		t.Fatalf("delivered %+v", delivered)
	}
	if stats := client.UsageLedgerStats(); stats.ActiveCheckpoints != 0 || stats.ReportsAccepted != 2 || client.ImmediateUsageFailures() != 0 {
		t.Fatalf("ledger %+v failures %d", stats, client.ImmediateUsageFailures())
	}
}
