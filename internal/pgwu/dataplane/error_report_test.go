package dataplane

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	pgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

type reportedTunnel struct {
	upSEID uint64
	remote rules.Tunnel
}

type recordingReporter struct{ reports []reportedTunnel }

func (r *recordingReporter) QueueTunnelError(upSEID uint64, remote rules.Tunnel) {
	r.reports = append(r.reports, reportedTunnel{upSEID: upSEID, remote: remote})
}

func errorIndicationFrom(t *testing.T, teid uint32, address netip.Addr, udpPort uint16) []byte {
	t.Helper()
	wire, err := (gtpu.ErrorIndication{TEID: teid, Address: address, UDPPort: udpPort}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

// An SGW-U's Error Indication for a tunnel this PGW-U forwards to is reported
// instead of being dropped as malformed GTP. One SGW-U cannot report another's
// tunnel, a wrong UDP Port extension is rejected, and repeats from one peer are
// limited like batch 3's other control replies.
func TestPGWUReceivedErrorIndicationIsReported(t *testing.T) {
	sgw := netip.MustParseAddr("10.200.0.10")
	other := netip.MustParseAddr("10.200.0.11")
	store := rules.NewStore()
	if _, err := store.Create(rules.Session{
		CPSEID: 1, UPSEID: 2, UEIPv4: netip.MustParseAddr("10.90.0.2"),
		Local:          rules.Tunnel{TEID: 100, IP: netip.MustParseAddr("10.200.0.20")},
		Remote:         rules.Tunnel{TEID: 200, IP: sgw},
		UplinkGateOpen: true, DownlinkGateOpen: true,
	}); err != nil {
		t.Fatal(err)
	}
	reporter := &recordingReporter{}
	forwarder := &Forwarder{
		tun: &memoryDevice{}, rules: store, policy: newPolicyEngine(0), localPort: GTPUPort,
		allowed: map[netip.Addr]struct{}{sgw: {}, other: {}},
	}
	forwarder.SetErrorReporter(reporter)
	forwarder.handleGTP(netip.AddrPortFrom(other, GTPUPort), errorIndicationFrom(t, 200, sgw, 0))
	forwarder.handleGTP(netip.AddrPortFrom(sgw, GTPUPort), errorIndicationFrom(t, 200, sgw, 40000))
	if len(reporter.reports) != 0 || forwarder.Counters().MalformedGTP != 2 {
		t.Fatalf("spoofed or mismatched Error Indications reported: %+v, malformed=%d", reporter.reports, forwarder.Counters().MalformedGTP)
	}
	forwarder.handleGTP(netip.AddrPortFrom(sgw, GTPUPort), errorIndicationFrom(t, 200, sgw, GTPUPort))
	forwarder.handleGTP(netip.AddrPortFrom(sgw, GTPUPort), errorIndicationFrom(t, 201, sgw, 0)) // rate limited
	want := reportedTunnel{upSEID: 2, remote: rules.Tunnel{TEID: 200, IP: sgw}}
	if len(reporter.reports) != 1 || reporter.reports[0] != want {
		t.Fatalf("reports = %+v, want [%+v]", reporter.reports, want)
	}
	time.Sleep(110 * time.Millisecond)
	forwarder.handleGTP(netip.AddrPortFrom(sgw, GTPUPort), errorIndicationFrom(t, 201, sgw, 0))
	counters := forwarder.Counters()
	if counters.ErrorIndicationsReceived != 3 || counters.ErrorIndicationsUnmatched != 1 || len(reporter.reports) != 1 {
		t.Fatalf("counters = received %d unmatched %d, reports=%d", counters.ErrorIndicationsReceived, counters.ErrorIndicationsUnmatched, len(reporter.reports))
	}
}

// End to end against the real PGW-U PFCP server and PGW-C client: no report
// leaves the PGW-U until the PGW-C has confirmed its replay (batch 3's guard),
// and then the PGW-C accepts and records it.
func TestPGWUErrorIndicationReachesPGWCAfterReplay(t *testing.T) {
	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 100 * time.Millisecond
	transport.MaxRetransmits = 2
	cpAddress := netip.MustParseAddr("127.146.0.1")
	upAddress := netip.MustParseAddr("127.146.0.2")
	userAddress := netip.MustParseAddr("10.200.0.20")
	sgw := netip.MustParseAddr("10.200.0.10")
	store := rules.NewStoreWithLimit(8)
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.AddrPortFrom(upAddress, 0), Advertise: upAddress, UserIP: userAddress,
		AllowedCP: []netip.Addr{cpAddress}, StartedAt: time.Now().UTC(), Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	reports := make(chan pgwclient.ErrorIndicationReport, 4)
	client, err := pgwclient.New(pgwclient.Config{
		Listen: netip.AddrPortFrom(cpAddress, 0), Advertise: cpAddress, Remote: server.LocalAddr(),
		StartedAt: time.Now().UTC(), Transport: transport,
		OnErrorIndication: func(report pgwclient.ErrorIndicationReport) { reports <- report },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{}, 2)
	go func() { _ = server.Serve(ctx); served <- struct{}{} }()
	go func() { _ = client.Serve(ctx); served <- struct{}{} }()
	t.Cleanup(func() { cancel(); _ = client.Close(); _ = server.Close(); <-served; <-served })
	operation, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil && !errors.Is(err, pgwclient.ErrPeerRestarted) {
		t.Fatal(err)
	}
	plan := pgwclient.Establishment{
		CPSEID: 4601, UEIPv4: netip.MustParseAddr("10.90.0.46"),
		Local:         pgwclient.Tunnel{TEID: 4602, IP: userAddress},
		Remote:        pgwclient.Tunnel{TEID: 4603, IP: sgw},
		UplinkBitrate: 1_000_000_000, DownlinkBitrate: 1_000_000_000,
	}
	if _, err := client.Establish(operation, plan); err != nil {
		t.Fatal(err)
	}
	forwarder := &Forwarder{
		tun: &memoryDevice{}, rules: store, policy: newPolicyEngine(0), localPort: GTPUPort,
		allowed: map[netip.Addr]struct{}{sgw: {}},
	}
	forwarder.SetErrorReporter(server)
	report := func() {
		t.Helper()
		forwarder.handleGTP(netip.AddrPortFrom(sgw, GTPUPort), errorIndicationFrom(t, plan.Remote.TEID, sgw, 0))
	}

	// Associated, but the PGW-C has not confirmed its replay yet.
	report()
	select {
	case got := <-reports:
		t.Fatalf("report before the replay was confirmed: %+v", got)
	case <-time.After(300 * time.Millisecond):
	}
	if err := client.CompleteReconciliation(operation); err != nil {
		t.Fatal(err)
	}
	time.Sleep(110 * time.Millisecond) // past the per-peer limit of the first attempt
	report()
	select {
	case got := <-reports:
		if got.CPSEID != plan.CPSEID || len(got.Remote) != 1 || got.Remote[0] != plan.Remote {
			t.Fatalf("PGW-C report = %+v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no Error Indication Report reached the PGW-C")
	}
	deadline := time.Now().Add(2 * time.Second)
	for server.Counters().TunnelErrorReportsSent != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if counters := server.Counters(); counters.TunnelErrorReportsSent != 1 || counters.TunnelErrorReportsFailed != 0 || client.ErrorIndicationReports() != 1 {
		t.Fatalf("report counters: sent=%d failed=%d pgwc=%d", counters.TunnelErrorReportsSent, counters.TunnelErrorReportsFailed, client.ErrorIndicationReports())
	}
}
