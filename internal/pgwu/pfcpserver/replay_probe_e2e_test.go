package pfcpserver

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	pgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// After an outage too short for the PGW-U to notice, the PGW-C replays a
// session the PGW-U still holds. An exact replay is accepted. One that
// differs from the stored rules is rejected with "No resources available";
// the PGW-C then probes the recorded UP-SEID, which must be accepted and must
// not change the rules when the PGW-U agrees with the recorded S5-U tunnel.
func TestPGWUDuplicateReplayIsConfirmedByProbe(t *testing.T) {
	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	store := rules.NewStoreWithLimit(10)
	server, err := New(Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		UserIP: netip.MustParseAddr("10.200.0.20"), AllowedCP: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		StartedAt: time.Now().UTC(), Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pgwclient.New(pgwclient.Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		Remote: server.LocalAddr(), StartedAt: time.Now().UTC(), Transport: transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer server.Close()
	defer client.Close()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	operation, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatal(err)
	}
	plan := pgwclient.Establishment{
		CPSEID: 4001, UEIPv4: netip.MustParseAddr("10.90.0.9"),
		Local:         pgwclient.Tunnel{TEID: 5001, IP: netip.MustParseAddr("10.200.0.20")},
		Remote:        pgwclient.Tunnel{TEID: 6001, IP: netip.MustParseAddr("10.200.0.10")},
		UplinkBitrate: 1_000_000, DownlinkBitrate: 2_000_000,
	}
	established, err := client.Establish(operation, plan)
	if err != nil {
		t.Fatal(err)
	}
	moved := pgwclient.Tunnel{TEID: 6002, IP: netip.MustParseAddr("10.200.0.11")}
	if err := client.UpdateRemote(operation, &established, moved); err != nil {
		t.Fatal(err)
	}

	// The association is set up again; the PGW-U kept it, so it does not
	// reconcile.
	client.MarkUnavailable()
	if err := client.Associate(operation); err != nil {
		t.Fatal(err)
	}
	// A replay of what the PGW-C recorded matches the PGW-U's rules exactly.
	current := plan
	current.Remote = moved
	if same, err := client.Establish(operation, current); err != nil || same.UPSEID != established.UPSEID {
		t.Fatalf("exact replay = %+v, %v", same, err)
	}
	// One that differs, as when the two diverged, is a duplicate.
	_, err = client.Establish(operation, plan)
	if cause, ok := replay.Cause(err); !ok || cause != pfcp.CauseNoResources || !errors.Is(err, pgwclient.ErrRejected) {
		t.Fatalf("stale duplicate replay error = %v (cause %d)", err, cause)
	}
	before, _ := store.FindByCPSEID(plan.CPSEID)
	if err := client.Probe(operation, established); err != nil {
		t.Fatalf("probe of a held session = %v", err)
	}
	after, _ := store.FindByCPSEID(plan.CPSEID)
	after.Revision = before.Revision
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("probe changed rules:\n before %#v\n after  %#v", before, after)
	}
	if got := replay.Classify(err, false, func() error { return client.Probe(operation, established) }); got != replay.Present {
		t.Fatalf("classification = %s, want present", got)
	}

	withAggregate := current
	withAggregate.APNAMBRUplinkBPS = 100_000
	_, err = client.Establish(operation, withAggregate)
	if cause, ok := replay.Cause(err); !ok || cause != pfcp.CauseRuleCreationFailure {
		t.Fatalf("mismatched legacy policy classified as present: %v", err)
	}
	if got := replay.Classify(err, false, func() error { t.Fatal("FAR-only probe used to confirm APN-AMBR"); return nil }); got != replay.Failed {
		t.Fatalf("mismatched legacy policy classification=%s", got)
	}

	unknown := established
	unknown.UPSEID++
	err = client.Probe(operation, unknown)
	if cause, ok := replay.Cause(err); !ok || cause != pfcp.CauseSessionNotFound {
		t.Fatalf("probe of an unknown UP-SEID = %v", err)
	}
	if got := replay.Classify(pgwRejected(pfcp.CauseNoResources), false, func() error { return client.Probe(operation, unknown) }); got != replay.Failed {
		t.Fatalf("classification without a held session = %s, want failed", got)
	}
}

func pgwRejected(cause uint8) error { return &pgwclient.RejectedError{Cause: cause} }
