package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// pathReleasePGWC runs a PGW-C with two PDN connections from an SGW address no
// other test uses, so nothing answers its Echo.
func pathReleasePGWC(t *testing.T, configure func(*Config)) (*Gateway, []session.Session) {
	t.Helper()
	sgw := netip.MustParseAddrPort("127.92.0.7:2123")
	prefix := netip.MustParsePrefix("10.93.0.0/24")
	pool, err := ipam.New(prefix, prefix.Addr().Next(), 16)
	if err != nil {
		t.Fatal(err)
	}
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	cfg := Config{
		S5Listen: netip.MustParseAddrPort("127.92.0.1:0"), S5Advertise: netip.MustParseAddr("127.92.0.1"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{sgw.Addr()}, APN: "lodestartest", ProcedureTimeout: time.Second, ReconcileWorkers: 2,
		SubscriberSalt: []byte("unit-test"), Transport: transport,
	}
	if configure != nil {
		configure(&cfg)
	}
	plane := &scriptedReplayPlane{fakeUserPlane: &fakeUserPlane{}, attempts: map[uint64]int{}}
	g, err := New(cfg, session.NewStoreWithLimit(16), pool, plane)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	for index := 0; index < 2; index++ {
		request := makeCreateRequestForAPN(t, sgw.Addr(), "lodestartest", 5, uint32(100+index), uint32(200+index))
		imsi, _ := gtpv2.NewIMSIIE(fmt.Sprintf("00101000002%04d", index))
		request.IEs = gtpv2.UpsertIE(request.IEs, imsi)
		if response := g.createSession(context.Background(), sgw, request); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
			t.Fatalf("create session %d rejected", index)
		}
	}
	return g, g.Sessions()
}

// A release marks the SGW's PDN connections for withdrawal as after an SGW
// restart, and the withdrawal then removes them (TS 23.007 clause 20).
func TestS5PathFailureWithdrawsSGWPDNs(t *testing.T) {
	g, live := pathReleasePGWC(t, func(c *Config) { c.PathFailureReleaseAfter = time.Minute })
	if len(live) != 2 {
		t.Fatalf("fixture has %d PDNs", len(live))
	}
	if !g.releaseFailedPath(context.Background(), live[0].SGWControl.IP) {
		t.Fatal("release reported incomplete")
	}
	for _, s := range live {
		got, ok := g.store.Find(s.ID)
		if !ok || got.State != session.StateDeleting {
			t.Fatalf("PDN %d not marked for withdrawal", s.ID)
		}
		if _, queued := g.withdrawals[got.PGWUser.IP].Load(got.ID); !queued {
			t.Fatalf("PDN %d not queued for withdrawal", s.ID)
		}
	}
	for _, s := range live {
		if err := g.withdrawMarked(context.Background(), s.ID, s.PGWUser.IP, false); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(g.Sessions()); n != 0 {
		t.Fatalf("withdrawal left %d PDNs", n)
	}
	if c := g.Counters(); c.PathReleases != 1 || c.PathReleasedPDNs != 2 || c.PathReleaseFailures != 0 {
		t.Fatalf("counters %+v", c)
	}
}

// Echo path management drives the release: an SGW that stops answering loses
// its PDN connections once the path has been down for the configured time, and
// not before.
func TestS5EchoFailureReleasesAfterConfiguredDuration(t *testing.T) {
	g, live := pathReleasePGWC(t, func(c *Config) {
		c.EchoInterval = 40 * time.Millisecond
		c.PathFailureReleaseAfter = 300 * time.Millisecond
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = g.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	deadline := time.Now().Add(5 * time.Second)
	for g.Counters().PathsDown == 0 {
		if time.Now().After(deadline) {
			t.Fatal("S5 path failure not detected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s, _ := g.store.Find(live[0].ID); s.State != session.StateActive {
		t.Fatal("PDN withdrawn as soon as the path failed")
	}
	for len(g.Sessions()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("PDNs kept after the path stayed down: %+v", g.Counters())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c := g.Counters(); c.PathReleases == 0 || c.PathReleasedPDNs != 2 {
		t.Fatalf("counters %+v", c)
	}
}

// Without the setting a failed S5 path keeps the PDN connections.
func TestS5EchoFailureKeepsPDNsByDefault(t *testing.T) {
	g, live := pathReleasePGWC(t, func(c *Config) { c.EchoInterval = 40 * time.Millisecond })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = g.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for g.Counters().PathsDown == 0 {
		if time.Now().After(deadline) {
			t.Fatal("S5 path failure not detected")
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(1500 * time.Millisecond)
	if s, ok := g.store.Find(live[0].ID); !ok || s.State != session.StateActive || len(g.Sessions()) != 2 {
		t.Fatal("default withdrew PDNs behind a failed path")
	}
}

// The setting needs Echo path management and a positive duration.
func TestPGWCPathFailureReleaseNeedsEcho(t *testing.T) {
	prefix := netip.MustParsePrefix("10.94.0.0/24")
	for _, configure := range []func(*Config){
		func(c *Config) { c.PathFailureReleaseAfter = time.Minute; c.EchoInterval = -1 },
		func(c *Config) { c.PathFailureReleaseAfter = -time.Second },
	} {
		pool, err := ipam.New(prefix, prefix.Addr().Next(), 16)
		if err != nil {
			t.Fatal(err)
		}
		cfg := Config{
			S5Listen: netip.MustParseAddrPort("127.92.0.2:0"), S5Advertise: netip.MustParseAddr("127.92.0.2"), PGWUUserIP: netip.MustParseAddr("10.200.0.22"),
			AllowedSGW: []netip.Addr{netip.MustParseAddr("127.92.0.8")}, APN: "lodestartest", ProcedureTimeout: time.Second,
			SubscriberSalt: []byte("unit-test"), Transport: gtptransport.DefaultConfig(),
		}
		configure(&cfg)
		if g, err := New(cfg, session.NewStoreWithLimit(16), pool, &fakeUserPlane{}); err == nil {
			_ = g.Close()
			t.Fatalf("accepted path_failure_release_after %v with echo %v", cfg.PathFailureReleaseAfter, cfg.EchoInterval)
		} else if err.Error() != "pgwc: path failure release needs a positive duration and Echo path management" {
			t.Fatalf("rejected for another reason: %v", err)
		}
	}
}
