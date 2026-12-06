package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func pathDeleteSessions(h *deleteHarness) int {
	deletes := 0
	for _, request := range h.pgw.received() {
		if request.Header.MessageType == gtpv2.MessageDeleteSessionRequest {
			deletes++
		}
	}
	return deletes
}

// With path_failure_release_after set, the PDN connections of an MME that
// stops answering Echo are released once the S11 path has been down that
// long, and each is deleted at its PGW (TS 23.007 clause 20).
func TestS11PathFailureReleasesPDNsAndDeletesThemAtPGW(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) {
		c.EchoInterval = 40 * time.Millisecond
		c.PathFailureReleaseAfter = 150 * time.Millisecond
	}, "internet", "ims")
	// Nothing answers Echo at the harness MME address.
	waitFor(t, "S11 path failure release", func() bool { return h.store.Count() == 0 })
	waitFor(t, "PGW Delete Session", func() bool { return h.gateway.Counters().RestartNotifications == 2 })
	got := h.gateway.Counters()
	if deletes := pathDeleteSessions(h); deletes != 2 || h.up.deletes != 2 || got.PathReleases != 1 || got.PathReleasedPDNs != 2 || got.PathReleaseFailures != 0 {
		t.Fatalf("release: PGW deletes=%d SGW-U deletes=%d counters=%+v", deletes, h.up.deletes, got)
	}
}

// Without the setting a failed path only raises the alarm.
func TestS11PathFailureKeepsPDNsByDefault(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) {
		c.EchoInterval = 40 * time.Millisecond
	}, "internet")
	waitFor(t, "S11 path failure", func() bool { return h.gateway.Counters().PathsDown == 1 })
	time.Sleep(250 * time.Millisecond)
	if got := h.gateway.Counters(); h.store.Count() != 1 || h.up.deletes != 0 || pathDeleteSessions(h) != 0 || got.PathReleases != 0 {
		t.Fatalf("default released PDNs: count=%d SGW-U deletes=%d counters=%+v", h.store.Count(), h.up.deletes, got)
	}
}

// After an S5 path failure the MME is asked to release each default bearer
// with cause "Reactivation requested", as after a PGW restart.
func TestS5PathFailureAsksMMEToReactivatePDNs(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) {
		c.PathFailureReleaseAfter = time.Minute
	}, "internet", "ims")
	var mu sync.Mutex
	var deleted []uint8
	mme, err := gtptransport.Listen(h.mme, func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		ebiIE, _ := request.Find(gtpv2.IEEBI, 0)
		ebi, _ := ebiIE.EBI()
		causeIE, _ := request.Find(gtpv2.IECause, 0)
		cause, _ := causeIE.Cause()
		if request.Header.MessageType != gtpv2.MessageDeleteBearerRequest || cause.Value != gtpv2.CauseReactivationRequested {
			return nil, fmt.Errorf("unexpected MME request %+v", request)
		}
		mu.Lock()
		deleted = append(deleted, ebi)
		mu.Unlock()
		return successResponse(gtpv2.MessageDeleteBearerResponse, deleteTestS11TEID, 0), nil
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = mme.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	if !h.gateway.releaseFailedPath(ctx, peerKey{side: 1, node: netip.MustParseAddr("127.86.0.2")}) || h.store.Count() != 0 {
		t.Fatalf("S5 path release left %d PDNs", h.store.Count())
	}
	waitFor(t, "MME Delete Bearer", func() bool { return h.gateway.Counters().RestartNotifications == 2 })
	mu.Lock()
	defer mu.Unlock()
	if len(deleted) != 2 || deleted[0]+deleted[1] != 11 || pathDeleteSessions(h) != 0 {
		t.Fatalf("MME released bearers %v, PGW deletes %d; want default bearers 5 and 6 and no PGW delete", deleted, pathDeleteSessions(h))
	}
}

// A PDN the SGW-U cannot delete stays, is counted, and makes the release report
// itself incomplete so it is retried.
func TestPathReleaseReportsPDNsItCouldNotRelease(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) {
		c.PathFailureReleaseAfter = time.Minute
	}, "internet", "ims")
	h.up.deleteErrFor = map[uint64]error{0x0400: fmt.Errorf("SGW-U unavailable")}
	key := peerKey{side: 0, node: h.mme.Addr()}
	if h.gateway.releaseFailedPath(context.Background(), key) || h.store.Count() != 1 || h.gateway.Counters().PathReleaseFailures != 1 {
		t.Fatalf("partial release: count=%d %+v", h.store.Count(), h.gateway.Counters())
	}
	h.up.deleteErrFor = nil
	if !h.gateway.releaseFailedPath(context.Background(), key) || h.store.Count() != 0 {
		t.Fatalf("retry left %d PDNs", h.store.Count())
	}
}

// The setting needs Echo path management and a positive duration.
func TestPathFailureReleaseNeedsEcho(t *testing.T) {
	for _, configure := range []func(*Config){
		func(c *Config) { c.PathFailureReleaseAfter = time.Minute; c.EchoInterval = -1 },
		func(c *Config) { c.PathFailureReleaseAfter = -time.Second },
	} {
		cfg := Config{
			S11Listen: netip.MustParseAddrPort("127.86.1.1:0"), S11Advertise: netip.MustParseAddr("127.86.1.1"),
			S5Listen: netip.MustParseAddrPort("127.86.1.3:0"), S5Advertise: netip.MustParseAddr("127.86.1.3"),
			PGWControl:   netip.MustParseAddrPort("127.86.1.2:2123"),
			SGWUAccessIP: netip.MustParseAddr("127.86.1.4"), SGWUCoreIP: netip.MustParseAddr("127.86.1.5"),
			AllowedMME: []netip.Addr{netip.MustParseAddr("127.86.1.9")}, RecoveryCounter: 1, ProcedureTimeout: time.Second,
			SubscriberSalt: []byte("path-release-test"), Transport: gtptransport.DefaultConfig(),
		}
		configure(&cfg)
		if gateway, err := New(cfg, session.NewStore(), &recoveryUserPlane{}); err == nil {
			_ = gateway.Close()
			t.Fatalf("accepted %+v", cfg.PathFailureReleaseAfter)
		}
	}
}
