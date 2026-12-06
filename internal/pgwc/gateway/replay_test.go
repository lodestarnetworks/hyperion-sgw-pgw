package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// scriptedReplayPlane fails chosen replays and answers probes.
type scriptedReplayPlane struct {
	*fakeUserPlane
	mu       sync.Mutex
	attempts map[uint64]int
	reject   func(cpSEID uint64, attempt int) error
	probes   []pfcpclient.Session
	probe    func(pfcpclient.Session) error
}

func (p *scriptedReplayPlane) Establish(ctx context.Context, plan pfcpclient.Establishment) (pfcpclient.Session, error) {
	p.mu.Lock()
	p.attempts[plan.CPSEID]++
	attempt, reject := p.attempts[plan.CPSEID], p.reject
	p.mu.Unlock()
	if reject != nil {
		if err := reject(plan.CPSEID, attempt); err != nil {
			return pfcpclient.Session{}, err
		}
	}
	return p.fakeUserPlane.Establish(ctx, plan)
}

func (p *scriptedReplayPlane) Probe(_ context.Context, current pfcpclient.Session) error {
	p.mu.Lock()
	p.probes = append(p.probes, current)
	probe := p.probe
	p.mu.Unlock()
	if probe == nil {
		return nil
	}
	return probe(current)
}

func replayPGWC(t *testing.T, sessions int) (*Gateway, *scriptedReplayPlane, []session.Session) {
	t.Helper()
	peer := netip.MustParseAddrPort("127.0.0.1:2123")
	prefix := netip.MustParsePrefix("10.92.0.0/24")
	pool, err := ipam.New(prefix, prefix.Addr().Next(), 16)
	if err != nil {
		t.Fatal(err)
	}
	plane := &scriptedReplayPlane{fakeUserPlane: &fakeUserPlane{}, attempts: map[uint64]int{}}
	g, err := New(Config{
		S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: peer.Addr(), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{peer.Addr()}, APN: "lodestartest", ProcedureTimeout: time.Second, ReconcileWorkers: 2,
		SubscriberSalt: []byte("unit-test"), Transport: gtptransport.DefaultConfig(),
	}, session.NewStoreWithLimit(16), pool, plane)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	for index := 0; index < sessions; index++ {
		request := makeCreateRequestForAPN(t, peer.Addr(), "lodestartest", 5, uint32(100+index), uint32(200+index))
		imsi, _ := gtpv2.NewIMSIIE(fmt.Sprintf("00101000001%04d", index))
		request.IEs = gtpv2.UpsertIE(request.IEs, imsi)
		if response := g.createSession(context.Background(), peer, request); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
			t.Fatalf("create session %d rejected", index)
		}
	}
	plane.attempts = map[uint64]int{}
	return g, plane, g.Sessions()
}

func pgwRejection(cause uint8) error {
	return fmt.Errorf("establish PFCP session: %w", &pfcpclient.RejectedError{Cause: cause})
}

func TestPGWCReplayPendingRetriesOnlySessionsThatFailed(t *testing.T) {
	g, plane, sessions := replayPGWC(t, 3)
	if len(sessions) != 3 {
		t.Fatalf("sessions = %d", len(sessions))
	}
	rejected := sessions[1].PFCPControlSEID
	plane.reject = func(cpSEID uint64, attempt int) error {
		if cpSEID == rejected && attempt == 1 {
			return pgwRejection(pfcp.CauseSystemFailure)
		}
		return nil
	}
	g.BeginReconciliation()
	progress, err := g.ReplayPending(context.Background())
	if err == nil || !strings.Contains(err.Error(), "1 of 3 session replays failed") {
		t.Fatalf("first pass error = %v", err)
	}
	if progress != (replay.Progress{Attempted: 3, Replayed: 2, Failed: 1, Pending: 1}) {
		t.Fatalf("first pass = %+v", progress)
	}
	progress, err = g.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 1, Replayed: 1}) {
		t.Fatalf("second pass = %+v, %v", progress, err)
	}
	for _, current := range sessions {
		want := 1
		if current.PFCPControlSEID == rejected {
			want = 2
		}
		if got := plane.attempts[current.PFCPControlSEID]; got != want {
			t.Fatalf("CP-SEID %d established %d times, want %d", current.PFCPControlSEID, got, want)
		}
	}
}

func TestPGWCReplayPendingTreatsConfirmedDuplicateAsPresent(t *testing.T) {
	g, plane, sessions := replayPGWC(t, 2)
	plane.reject = func(uint64, int) error { return pgwRejection(pfcp.CauseNoResources) }
	g.BeginReconciliation()
	progress, err := g.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 2, Present: 2}) {
		t.Fatalf("pass = %+v, %v", progress, err)
	}
	if len(plane.probes) != 2 {
		t.Fatalf("probes = %+v", plane.probes)
	}
	for _, probe := range plane.probes {
		found := false
		for _, current := range sessions {
			if current.PFCPControlSEID == probe.CPSEID && current.PFCPUserSEID == probe.UPSEID {
				found = true
			}
		}
		if !found {
			t.Fatalf("probe %+v does not match a recorded session", probe)
		}
	}
}

func TestPGWCReplayPendingDefersAbsentSessionsUntilAssociationUpdate(t *testing.T) {
	g, plane, _ := replayPGWC(t, 2)
	completed := false
	plane.reject = func(uint64, int) error {
		if !completed {
			return pgwRejection(pfcp.CauseNoAssociation)
		}
		return nil
	}
	g.BeginReconciliation()
	progress, err := g.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 2, Absent: 2, Pending: 2}) {
		t.Fatalf("first pass = %+v, %v", progress, err)
	}
	completed = true
	g.ReconciliationCompleted()
	progress, err = g.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 2, Replayed: 2, Completed: true}) {
		t.Fatalf("pass after update = %+v, %v", progress, err)
	}
	if status := g.ReconciliationStatus(); status.Active || status.Pending != 0 {
		t.Fatalf("status = %+v", status)
	}
}
