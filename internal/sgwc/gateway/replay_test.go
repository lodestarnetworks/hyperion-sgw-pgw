package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// replayUserPlane scripts Session Establishment and probe results per CP-SEID.
type replayUserPlane struct {
	recoveryUserPlane
	mu        sync.Mutex
	attempts  map[uint64]int
	establish func(plan pfcpclient.Establishment, attempt int) (pfcpclient.Session, error)
	probes    []pfcpclient.Session
	probe     func(pfcpclient.Session) error
}

func (p *replayUserPlane) Establish(_ context.Context, plan pfcpclient.Establishment) (pfcpclient.Session, error) {
	p.mu.Lock()
	p.attempts[plan.CPSEID]++
	attempt := p.attempts[plan.CPSEID]
	p.mu.Unlock()
	if p.establish != nil {
		return p.establish(plan, attempt)
	}
	return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: plan.CPSEID + 10_000}, nil
}

func (p *replayUserPlane) Probe(_ context.Context, current pfcpclient.Session) error {
	p.mu.Lock()
	p.probes = append(p.probes, current)
	p.mu.Unlock()
	if p.probe == nil {
		return nil
	}
	return p.probe(current)
}

func addReplaySession(t *testing.T, store *session.Store, index int) session.Session {
	t.Helper()
	base := uint32(1000 * (index + 1))
	current, err := store.Create(session.Session{
		SubscriberKey: fmt.Sprintf("replay-subscriber-%d", index), APN: "internet", State: session.StateActive,
		MMEControl:      session.FTEID{TEID: base + 1, IP: netip.MustParseAddr("10.77.6.2")},
		S11Control:      session.FTEID{TEID: base + 2, IP: netip.MustParseAddr("10.250.10.1")},
		S5Control:       session.FTEID{TEID: base + 3, IP: netip.MustParseAddr("10.250.20.1")},
		PGWControl:      session.FTEID{TEID: base + 4, IP: netip.MustParseAddr("10.250.20.2")},
		PFCPControlSEID: uint64(base) + 5, PFCPUserSEID: uint64(base) + 6,
		Bearers: map[uint8]session.Bearer{5: {
			EBI: 5, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
			ENBUser:    session.FTEID{TEID: base + 7, IP: netip.MustParseAddr("10.77.6.200")},
			SGWUAccess: session.FTEID{TEID: base + 8, IP: netip.MustParseAddr("10.77.6.248")},
			SGWUCore:   session.FTEID{TEID: base + 9, IP: netip.MustParseAddr("10.250.50.4")},
			PGWUser:    session.FTEID{TEID: base + 10, IP: netip.MustParseAddr("10.250.50.2")},
			Rules:      session.RuleIDs{UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return current
}

func replayGateway(t *testing.T, userPlane *replayUserPlane, sessions int) (*Gateway, []session.Session) {
	t.Helper()
	userPlane.attempts = map[uint64]int{}
	store := session.NewStore()
	created := make([]session.Session, 0, sessions)
	for index := 0; index < sessions; index++ {
		created = append(created, addReplaySession(t, store, index))
	}
	return &Gateway{
		config: Config{ProcedureTimeout: time.Second, ReconcileWorkers: 2},
		store:  store, up: userPlane, ids: newIDAllocator(),
		recovery: make(map[peerKey]uint8), paging: newPagingTracker(),
	}, created
}

func rejection(cause uint8) error {
	return fmt.Errorf("establish PFCP session: %w", &pfcpclient.RejectedError{Cause: cause})
}

func TestReplayPendingRetriesOnlySessionsThatFailed(t *testing.T) {
	userPlane := &replayUserPlane{}
	gateway, sessions := replayGateway(t, userPlane, 3)
	rejectedSEID := sessions[1].PFCPControlSEID
	userPlane.establish = func(plan pfcpclient.Establishment, attempt int) (pfcpclient.Session, error) {
		if plan.CPSEID == rejectedSEID && attempt == 1 {
			return pfcpclient.Session{}, rejection(pfcp.CauseSystemFailure)
		}
		return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: plan.CPSEID + 10_000}, nil
	}
	gateway.BeginReconciliation()
	progress, err := gateway.ReplayPending(context.Background())
	if err == nil || !strings.Contains(err.Error(), "1 of 3 session replays failed") || !strings.Contains(err.Error(), "cause 77") {
		t.Fatalf("first pass error = %v", err)
	}
	if progress != (replay.Progress{Attempted: 3, Replayed: 2, Failed: 1, Pending: 1}) {
		t.Fatalf("first pass = %+v", progress)
	}
	// A session created after the round began was established on the new
	// association and is not replayed.
	late := addReplaySession(t, gateway.store, 3)
	progress, err = gateway.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 1, Replayed: 1}) {
		t.Fatalf("second pass = %+v, %v", progress, err)
	}
	for index, current := range sessions {
		want := 1
		if index == 1 {
			want = 2
		}
		if got := userPlane.attempts[current.PFCPControlSEID]; got != want {
			t.Fatalf("session %d established %d times, want %d", index, got, want)
		}
		latest, _ := gateway.store.Find(current.ID)
		if latest.PFCPUserSEID != current.PFCPControlSEID+10_000 {
			t.Fatalf("session %d UP-SEID = %d", index, latest.PFCPUserSEID)
		}
	}
	if userPlane.attempts[late.PFCPControlSEID] != 0 {
		t.Fatal("session created during the round was replayed")
	}
	if status := gateway.ReconciliationStatus(); status.Pending != 0 || status.Completed {
		t.Fatalf("status = %+v", status)
	}
	if len(userPlane.probes) != 0 {
		t.Fatalf("unexpected probes %+v", userPlane.probes)
	}
}

// After a short outage the SGW-U kept the association and every session, so
// the replay is a duplicate Establishment (No resources available). A probe at
// the recorded UP-SEID confirms the session is there.
func TestReplayPendingTreatsConfirmedDuplicateAsPresent(t *testing.T) {
	userPlane := &replayUserPlane{}
	gateway, sessions := replayGateway(t, userPlane, 2)
	missing := sessions[1]
	userPlane.establish = func(plan pfcpclient.Establishment, attempt int) (pfcpclient.Session, error) {
		return pfcpclient.Session{}, rejection(pfcp.CauseNoResources)
	}
	userPlane.probe = func(current pfcpclient.Session) error {
		if current.CPSEID == missing.PFCPControlSEID {
			return fmt.Errorf("probe PFCP session: %w", &pfcpclient.RejectedError{Cause: pfcp.CauseSessionNotFound})
		}
		return nil
	}
	gateway.BeginReconciliation()
	progress, err := gateway.ReplayPending(context.Background())
	if err == nil || progress != (replay.Progress{Attempted: 2, Present: 1, Failed: 1, Pending: 1}) {
		t.Fatalf("pass = %+v, %v", progress, err)
	}
	if len(userPlane.probes) != 2 {
		t.Fatalf("probes = %+v", userPlane.probes)
	}
	for _, probe := range userPlane.probes {
		var recorded session.Session
		for _, current := range sessions {
			if current.PFCPControlSEID == probe.CPSEID {
				recorded = current
			}
		}
		if probe.UPSEID != recorded.PFCPUserSEID {
			t.Fatalf("probe for CP-SEID %d used UP-SEID %d, recorded %d", probe.CPSEID, probe.UPSEID, recorded.PFCPUserSEID)
		}
	}
	if latest, _ := gateway.store.Find(sessions[0].ID); latest.Revision != sessions[0].Revision {
		t.Fatalf("present session was rewritten: %+v", latest)
	}
}

func TestReplayPendingDefersAbsentSessionsUntilAssociationUpdate(t *testing.T) {
	userPlane := &replayUserPlane{}
	gateway, sessions := replayGateway(t, userPlane, 2)
	absent := sessions[0].PFCPControlSEID
	completed := false
	userPlane.establish = func(plan pfcpclient.Establishment, attempt int) (pfcpclient.Session, error) {
		if plan.CPSEID == absent && !completed {
			return pfcpclient.Session{}, rejection(pfcp.CauseNoAssociation)
		}
		return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: plan.CPSEID + 10_000}, nil
	}
	gateway.BeginReconciliation()
	progress, err := gateway.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 2, Replayed: 1, Absent: 1, Pending: 1}) {
		t.Fatalf("first pass = %+v, %v", progress, err)
	}
	progress, err = gateway.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Pending: 1}) {
		t.Fatalf("absent session replayed before the update: %+v, %v", progress, err)
	}
	completed = true
	gateway.ReconciliationCompleted()
	progress, err = gateway.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 1, Replayed: 1, Completed: true}) {
		t.Fatalf("pass after update = %+v, %v", progress, err)
	}
	if status := gateway.ReconciliationStatus(); status.Active || status.Pending != 0 {
		t.Fatalf("status = %+v", status)
	}
}

func TestReplayPendingReportsLostAssociationAfterUpdate(t *testing.T) {
	userPlane := &replayUserPlane{}
	gateway, _ := replayGateway(t, userPlane, 1)
	userPlane.establish = func(pfcpclient.Establishment, int) (pfcpclient.Session, error) {
		return pfcpclient.Session{}, rejection(pfcp.CauseNoAssociation)
	}
	gateway.BeginReconciliation()
	if progress, err := gateway.ReplayPending(context.Background()); err != nil || progress.Absent != 1 {
		t.Fatalf("first pass = %+v, %v", progress, err)
	}
	gateway.ReconciliationCompleted()
	progress, err := gateway.ReplayPending(context.Background())
	if !errors.Is(err, pfcpclient.ErrRejected) || progress.Lost != 1 || progress.Pending != 1 {
		t.Fatalf("pass after update = %+v, %v", progress, err)
	}
}

func TestReplayPendingDropsDeletedSessions(t *testing.T) {
	userPlane := &replayUserPlane{}
	gateway, sessions := replayGateway(t, userPlane, 2)
	gateway.BeginReconciliation()
	if err := gateway.store.Delete(sessions[1].ID, sessions[1].Revision); err != nil {
		t.Fatal(err)
	}
	progress, err := gateway.ReplayPending(context.Background())
	if err != nil || progress != (replay.Progress{Attempted: 2, Replayed: 1, Gone: 1}) {
		t.Fatalf("pass = %+v, %v", progress, err)
	}
	if userPlane.attempts[sessions[1].PFCPControlSEID] != 0 {
		t.Fatal("deleted session was replayed")
	}
}
