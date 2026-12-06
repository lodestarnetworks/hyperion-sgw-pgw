package replay

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	errTimeout = errors.New("synthetic PFCP timeout")
	errRestart = errors.New("synthetic recovery timestamp change")
)

// fakePeer scripts the association procedures and records every call.
type fakePeer struct {
	mu         sync.Mutex
	calls      []string
	heartbeats []error
	associates []error
	completes  []error
}

func next(results *[]error) error {
	if len(*results) == 0 {
		return nil
	}
	err := (*results)[0]
	*results = (*results)[1:]
	return err
}

func (p *fakePeer) record(call string) {
	p.mu.Lock()
	p.calls = append(p.calls, call)
	p.mu.Unlock()
}

func (p *fakePeer) Heartbeat(context.Context) error {
	p.record("heartbeat")
	return next(&p.heartbeats)
}
func (p *fakePeer) MarkUnavailable() { p.record("unavailable") }
func (p *fakePeer) Associate(context.Context) error {
	p.record("associate")
	return next(&p.associates)
}
func (p *fakePeer) CompleteReconciliation(context.Context) error {
	p.record("complete")
	return next(&p.completes)
}

func (p *fakePeer) count(call string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, recorded := range p.calls {
		if recorded == call {
			count++
		}
	}
	return count
}

// fakeSessions replays a fixed set of sessions through a real Round.
type fakeSessions struct {
	peer     *fakePeer
	round    Round
	ids      []uint64
	outcome  func(id uint64, completed bool, attempt int) (Outcome, error)
	mu       sync.Mutex
	attempts map[uint64]int
	begins   int
}

func (s *fakeSessions) BeginReconciliation() {
	s.begins++
	s.peer.record("begin")
	s.round.Begin(s.ids)
}

func (s *fakeSessions) ReplayPending(ctx context.Context) (Progress, error) {
	return s.round.Run(ctx, 3, func(_ context.Context, id uint64, completed bool) (Outcome, error) {
		s.mu.Lock()
		s.attempts[id]++
		attempt := s.attempts[id]
		s.mu.Unlock()
		s.peer.record(fmt.Sprintf("replay %d", id))
		if s.outcome == nil {
			return Replayed, nil
		}
		return s.outcome(id, completed, attempt)
	})
}

func (s *fakeSessions) ReconciliationCompleted() {
	s.peer.record("completed")
	s.round.Complete()
}

type loopHarness struct {
	peer     *fakePeer
	sessions *fakeSessions
	loop     *Loop
	now      time.Time
	reports  []Report
}

func newLoopHarness(t *testing.T, ids []uint64, maxBackoff time.Duration) *loopHarness {
	t.Helper()
	harness := &loopHarness{peer: &fakePeer{}, now: time.Unix(1_800_000_000, 0)}
	harness.sessions = &fakeSessions{peer: harness.peer, ids: ids, attempts: map[uint64]int{}}
	loop, err := NewLoop(Config{
		Peer: harness.peer, Sessions: harness.sessions, Name: "SGW-U",
		Interval: time.Second, Timeout: time.Second, MaxBackoff: maxBackoff,
		PeerRestarted: func(err error) bool { return errors.Is(err, errRestart) },
		OnReport:      func(report Report) { harness.reports = append(harness.reports, report) },
		Now:           func() time.Time { return harness.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	harness.loop = loop
	return harness
}

func (h *loopHarness) tick() { h.loop.Tick(context.Background()) }

func (h *loopHarness) kinds() []Kind {
	kinds := make([]Kind, 0, len(h.reports))
	for _, report := range h.reports {
		kinds = append(kinds, report.Kind)
	}
	return kinds
}

func TestLoopSteadyHeartbeatsDoNothingElse(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1}, 0)
	for range 5 {
		harness.tick()
	}
	if got := strings.Join(harness.peer.calls, ","); got != "heartbeat,heartbeat,heartbeat,heartbeat,heartbeat" {
		t.Fatalf("calls = %s", got)
	}
	if harness.loop.Pending() || len(harness.reports) != 0 {
		t.Fatalf("pending = %v reports = %+v", harness.loop.Pending(), harness.reports)
	}
}

// The bug this package fixes: a partially failed replay used to be forgotten,
// because the next heartbeat succeeded. The round must stay pending, retry
// only the failed sessions with backoff, and send the Association Update only
// once all of them are back.
func TestLoopKeepsRoundPendingAcrossHeartbeatsUntilEverySessionReplayed(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1, 2, 3, 4}, 0)
	harness.peer.heartbeats = []error{errRestart}
	harness.sessions.outcome = func(id uint64, _ bool, attempt int) (Outcome, error) {
		if (id == 2 || id == 4) && attempt <= 2 {
			return Failed, rejected(pfcp.CauseRequestRejected)
		}
		return Replayed, nil
	}

	harness.tick() // heartbeat reports the restart; associate; first pass
	if !harness.loop.Pending() || harness.peer.count("complete") != 0 {
		t.Fatalf("pending = %v completes = %d after partial replay", harness.loop.Pending(), harness.peer.count("complete"))
	}
	if got := harness.kinds(); !reflect.DeepEqual(got, []Kind{HeartbeatFailed, Reassociated, ReplayIncomplete}) {
		t.Fatalf("reports = %v", got)
	}
	if report := harness.reports[2]; report.RetryIn != time.Second || !report.Restart || report.Progress.Pending != 2 || report.Replayed != 2 {
		t.Fatalf("incomplete report = %+v", report)
	}

	harness.tick() // heartbeat succeeds; retry not due yet
	if !harness.loop.Pending() || harness.sessions.attempts[2] != 1 {
		t.Fatalf("successful heartbeat ended or advanced the round: pending=%v attempts=%v", harness.loop.Pending(), harness.sessions.attempts)
	}

	harness.now = harness.now.Add(time.Second)
	harness.tick() // second pass: 2 and 4 fail again, backoff doubles
	if report := harness.reports[len(harness.reports)-1]; report.Kind != ReplayIncomplete || report.RetryIn != 2*time.Second {
		t.Fatalf("second incomplete report = %+v", report)
	}
	harness.now = harness.now.Add(time.Second)
	harness.tick()
	if harness.sessions.attempts[2] != 2 {
		t.Fatalf("retried before backoff elapsed: %v", harness.sessions.attempts)
	}
	harness.now = harness.now.Add(time.Second)
	harness.tick() // third pass replays the rest, then the update
	if harness.loop.Pending() || harness.peer.count("complete") != 1 {
		t.Fatalf("pending = %v completes = %d", harness.loop.Pending(), harness.peer.count("complete"))
	}
	if want := map[uint64]int{1: 1, 2: 3, 3: 1, 4: 3}; !reflect.DeepEqual(harness.sessions.attempts, want) {
		t.Fatalf("attempts = %v, want %v", harness.sessions.attempts, want)
	}
	last := harness.reports[len(harness.reports)-1]
	if last.Kind != Reconciled || !last.Restart || last.Replayed != 4 {
		t.Fatalf("final report = %+v", last)
	}
	if harness.peer.count("associate") != 1 || harness.peer.count("unavailable") != 1 || harness.sessions.begins != 1 {
		t.Fatalf("calls = %v", harness.peer.calls)
	}
	// The update follows the last replay.
	calls := harness.peer.calls
	if calls[len(calls)-2] != "complete" || calls[len(calls)-1] != "completed" {
		t.Fatalf("calls end with %v", calls[len(calls)-4:])
	}
	harness.tick()
	if harness.peer.calls[len(harness.peer.calls)-1] != "heartbeat" {
		t.Fatalf("finished round replayed again: %v", harness.peer.calls)
	}
	// The next outage is no longer flagged as a restart.
	harness.peer.heartbeats = []error{errTimeout}
	harness.tick()
	if report := harness.reports[len(harness.reports)-1]; report.Kind != Reconciled || report.Restart {
		t.Fatalf("report after a plain outage = %+v", report)
	}
}

func TestLoopBackoffIsBounded(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1}, 5*time.Second)
	harness.peer.heartbeats = []error{errTimeout}
	harness.sessions.outcome = func(uint64, bool, int) (Outcome, error) { return Failed, errTimeout }
	for range 40 {
		harness.tick()
		harness.now = harness.now.Add(time.Second)
	}
	var delays []time.Duration
	for _, report := range harness.reports {
		if report.Kind == ReplayIncomplete {
			delays = append(delays, report.RetryIn)
		}
	}
	want := []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second, 5 * time.Second}
	if len(delays) < len(want) || !reflect.DeepEqual(delays[:len(want)], want) {
		t.Fatalf("delays = %v, want prefix %v", delays, want)
	}
	if !harness.loop.Pending() || harness.peer.count("complete") != 0 {
		t.Fatal("round completed although its session never replayed")
	}
	// 40 one-second ticks: attempts at 0, 1, 3, 7, 12, 17, 22, 27, 32, 37.
	if attempts := harness.sessions.attempts[1]; attempts != 10 {
		t.Fatalf("attempts = %d, want 10", attempts)
	}
}

func TestLoopRetriesAssociationSetupWithoutHeartbeat(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1}, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.peer.associates = []error{errTimeout, errTimeout}
	harness.tick()
	harness.tick()
	if harness.sessions.begins != 0 || !reflect.DeepEqual(harness.kinds(), []Kind{HeartbeatFailed, AssociateFailed, AssociateFailed}) {
		t.Fatalf("begins = %d reports = %v", harness.sessions.begins, harness.kinds())
	}
	harness.tick()
	want := "heartbeat,unavailable,associate,unavailable,associate,unavailable,associate,begin,replay 1,complete,completed"
	if got := strings.Join(harness.peer.calls, ","); got != want {
		t.Fatalf("calls = %s\nwant    %s", got, want)
	}
	if harness.loop.Pending() {
		t.Fatal("round still pending")
	}
}

func TestLoopRestartReportedByAssociationSetup(t *testing.T) {
	harness := newLoopHarness(t, nil, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.peer.associates = []error{errRestart}
	harness.tick()
	if got := harness.kinds(); !reflect.DeepEqual(got, []Kind{HeartbeatFailed, Reassociated, Reconciled}) {
		t.Fatalf("reports = %v", got)
	}
	if !harness.reports[1].Restart || !harness.reports[2].Restart || harness.peer.count("complete") != 1 {
		t.Fatalf("reports = %+v calls = %v", harness.reports, harness.peer.calls)
	}
}

func TestLoopReplaysAbsentSessionsAfterAssociationUpdate(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1, 2, 3}, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.sessions.outcome = func(id uint64, completed bool, _ int) (Outcome, error) {
		if id != 1 && !completed {
			return Absent, rejected(pfcp.CauseNoAssociation)
		}
		return Replayed, nil
	}
	harness.tick()
	if harness.loop.Pending() {
		t.Fatalf("round still pending: %v", harness.peer.calls)
	}
	calls := strings.Join(harness.peer.calls, ",")
	if !strings.HasSuffix(calls, "complete,completed,replay 2,replay 3") && !strings.HasSuffix(calls, "complete,completed,replay 3,replay 2") {
		t.Fatalf("absent sessions not replayed after the update: %s", calls)
	}
	if harness.sessions.attempts[2] != 2 || harness.sessions.attempts[3] != 2 || harness.sessions.attempts[1] != 1 {
		t.Fatalf("attempts = %v", harness.sessions.attempts)
	}
	if last := harness.reports[len(harness.reports)-1]; last.Kind != Reconciled || last.Replayed != 3 {
		t.Fatalf("last report = %+v", last)
	}
}

func TestLoopDoesNotSendUpdateWhileAnySessionFails(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1, 2}, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.sessions.outcome = func(id uint64, completed bool, attempt int) (Outcome, error) {
		switch {
		case id == 1 && !completed:
			return Absent, rejected(pfcp.CauseNoAssociation)
		case id == 2 && attempt == 1:
			return Failed, errTimeout
		}
		return Replayed, nil
	}
	harness.tick()
	if harness.peer.count("complete") != 0 {
		t.Fatal("Association Update sent while a held session had not replayed")
	}
	harness.now = harness.now.Add(time.Second)
	harness.tick()
	if harness.loop.Pending() || harness.peer.count("complete") != 1 || harness.sessions.attempts[1] != 2 {
		t.Fatalf("pending = %v calls = %v", harness.loop.Pending(), harness.peer.calls)
	}
}

func TestLoopReassociatesWhenUserPlaneHasNoAssociation(t *testing.T) {
	t.Run("on the Association Update", func(t *testing.T) {
		harness := newLoopHarness(t, []uint64{1}, 0)
		harness.peer.heartbeats = []error{errTimeout}
		harness.peer.completes = []error{fmt.Errorf("complete SGW-U reconciliation: %w", rejected(pfcp.CauseNoAssociation))}
		harness.tick()
		if !harness.loop.Pending() || harness.kinds()[len(harness.reports)-1] != AssociationLost {
			t.Fatalf("reports = %v", harness.kinds())
		}
		harness.tick() // no heartbeat: set the association up again at once
		want := "heartbeat,unavailable,associate,begin,replay 1,complete,unavailable,associate,begin,replay 1,complete,completed"
		if got := strings.Join(harness.peer.calls, ","); got != want {
			t.Fatalf("calls = %s\nwant    %s", got, want)
		}
		if harness.loop.Pending() || harness.sessions.begins != 2 {
			t.Fatalf("pending = %v begins = %d", harness.loop.Pending(), harness.sessions.begins)
		}
	})
	t.Run("on a replay after the update", func(t *testing.T) {
		harness := newLoopHarness(t, []uint64{1, 2}, 0)
		harness.peer.heartbeats = []error{errTimeout}
		harness.sessions.outcome = func(id uint64, completed bool, attempt int) (Outcome, error) {
			switch {
			case id == 2 && !completed:
				return Absent, rejected(pfcp.CauseNoAssociation)
			case id == 2 && attempt == 2:
				return Lost, rejected(pfcp.CauseNoAssociation)
			}
			return Replayed, nil
		}
		harness.tick()
		if !harness.loop.Pending() || harness.kinds()[len(harness.reports)-1] != AssociationLost {
			t.Fatalf("reports = %v", harness.kinds())
		}
		harness.tick()
		if harness.loop.Pending() || harness.sessions.begins != 2 || harness.peer.count("complete") != 2 {
			t.Fatalf("pending = %v calls = %v", harness.loop.Pending(), harness.peer.calls)
		}
	})
}

func TestLoopRetriesFailedAssociationUpdate(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1}, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.peer.completes = []error{errTimeout}
	harness.tick()
	report := harness.reports[len(harness.reports)-1]
	if report.Kind != CompletionFailed || report.RetryIn != time.Second || !harness.loop.Pending() {
		t.Fatalf("report = %+v", report)
	}
	harness.tick()
	if harness.peer.count("complete") != 1 {
		t.Fatal("update retried before backoff elapsed")
	}
	harness.now = harness.now.Add(time.Second)
	harness.tick()
	if harness.loop.Pending() || harness.peer.count("complete") != 2 || harness.sessions.attempts[1] != 1 {
		t.Fatalf("pending = %v calls = %v", harness.loop.Pending(), harness.peer.calls)
	}
}

func TestLoopHeartbeatFailureDuringRoundStartsNewRound(t *testing.T) {
	harness := newLoopHarness(t, []uint64{1, 2}, 0)
	harness.peer.heartbeats = []error{errTimeout}
	harness.sessions.outcome = func(id uint64, _ bool, attempt int) (Outcome, error) {
		if id == 2 && attempt == 1 {
			return Failed, errTimeout
		}
		return Replayed, nil
	}
	harness.tick()
	if !harness.loop.Pending() {
		t.Fatal("round not pending")
	}
	harness.peer.heartbeats = []error{errRestart}
	harness.tick() // new outage before the retry: everything is replayed again
	if harness.loop.Pending() || harness.sessions.begins != 2 {
		t.Fatalf("pending = %v begins = %d", harness.loop.Pending(), harness.sessions.begins)
	}
	if want := map[uint64]int{1: 2, 2: 2}; !reflect.DeepEqual(harness.sessions.attempts, want) {
		t.Fatalf("attempts = %v, want %v", harness.sessions.attempts, want)
	}
}

func TestNewLoopValidatesConfig(t *testing.T) {
	peer := &fakePeer{}
	sessions := &fakeSessions{peer: peer}
	for _, config := range []Config{
		{Sessions: sessions, Interval: time.Second, Timeout: time.Second},
		{Peer: peer, Interval: time.Second, Timeout: time.Second},
		{Peer: peer, Sessions: sessions, Timeout: time.Second},
		{Peer: peer, Sessions: sessions, Interval: time.Second},
		{Peer: peer, Sessions: sessions, Interval: time.Second, Timeout: time.Second, MaxBackoff: -1},
	} {
		if _, err := NewLoop(config); err == nil {
			t.Fatalf("config %+v accepted", config)
		}
	}
	loop, err := NewLoop(Config{Peer: peer, Sessions: sessions, Interval: time.Minute, Timeout: time.Second})
	if err != nil || loop.config.MaxBackoff != time.Minute {
		t.Fatalf("max backoff = %v, %v", loop.config.MaxBackoff, err)
	}
}
