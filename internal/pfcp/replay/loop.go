package replay

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Peer is the control plane's side of one PFCP association.
type Peer interface {
	Heartbeat(context.Context) error
	// MarkUnavailable stops new PFCP session operations until Associate
	// succeeds again.
	MarkUnavailable()
	// Associate sends an Association Setup Request.
	Associate(context.Context) error
	// CompleteReconciliation sends the Association Update Request that tells
	// the user plane to delete every session that was not replayed.
	CompleteReconciliation(context.Context) error
}

// Sessions replays the control plane's sessions to the user plane.
type Sessions interface {
	// BeginReconciliation starts a round over every current session.
	BeginReconciliation()
	// ReplayPending replays the sessions the round still has to replay.
	ReplayPending(context.Context) (Progress, error)
	// ReconciliationCompleted records that the user plane accepted the
	// Association Update.
	ReconciliationCompleted()
}

// Kind identifies a Report.
type Kind uint8

const (
	// HeartbeatFailed: the heartbeat failed and the loop re-associates.
	HeartbeatFailed Kind = iota + 1
	// AssociateFailed: Association Setup failed; it is retried next tick.
	AssociateFailed
	// Reassociated: the association is back and a new round began.
	Reassociated
	// ReplayIncomplete: some sessions failed to replay and are retried later.
	ReplayIncomplete
	// CompletionFailed: the Association Update failed and is retried later.
	CompletionFailed
	// AssociationLost: the user plane answered "No established PFCP
	// Association" during the round, so the loop sets the association up again.
	AssociationLost
	// Reconciled: every session was replayed and the Association Update sent.
	Reconciled
)

// Report describes one state change of a Loop, for event logs and metrics.
type Report struct {
	Kind Kind
	// Restart is true if the user plane restarted since the last completed
	// reconciliation.
	Restart bool
	// Progress is the latest replay pass.
	Progress Progress
	// Replayed and Present count the sessions the round has replayed and found
	// already present, over all its passes so far.
	Replayed, Present int
	// RetryIn is the delay before the next replay attempt.
	RetryIn time.Duration
	Err     error
}

// DefaultMaxBackoff caps the delay between two replay attempts.
const DefaultMaxBackoff = 30 * time.Second

// Config configures a Loop.
type Config struct {
	Peer     Peer
	Sessions Sessions
	// Name labels log records, for example "SGW-U".
	Name string
	// Interval is the heartbeat period and the first retry delay.
	Interval time.Duration
	// Timeout bounds each heartbeat, Association Setup and Association Update.
	Timeout time.Duration
	// MaxBackoff caps the retry delay; zero selects DefaultMaxBackoff. The
	// delay is never shorter than Interval.
	MaxBackoff time.Duration
	// PeerRestarted reports whether an error says the user plane's Recovery
	// Time Stamp changed.
	PeerRestarted func(error) bool
	Logger        *slog.Logger
	// OnReport, if set, is called from the loop goroutine.
	OnReport func(Report)
	// Now defaults to time.Now.
	Now func() time.Time
}

// Loop sends PFCP heartbeats and, after the association was lost, sets it up
// again and replays sessions until the user plane holds all of them. A
// successful heartbeat never ends a pending round: only a fully replayed round
// followed by an accepted Association Update does.
type Loop struct {
	config      Config
	reassociate bool
	restarted   bool
	pending     atomic.Bool
	attempts    int
	next        time.Time
	// replayed and present total the current round's passes.
	replayed, present int
}

// NewLoop validates config and returns a Loop.
func NewLoop(config Config) (*Loop, error) {
	if config.Peer == nil || config.Sessions == nil {
		return nil, errors.New("pfcp replay: peer and sessions are required")
	}
	if config.Interval <= 0 || config.Timeout <= 0 || config.MaxBackoff < 0 {
		return nil, errors.New("pfcp replay: interval and timeout must be positive")
	}
	if config.MaxBackoff == 0 {
		config.MaxBackoff = DefaultMaxBackoff
	}
	if config.MaxBackoff < config.Interval {
		config.MaxBackoff = config.Interval
	}
	if config.Name == "" {
		config.Name = "user plane"
	}
	if config.PeerRestarted == nil {
		config.PeerRestarted = func(error) bool { return false }
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Loop{config: config}, nil
}

// Pending reports whether a reconciliation round is in progress. It is safe to
// call from any goroutine.
func (l *Loop) Pending() bool { return l.pending.Load() }

// Run calls Tick every Interval until ctx ends.
func (l *Loop) Run(ctx context.Context) {
	ticker := time.NewTicker(l.config.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			l.Tick(ctx)
		case <-ctx.Done():
			return
		}
	}
}

// Tick runs one heartbeat period. Tests call it directly.
func (l *Loop) Tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	if !l.reassociate {
		err := l.call(ctx, l.config.Peer.Heartbeat)
		if err != nil && ctx.Err() == nil {
			l.reassociate = true
			l.restarted = l.restarted || l.config.PeerRestarted(err)
			l.config.Logger.Warn(l.config.Name+" heartbeat failed; entering reconnect path", "error", err, "restart", l.restarted)
			l.report(Report{Kind: HeartbeatFailed, Restart: l.restarted, Err: err})
		}
	}
	if l.reassociate {
		if !l.associate(ctx) {
			return
		}
	}
	if !l.pending.Load() || l.config.Now().Before(l.next) {
		return
	}
	l.replay(ctx)
}

func (l *Loop) associate(ctx context.Context) bool {
	l.config.Peer.MarkUnavailable()
	err := l.call(ctx, l.config.Peer.Associate)
	if l.config.PeerRestarted(err) {
		l.restarted = true
		err = nil
	}
	if err != nil {
		if ctx.Err() == nil {
			l.config.Logger.Warn(l.config.Name+" reassociation failed", "error", err)
			l.report(Report{Kind: AssociateFailed, Restart: l.restarted, Err: err})
		}
		return false
	}
	// Start the round only now. A session created after the new Association
	// Setup was established on this association and needs no replay; one the
	// round still lists is recognised by its probe.
	l.reassociate = false
	l.config.Sessions.BeginReconciliation()
	l.pending.Store(true)
	l.attempts = 0
	l.next = time.Time{}
	l.replayed, l.present = 0, 0
	l.config.Logger.Info(l.config.Name+" association restored; replaying sessions", "restart", l.restarted)
	l.report(Report{Kind: Reassociated, Restart: l.restarted})
	return true
}

func (l *Loop) replay(ctx context.Context) {
	// At most two passes: the round's own, then, after the Association Update,
	// one over the sessions the user plane reported absent.
	for pass := 0; pass < 2; pass++ {
		progress, err := l.config.Sessions.ReplayPending(ctx)
		l.replayed += progress.Replayed
		l.present += progress.Present
		if ctx.Err() != nil {
			return
		}
		if progress.Lost > 0 {
			l.lose(progress, err)
			return
		}
		if progress.Failed > 0 || err != nil {
			delay := l.retry()
			l.config.Logger.Error(l.config.Name+" session reconciliation incomplete",
				"replayed", progress.Replayed, "present", progress.Present, "failed", progress.Failed,
				"pending", progress.Pending, "restart", l.restarted, "retry_in", delay, "error", err)
			l.report(Report{Kind: ReplayIncomplete, Restart: l.restarted, Progress: progress, RetryIn: delay, Err: err})
			return
		}
		if !progress.Completed {
			// Every session the user plane holds has been replayed (the rest it
			// reported absent), so the update cannot delete a live session.
			err := l.call(ctx, l.config.Peer.CompleteReconciliation)
			if ctx.Err() != nil {
				return
			}
			if cause, ok := Cause(err); ok && cause == pfcp.CauseNoAssociation {
				l.lose(progress, err)
				return
			}
			if err != nil {
				delay := l.retry()
				l.config.Logger.Error(l.config.Name+" reconciliation completion failed", "pending", progress.Pending, "retry_in", delay, "error", err)
				l.report(Report{Kind: CompletionFailed, Restart: l.restarted, Progress: progress, RetryIn: delay, Err: err})
				return
			}
			l.config.Sessions.ReconciliationCompleted()
			if progress.Pending > 0 {
				// Replay the sessions the user plane reported absent: they are
				// new sessions to it now.
				continue
			}
		}
		l.pending.Store(false)
		l.config.Logger.Info(l.config.Name+" sessions reconciled", "sessions", l.replayed+l.present, "already_present", l.present, "restart", l.restarted, "attempts", l.attempts+1)
		l.report(Report{Kind: Reconciled, Restart: l.restarted, Progress: progress})
		l.restarted = false
		return
	}
	l.retry()
}

// lose schedules a new Association Setup on the next tick. Heartbeats alone
// would never notice: a user plane answers them without an association.
func (l *Loop) lose(progress Progress, err error) {
	l.reassociate = true
	l.config.Logger.Error(l.config.Name+" association lost during reconciliation; re-associating", "pending", progress.Pending, "error", err)
	l.report(Report{Kind: AssociationLost, Restart: l.restarted, Progress: progress, Err: err})
}

// retry schedules the next replay attempt with exponential backoff from
// Interval up to MaxBackoff and returns the delay.
func (l *Loop) retry() time.Duration {
	l.attempts++
	delay := l.config.Interval
	for step := 1; step < l.attempts && delay < l.config.MaxBackoff; step++ {
		delay *= 2
	}
	delay = min(delay, l.config.MaxBackoff)
	l.next = l.config.Now().Add(delay)
	return delay
}

func (l *Loop) call(ctx context.Context, operation func(context.Context) error) error {
	opCtx, cancel := context.WithTimeout(ctx, l.config.Timeout)
	defer cancel()
	return operation(opCtx)
}

func (l *Loop) report(report Report) {
	if l.config.OnReport != nil {
		report.Replayed, report.Present = l.replayed, l.present
		l.config.OnReport(report)
	}
}
