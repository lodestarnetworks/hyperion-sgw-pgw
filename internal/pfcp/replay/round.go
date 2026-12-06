// Package replay brings a user plane back in line with its control plane after
// the PFCP association was lost: an SGW-U or PGW-U restart, or an outage long
// enough for the control plane's heartbeat to fail.
//
// The control plane replays every session it owns as a PFCP Session
// Establishment. A Round remembers which sessions still have to be replayed,
// so a later attempt replays only those. Loop drives the association: it keeps
// the round pending across heartbeats, retries with bounded backoff, and sends
// the reconciliation-complete Association Update only when the user plane
// holds nothing the control plane has not re-affirmed. That update makes the
// user plane delete every session that was not replayed.
package replay

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Outcome is the result of replaying one session.
type Outcome uint8

const (
	// Failed sessions stay pending and are replayed on a later attempt.
	Failed Outcome = iota
	// Replayed sessions were accepted by the user plane.
	Replayed
	// Present sessions were rejected as a duplicate, and a probe confirmed that
	// the user plane still holds them under the UP-SEID the control plane has.
	// That happens when an outage was too short for the user plane to notice:
	// it kept the association, so the replay is a duplicate Establishment.
	Present
	// Absent sessions were rejected with "No established PFCP Association"
	// before the Association Update. The user plane holds no session with that
	// CP-SEID (it deleted them when its grace window expired), so the update
	// cannot delete them. They are replayed again after the update.
	Absent
	// Lost means the user plane answered "No established PFCP Association"
	// after the Association Update: it has no association with this control
	// plane any more, which must set one up again.
	Lost
	// Gone sessions were deleted at the control plane during the round.
	Gone
)

func (o Outcome) String() string {
	switch o {
	case Failed:
		return "failed"
	case Replayed:
		return "replayed"
	case Present:
		return "present"
	case Absent:
		return "absent"
	case Lost:
		return "lost"
	case Gone:
		return "gone"
	default:
		return fmt.Sprintf("outcome(%d)", uint8(o))
	}
}

// Cause returns the PFCP Cause value of a rejected request (TS 29.244 clause
// 8.2.1). The SGW-C and PGW-C PFCP clients return rejections as an error with
// a PFCPCause method.
func Cause(err error) (uint8, bool) {
	var rejected interface{ PFCPCause() uint8 }
	if errors.As(err, &rejected) {
		return rejected.PFCPCause(), true
	}
	return 0, false
}

// Classify maps the error of one replay to an Outcome. completed reports
// whether the user plane has accepted this round's Association Update. probe
// may be nil. It runs only for a "No resources available" rejection, the cause
// both user planes return for an Establishment whose CP-SEID they already
// hold, and it must return nil only if the user plane holds the session under
// the UP-SEID the control plane has.
func Classify(err error, completed bool, probe func() error) Outcome {
	if err == nil {
		return Replayed
	}
	cause, ok := Cause(err)
	if !ok {
		return Failed
	}
	switch cause {
	case pfcp.CauseNoAssociation:
		if completed {
			return Lost
		}
		return Absent
	case pfcp.CauseNoResources:
		if probe != nil && probe() == nil {
			return Present
		}
	}
	return Failed
}

// Round is one reconciliation: the sessions that existed when the association
// was set up again and have not been replayed since. The zero value is an
// inactive round.
type Round struct {
	mu        sync.Mutex
	active    bool
	completed bool
	// pending maps a session ID to whether the user plane reported it absent.
	pending map[uint64]bool
}

// Status describes a round.
type Status struct {
	// Active is true from Begin until the round has neither pending sessions
	// nor an Association Update to send.
	Active bool
	// Completed is true once the user plane accepted the Association Update.
	Completed bool
	// Pending counts the sessions still to replay, Absent included.
	Pending int
	// Absent counts the sessions waiting for the Association Update.
	Absent int
}

// Begin starts a round over ids and discards any previous round.
func (r *Round) Begin(ids []uint64) {
	pending := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		pending[id] = false
	}
	r.mu.Lock()
	r.active, r.completed, r.pending = true, false, pending
	r.mu.Unlock()
}

// Due returns, in ascending order, the sessions to replay now. Before the
// Association Update these are the pending sessions the user plane has not
// reported absent; after it, every pending session.
func (r *Round) Due() (ids []uint64, completed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, absent := range r.pending {
		if r.completed || !absent {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, r.completed
}

// Record applies the outcome of replaying session id.
func (r *Round) Record(id uint64, outcome Outcome) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.pending[id]; !ok {
		return
	}
	switch outcome {
	case Replayed, Present, Gone:
		delete(r.pending, id)
		if r.completed && len(r.pending) == 0 {
			r.active = false
		}
	case Absent:
		if !r.completed {
			r.pending[id] = true
		}
	}
}

// Complete records that the user plane accepted the Association Update. The
// sessions it reported absent become due again.
func (r *Round) Complete() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.active {
		return
	}
	r.completed = true
	for id := range r.pending {
		r.pending[id] = false
	}
	if len(r.pending) == 0 {
		r.active = false
	}
}

// Status returns the round's current state.
func (r *Round) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	status := Status{Active: r.active, Completed: r.completed, Pending: len(r.pending)}
	for _, absent := range r.pending {
		if absent {
			status.Absent++
		}
	}
	return status
}

// Progress summarises one replay pass over a round.
type Progress struct {
	// Attempted counts the sessions this pass replayed.
	Attempted int
	Replayed  int
	Present   int
	Absent    int
	Failed    int
	Lost      int
	Gone      int
	// Pending counts the sessions the round still has to replay after this
	// pass, including those waiting for the Association Update.
	Pending int
	// Completed is true if the Association Update had been accepted before
	// this pass.
	Completed bool
}

// Run replays the round's due sessions, at most workers at a time, and records
// each outcome. It returns an error, with a sample of the failures, when any
// session failed or the user plane reported the association lost.
func (r *Round) Run(ctx context.Context, workers int, replay func(ctx context.Context, id uint64, completed bool) (Outcome, error)) (Progress, error) {
	ids, completed := r.Due()
	progress := Progress{Attempted: len(ids), Completed: completed}
	if workers < 1 {
		workers = 1
	}
	if workers > len(ids) {
		workers = len(ids)
	}
	var mu sync.Mutex
	samples := make([]error, 0, 16)
	record := func(id uint64, outcome Outcome, err error) {
		r.Record(id, outcome)
		mu.Lock()
		defer mu.Unlock()
		switch outcome {
		case Replayed:
			progress.Replayed++
		case Present:
			progress.Present++
		case Absent:
			progress.Absent++
		case Lost:
			progress.Lost++
		case Gone:
			progress.Gone++
		default:
			progress.Failed++
		}
		if (outcome == Failed || outcome == Lost) && err != nil && len(samples) < cap(samples) {
			samples = append(samples, err)
		}
	}
	jobs := make(chan uint64)
	var group sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for id := range jobs {
				outcome, err := replay(ctx, id, completed)
				record(id, outcome, err)
			}
		}()
	}
	queued := 0
feed:
	for _, id := range ids {
		select {
		case jobs <- id:
			queued++
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	group.Wait()
	if queued != len(ids) {
		progress.Failed += len(ids) - queued
		samples = append(samples, ctx.Err())
	}
	progress.Pending = r.Status().Pending
	if progress.Failed == 0 && progress.Lost == 0 {
		return progress, nil
	}
	return progress, fmt.Errorf("%d of %d session replays failed: %w", progress.Failed+progress.Lost, len(ids), errors.Join(samples...))
}
