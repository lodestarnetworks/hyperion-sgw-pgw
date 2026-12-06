package replay

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// rejected stands in for the PFCP clients' rejection errors.
type rejected uint8

func (r rejected) Error() string    { return fmt.Sprintf("request rejected: cause %d", uint8(r)) }
func (r rejected) PFCPCause() uint8 { return uint8(r) }

func TestClassify(t *testing.T) {
	wrapped := func(cause uint8) error {
		return fmt.Errorf("session 7 replay: %w", fmt.Errorf("establish PFCP session: %w", rejected(cause)))
	}
	probeOK := func() error { return nil }
	probeMissing := func() error { return rejected(pfcp.CauseSessionNotFound) }
	for _, test := range []struct {
		name      string
		err       error
		completed bool
		probe     func() error
		want      Outcome
		probed    bool
	}{
		{name: "accepted", want: Replayed},
		{name: "timeout", err: context.DeadlineExceeded, probe: probeOK, want: Failed},
		{name: "no association before update", err: wrapped(pfcp.CauseNoAssociation), probe: probeOK, want: Absent},
		{name: "no association after update", err: wrapped(pfcp.CauseNoAssociation), completed: true, probe: probeOK, want: Lost},
		{name: "duplicate confirmed by probe", err: wrapped(pfcp.CauseNoResources), probe: probeOK, want: Present, probed: true},
		{name: "duplicate confirmed after update", err: wrapped(pfcp.CauseNoResources), completed: true, probe: probeOK, want: Present, probed: true},
		{name: "no resources and not held", err: wrapped(pfcp.CauseNoResources), probe: probeMissing, want: Failed, probed: true},
		{name: "no resources without probe", err: wrapped(pfcp.CauseNoResources), want: Failed},
		{name: "rule creation failure", err: wrapped(pfcp.CauseRuleCreationFailure), probe: probeOK, want: Failed},
		{name: "request rejected", err: wrapped(pfcp.CauseRequestRejected), probe: probeOK, want: Failed},
	} {
		t.Run(test.name, func(t *testing.T) {
			probed := false
			var probe func() error
			if test.probe != nil {
				probe = func() error { probed = true; return test.probe() }
			}
			if got := Classify(test.err, test.completed, probe); got != test.want {
				t.Fatalf("Classify = %s, want %s", got, test.want)
			}
			if probed != test.probed {
				t.Fatalf("probed = %v, want %v", probed, test.probed)
			}
		})
	}
	if cause, ok := Cause(wrapped(pfcp.CauseSystemFailure)); !ok || cause != pfcp.CauseSystemFailure {
		t.Fatalf("Cause = %d, %v", cause, ok)
	}
	if _, ok := Cause(errors.New("plain")); ok {
		t.Fatal("Cause found a cause in a plain error")
	}
}

func TestRoundAbsentSessionsWaitForAssociationUpdate(t *testing.T) {
	var round Round
	if status := round.Status(); status.Active {
		t.Fatalf("zero round is active: %+v", status)
	}
	round.Begin([]uint64{3, 1, 2})
	due, completed := round.Due()
	if !reflect.DeepEqual(due, []uint64{1, 2, 3}) || completed {
		t.Fatalf("due = %v completed = %v", due, completed)
	}
	round.Record(1, Replayed)
	round.Record(2, Absent)
	round.Record(3, Failed)
	round.Record(99, Replayed) // not in the round
	if due, _ := round.Due(); !reflect.DeepEqual(due, []uint64{3}) {
		t.Fatalf("due after first pass = %v", due)
	}
	if status := round.Status(); status != (Status{Active: true, Pending: 2, Absent: 1}) {
		t.Fatalf("status = %+v", status)
	}
	round.Record(3, Present)
	if due, _ := round.Due(); len(due) != 0 {
		t.Fatalf("absent session due before the update: %v", due)
	}
	round.Complete()
	due, completed = round.Due()
	if !reflect.DeepEqual(due, []uint64{2}) || !completed {
		t.Fatalf("due after update = %v completed = %v", due, completed)
	}
	if status := round.Status(); status != (Status{Active: true, Completed: true, Pending: 1}) {
		t.Fatalf("status after update = %+v", status)
	}
	round.Record(2, Absent) // ignored once completed: the session stays due
	if due, _ := round.Due(); !reflect.DeepEqual(due, []uint64{2}) {
		t.Fatalf("due = %v", due)
	}
	round.Record(2, Replayed)
	if status := round.Status(); status != (Status{Completed: true}) {
		t.Fatalf("finished status = %+v", status)
	}

	round.Begin([]uint64{8})
	if status := round.Status(); status != (Status{Active: true, Pending: 1}) {
		t.Fatalf("new round status = %+v", status)
	}
	round.Begin(nil)
	round.Complete()
	if status := round.Status(); status.Active || !status.Completed {
		t.Fatalf("empty round after update = %+v", status)
	}
}

func TestRoundRunReplaysOnlyPendingSessions(t *testing.T) {
	var round Round
	ids := make([]uint64, 20)
	for index := range ids {
		ids[index] = uint64(index + 1)
	}
	round.Begin(ids)
	var mu sync.Mutex
	attempts := map[uint64]int{}
	replay := func(_ context.Context, id uint64, completed bool) (Outcome, error) {
		mu.Lock()
		attempts[id]++
		attempt := attempts[id]
		mu.Unlock()
		if completed {
			return Failed, errors.New("unexpected completed round")
		}
		if id%2 == 0 && attempt == 1 {
			return Failed, fmt.Errorf("session %d replay: %w", id, rejected(pfcp.CauseRequestRejected))
		}
		return Replayed, nil
	}
	progress, err := round.Run(context.Background(), 4, replay)
	if err == nil || !strings.Contains(err.Error(), "10 of 20 session replays failed") || !strings.Contains(err.Error(), "cause 64") {
		t.Fatalf("first pass error = %v", err)
	}
	if progress != (Progress{Attempted: 20, Replayed: 10, Failed: 10, Pending: 10}) {
		t.Fatalf("first pass = %+v", progress)
	}
	progress, err = round.Run(context.Background(), 4, replay)
	if err != nil || progress != (Progress{Attempted: 10, Replayed: 10}) {
		t.Fatalf("second pass = %+v, %v", progress, err)
	}
	for _, id := range ids {
		want := 1
		if id%2 == 0 {
			want = 2
		}
		if attempts[id] != want {
			t.Fatalf("session %d replayed %d times, want %d", id, attempts[id], want)
		}
	}
	progress, err = round.Run(context.Background(), 4, replay)
	if err != nil || progress != (Progress{}) {
		t.Fatalf("empty pass = %+v, %v", progress, err)
	}
}

func TestRoundRunCountsUnqueuedSessionsWhenCancelled(t *testing.T) {
	var round Round
	round.Begin([]uint64{1, 2, 3})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	progress, err := round.Run(ctx, 1, func(ctx context.Context, _ uint64, _ bool) (Outcome, error) {
		if err := ctx.Err(); err != nil {
			return Failed, err
		}
		return Replayed, nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
	if progress != (Progress{Attempted: 3, Failed: 3, Pending: 3}) {
		t.Fatalf("progress = %+v", progress)
	}
}
