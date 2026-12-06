package rules

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// gatedPersister holds the record of each session listed in hold until that
// session's gate is released, and fails it with the gate's error.
type gatedPersister struct {
	mu      sync.Mutex
	hold    map[uint64]chan error
	entered chan uint64
	records []uint64
}

func newGatedPersister(held ...uint64) *gatedPersister {
	p := &gatedPersister{hold: make(map[uint64]chan error), entered: make(chan uint64, 16)}
	for _, upSEID := range held {
		p.hold[upSEID] = make(chan error, 1)
	}
	return p
}

func (p *gatedPersister) Commit(previous, next *Session) error {
	current := next
	if current == nil {
		current = previous
	}
	p.mu.Lock()
	gate := p.hold[current.UPSEID]
	p.mu.Unlock()
	p.entered <- current.UPSEID
	if gate != nil {
		if err := <-gate; err != nil {
			return err
		}
	}
	p.mu.Lock()
	p.records = append(p.records, current.UPSEID)
	p.mu.Unlock()
	return nil
}

func (p *gatedPersister) release(upSEID uint64, err error) { p.hold[upSEID] <- err }

func awaitEntered(t *testing.T, p *gatedPersister, want uint64) {
	t.Helper()
	select {
	case got := <-p.entered:
		if got != want {
			t.Fatalf("record for session %d started, want %d", got, want)
		}
	case <-time.After(time.Second):
		t.Fatalf("record for session %d never started", want)
	}
}

func finishes[T any](t *testing.T, result <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(time.Second):
		t.Fatalf("%s is blocked behind another session's durable record", what)
	}
	panic("unreachable")
}

func blocked[T any](t *testing.T, result <-chan T, what string) {
	t.Helper()
	select {
	case value := <-result:
		t.Fatalf("%s finished while a transition on the same keys was in flight: %v", what, value)
	case <-time.After(50 * time.Millisecond):
	}
}

type createResult struct {
	session Session
	err     error
}

func createAsync(store *Store, candidate Session) <-chan createResult {
	result := make(chan createResult, 1)
	go func() {
		session, err := store.Create(candidate)
		result <- createResult{session, err}
	}()
	return result
}

// The PGW-U wrote every session's fsync-before-acknowledgement record while
// holding the store lock, so one slow fsync held back every other PFCP
// establishment, modification and deletion.
func TestIndependentSessionsRecordConcurrently(t *testing.T) {
	persister := newGatedPersister(201)
	store := NewStoreWithParticipants(10, nil, persister)
	first := createAsync(store, testSession(1))
	awaitEntered(t, persister, 201)

	second := finishes(t, createAsync(store, testSession(2)), "an independent creation")
	if second.err != nil {
		t.Fatal(second.err)
	}
	if _, ok := store.FindByUPSEID(201); ok || store.Count() != 1 {
		t.Fatalf("a session was published before its record was durable: count %d", store.Count())
	}
	updated := make(chan error, 1)
	go func() {
		_, err := store.Update(second.session.UPSEID, second.session.Revision, func(candidate *Session) error {
			candidate.MaxDownlinkBitsPerSecond = 1_000_000
			return nil
		})
		updated <- err
	}()
	awaitEntered(t, persister, 202)
	if err := finishes(t, updated, "an independent modification"); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- store.Delete(second.session.UPSEID, second.session.Revision+1) }()
	awaitEntered(t, persister, 202)
	if err := finishes(t, deleted, "an independent deletion"); err != nil {
		t.Fatal(err)
	}

	persister.release(201, nil)
	if result := finishes(t, first, "the held creation"); result.err != nil || result.session.Revision != 1 {
		t.Fatalf("held creation = %+v", result)
	}
	if _, ok := store.FindByUPSEID(201); !ok || store.Count() != 1 {
		t.Fatalf("held creation not published: count %d", store.Count())
	}
}

// Transitions that share a session, control SEID, UE address or TEID keep
// the order of one lock: the later one waits and then sees the outcome.
func TestOverlappingTransitionsWaitForTheRecord(t *testing.T) {
	persister := newGatedPersister(201)
	store := NewStoreWithParticipants(10, nil, persister)
	first := createAsync(store, testSession(1))
	awaitEntered(t, persister, 201)

	sameAddress := testSession(2)
	sameAddress.UEIPv4 = testSession(1).UEIPv4
	sameTEID := testSession(3)
	sameTEID.Local.TEID = testSession(1).Local.TEID
	sameControl := testSession(4)
	sameControl.CPSEID = testSession(1).CPSEID
	conflicts := []<-chan createResult{createAsync(store, sameAddress), createAsync(store, sameTEID), createAsync(store, sameControl)}
	updated := make(chan error, 1)
	go func() {
		_, err := store.Update(201, 1, func(candidate *Session) error {
			candidate.MaxUplinkBitsPerSecond = 2_000_000
			return nil
		})
		updated <- err
	}()
	for _, conflict := range conflicts {
		blocked(t, conflict, "a creation reusing an in-flight session's key")
	}
	blocked(t, updated, "a modification of an in-flight session")

	persister.release(201, nil)
	// The modification records next, before or after the waiting creations
	// see the published keys; either way they then find them taken.
	go persister.release(201, nil)
	if result := finishes(t, first, "the held creation"); result.err != nil {
		t.Fatal(result.err)
	}
	for _, conflict := range conflicts {
		if result := finishes(t, conflict, "a waiting creation"); !errors.Is(result.err, ErrDuplicate) {
			t.Fatalf("a creation reusing a published key returned %v", result.err)
		}
	}
	if err := finishes(t, updated, "the waiting modification"); err != nil {
		t.Fatal(err)
	}
	if current, _ := store.FindByUPSEID(201); current.Revision != 2 || current.MaxUplinkBitsPerSecond != 2_000_000 {
		t.Fatalf("modification after the creation = %+v", current)
	}
}

func TestInFlightCreationsCountAgainstCapacity(t *testing.T) {
	persister := newGatedPersister(201)
	store := NewStoreWithParticipants(1, nil, persister)
	first := createAsync(store, testSession(1))
	awaitEntered(t, persister, 201)
	if _, err := store.Create(testSession(2)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("creation beyond capacity during an in-flight creation returned %v", err)
	}
	persister.release(201, nil)
	if result := finishes(t, first, "the held creation"); result.err != nil {
		t.Fatal(result.err)
	}
}

func TestFailedRecordRollsBackOnlyItsSession(t *testing.T) {
	persister := newGatedPersister(201)
	applier := &recordingApplier{}
	store := NewStoreWithParticipants(10, applier, persister)
	first := createAsync(store, testSession(1))
	awaitEntered(t, persister, 201)
	if result := finishes(t, createAsync(store, testSession(2)), "an independent creation"); result.err != nil {
		t.Fatal(result.err)
	}
	waiting := createAsync(store, func() Session { s := testSession(3); s.UEIPv4 = testSession(1).UEIPv4; return s }())
	blocked(t, waiting, "a creation reusing the in-flight address")

	failure := errors.New("disk full")
	persister.release(201, failure)
	if result := finishes(t, first, "the failed creation"); !errors.Is(result.err, ErrPersistence) {
		t.Fatalf("failed record returned %v", result.err)
	}
	if applier.previous == nil || applier.previous.UPSEID != 201 || applier.next != nil {
		t.Fatalf("rollback applied previous=%+v next=%+v", applier.previous, applier.next)
	}
	if result := finishes(t, waiting, "the waiting creation"); !errors.Is(result.err, ErrPoisoned) {
		t.Fatalf("creation after a failed record returned %v", result.err)
	}
	if _, ok := store.FindByUPSEID(202); !ok {
		t.Fatal("the independent session was lost")
	}
	if _, ok := store.FindByUPSEID(201); ok {
		t.Fatal("the failed session was published")
	}
}
