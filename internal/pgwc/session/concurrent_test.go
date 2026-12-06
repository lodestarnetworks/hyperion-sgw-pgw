package session

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// gatedPersister holds the record of each PDN whose subscriber is listed
// until that subscriber's gate is released, and fails it with the gate's
// error.
type gatedPersister struct {
	mu      sync.Mutex
	hold    map[string]chan error
	entered chan string
}

func newGatedPersister(subscribers ...string) *gatedPersister {
	p := &gatedPersister{hold: make(map[string]chan error), entered: make(chan string, 32)}
	for _, subscriber := range subscribers {
		p.hold[subscriber] = make(chan error, 1)
	}
	return p
}

func (p *gatedPersister) Commit(previous, next *Session) error {
	current := next
	if current == nil {
		current = previous
	}
	p.mu.Lock()
	gate := p.hold[current.SubscriberKey]
	p.mu.Unlock()
	p.entered <- current.SubscriberKey
	if gate != nil {
		return <-gate
	}
	return nil
}

func (p *gatedPersister) await(t *testing.T, subscriber string) {
	t.Helper()
	for deadline := time.After(time.Second); ; {
		select {
		case got := <-p.entered:
			if got == subscriber {
				return
			}
		case <-deadline:
			t.Fatalf("record for %s never started", subscriber)
		}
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

func finishes[T any](t *testing.T, result <-chan T, what string) T {
	t.Helper()
	select {
	case value := <-result:
		return value
	case <-time.After(time.Second):
		t.Fatalf("%s is blocked behind another PDN's durable record", what)
	}
	panic("unreachable")
}

func stillWaiting[T any](t *testing.T, result <-chan T, what string) {
	t.Helper()
	select {
	case value := <-result:
		t.Fatalf("%s finished while a transition on the same keys was in flight: %v", what, value)
	case <-time.After(50 * time.Millisecond):
	}
}

// The PGW-C store held its lock across each PDN's fsync-before-acknowledgement
// record, so one slow fsync held back every other Create Session, Modify
// Bearer and Delete Session of the APN.
func TestIndependentPDNsRecordConcurrently(t *testing.T) {
	held := testSession(1)
	persister := newGatedPersister(held.SubscriberKey)
	store := NewStoreWithPersister(10, persister)
	first := createAsync(store, held)
	persister.await(t, held.SubscriberKey)

	second := finishes(t, createAsync(store, testSession(2)), "an independent Create Session")
	if second.err != nil {
		t.Fatal(second.err)
	}
	if store.Count() != 1 {
		t.Fatalf("a PDN was published before its record was durable: count %d", store.Count())
	}
	updated := make(chan error, 1)
	go func() {
		_, err := store.Update(second.session.ID, second.session.Revision, func(candidate *Session) error {
			candidate.APNAMBRUplinkBPS = 50_000_000
			return nil
		})
		updated <- err
	}()
	if err := finishes(t, updated, "an independent modification"); err != nil {
		t.Fatal(err)
	}
	if err := finishes(t, func() <-chan error {
		result := make(chan error, 1)
		go func() { result <- store.Delete(second.session.ID, second.session.Revision+1) }()
		return result
	}(), "an independent deletion"); err != nil {
		t.Fatal(err)
	}

	persister.hold[held.SubscriberKey] <- nil
	if result := finishes(t, first, "the held creation"); result.err != nil || result.session.Revision != 1 {
		t.Fatalf("held creation = %+v", result)
	}
	if store.Count() != 1 {
		t.Fatalf("held creation not published: count %d", store.Count())
	}
}

// PDNs that share an owner, UE address, control TEID or PFCP SEID keep the
// order of one lock: the later one waits and then sees the outcome.
func TestOverlappingPDNsWaitForTheRecord(t *testing.T) {
	held := testSession(1)
	persister := newGatedPersister(held.SubscriberKey)
	store := NewStoreWithPersister(10, persister)
	first := createAsync(store, held)
	persister.await(t, held.SubscriberKey)

	sameOwner := testSession(1)
	sameOwner.UEIPv4 = testSession(5).UEIPv4
	sameOwner.PGWControl, sameOwner.PFCPControlSEID = testSession(5).PGWControl, testSession(5).PFCPControlSEID
	sameAddress := testSession(2)
	sameAddress.UEIPv4 = held.UEIPv4
	sameControl := testSession(3)
	sameControl.PGWControl = held.PGWControl
	samePFCP := testSession(4)
	samePFCP.PFCPControlSEID = held.PFCPControlSEID
	conflicts := []<-chan createResult{createAsync(store, sameOwner), createAsync(store, sameAddress), createAsync(store, sameControl), createAsync(store, samePFCP)}
	for _, conflict := range conflicts {
		stillWaiting(t, conflict, "a Create Session reusing an in-flight PDN's key")
	}
	persister.hold[held.SubscriberKey] <- nil
	if result := finishes(t, first, "the held creation"); result.err != nil {
		t.Fatal(result.err)
	}
	for _, conflict := range conflicts {
		if result := finishes(t, conflict, "a waiting creation"); !errors.Is(result.err, ErrDuplicate) {
			t.Fatalf("a creation reusing a published key returned %v", result.err)
		}
	}
}

func TestFailedPDNRecordPoisonsAfterWaitersSettle(t *testing.T) {
	held := testSession(1)
	persister := newGatedPersister(held.SubscriberKey)
	store := NewStoreWithPersister(10, persister)
	first := createAsync(store, held)
	persister.await(t, held.SubscriberKey)
	if result := finishes(t, createAsync(store, testSession(2)), "an independent creation"); result.err != nil {
		t.Fatal(result.err)
	}
	sameAddress := testSession(3)
	sameAddress.UEIPv4 = held.UEIPv4
	waiting := createAsync(store, sameAddress)
	stillWaiting(t, waiting, "a creation reusing the in-flight address")
	persister.hold[held.SubscriberKey] <- errors.New("disk full")
	if result := finishes(t, first, "the failed creation"); !errors.Is(result.err, ErrPersistence) {
		t.Fatalf("failed record returned %v", result.err)
	}
	if result := finishes(t, waiting, "the waiting creation"); !errors.Is(result.err, ErrPoisoned) {
		t.Fatalf("creation after a failed record returned %v", result.err)
	}
	if store.Count() != 1 {
		t.Fatalf("count %d after one failed and one durable creation", store.Count())
	}
}

func TestInFlightPDNsCountAgainstCapacity(t *testing.T) {
	held := testSession(1)
	persister := newGatedPersister(held.SubscriberKey)
	store := NewStoreWithPersister(1, persister)
	first := createAsync(store, held)
	persister.await(t, held.SubscriberKey)
	if _, err := store.Create(testSession(2)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("creation beyond capacity during an in-flight creation returned %v", err)
	}
	persister.hold[held.SubscriberKey] <- nil
	if result := finishes(t, first, "the held creation"); result.err != nil {
		t.Fatal(result.err)
	}
}
