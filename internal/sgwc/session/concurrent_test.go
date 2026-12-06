package session

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// gatedPersister holds the record of each PDN whose S11 TEID is listed until
// that TEID's gate is released, and fails it with the gate's error.
type gatedPersister struct {
	mu      sync.Mutex
	hold    map[uint32]chan error
	entered chan uint32
}

func newGatedPersister(s11 ...uint32) *gatedPersister {
	p := &gatedPersister{hold: make(map[uint32]chan error), entered: make(chan uint32, 32)}
	for _, teid := range s11 {
		p.hold[teid] = make(chan error, 1)
	}
	return p
}

func (p *gatedPersister) gate(teid uint32) error {
	p.mu.Lock()
	gate := p.hold[teid]
	p.mu.Unlock()
	if gate == nil {
		return nil
	}
	// Only signal a held record. An earlier ungated Create on this same
	// TEID must not satisfy await before the relocation owns the context.
	p.entered <- teid
	return <-gate
}

func (p *gatedPersister) Commit(previous, next *Session) error {
	current := next
	if current == nil {
		current = previous
	}
	return p.gate(current.S11Control.TEID)
}

func (p *gatedPersister) CommitRelocation(previous, _ []Session) error {
	return p.gate(previous[0].S11Control.TEID)
}

func (p *gatedPersister) await(t *testing.T, teid uint32) {
	t.Helper()
	for deadline := time.After(time.Second); ; {
		select {
		case got := <-p.entered:
			if got == teid {
				return
			}
		case <-deadline:
			t.Fatalf("record for S11 TEID %d never started", teid)
		}
	}
}

// ue builds a PDN of its own subscriber, S11 context and SEIDs.
func ue(teid uint32) Session {
	candidate := validSession(teid)
	candidate.SubscriberKey = fmt.Sprintf("subscriber-hash-%d", teid)
	return candidate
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
		t.Fatalf("%s is blocked behind another UE's durable record", what)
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

// The SGW-C store held its lock across each PDN's fsync-before-acknowledgement
// record, so one slow fsync held back every other UE's Create Session,
// Modify Bearer and Delete Session.
func TestIndependentUEsRecordConcurrently(t *testing.T) {
	persister := newGatedPersister(100)
	store := NewStoreWithPersister(10, persister)
	first := createAsync(store, ue(100))
	persister.await(t, 100)

	second := finishes(t, createAsync(store, ue(200)), "another UE's Create Session")
	if second.err != nil {
		t.Fatal(second.err)
	}
	if store.Count() != 1 {
		t.Fatalf("a PDN was published before its record was durable: count %d", store.Count())
	}
	modified := make(chan error, 1)
	go func() {
		_, err := store.Update(second.session.ID, second.session.Revision, func(candidate *Session) error {
			candidate.State = StateActive
			return nil
		})
		modified <- err
	}()
	if err := finishes(t, modified, "another UE's Modify Bearer"); err != nil {
		t.Fatal(err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- store.Delete(second.session.ID, second.session.Revision+1) }()
	if err := finishes(t, deleted, "another UE's Delete Session"); err != nil {
		t.Fatal(err)
	}
	persister.hold[100] <- nil
	if result := finishes(t, first, "the held creation"); result.err != nil || result.session.Revision != 1 {
		t.Fatalf("held creation = %+v", result)
	}
}

// One UE's PDNs share an S11 context, so they keep the order of one lock: a
// second PDN waits for the first's record and is then checked against it.
func TestSameUEPDNsWaitForTheRecord(t *testing.T) {
	persister := newGatedPersister(100)
	store := NewStoreWithPersister(10, persister)
	first := createAsync(store, ue(100))
	persister.await(t, 100)

	ims := ue(100)
	ims.APN = "ims"
	ims.S5Control.TEID++
	ims.PFCPControlSEID++
	ims.PFCPUserSEID++
	ims.Bearers = map[uint8]Bearer{6: {EBI: 6, QCI: 5, Default: true, State: BearerPending}}
	overlapping := ue(100)
	overlapping.APN = "ims"
	overlapping.S5Control.TEID += 2
	overlapping.PFCPControlSEID += 2
	overlapping.PFCPUserSEID += 2
	second := createAsync(store, ims)
	third := createAsync(store, overlapping) // reuses EBI 5 of the first PDN
	stillWaiting(t, second, "a second PDN of the same UE")
	stillWaiting(t, third, "an overlapping PDN of the same UE")

	persister.hold[100] <- nil
	if result := finishes(t, first, "the held creation"); result.err != nil {
		t.Fatal(result.err)
	}
	// The IMS PDN records next under the same gate.
	go func() { persister.hold[100] <- nil }()
	results := []createResult{finishes(t, second, "the second PDN"), finishes(t, third, "the overlapping PDN")}
	accepted, duplicates := 0, 0
	for _, result := range results {
		switch {
		case result.err == nil:
			accepted++
		case errors.Is(result.err, ErrDuplicate):
			duplicates++
		default:
			t.Fatalf("waiting PDN returned %v", result.err)
		}
	}
	if accepted != 1 || duplicates != 1 || store.Count() != 2 {
		t.Fatalf("accepted %d, duplicates %d, count %d; want the IMS PDN only", accepted, duplicates, store.Count())
	}
}

func TestRelocationWaitsForItsContextOnly(t *testing.T) {
	persister := newGatedPersister()
	store := NewStoreWithPersister(10, persister)
	moving, err := store.Create(ue(100))
	if err != nil {
		t.Fatal(err)
	}
	persister.mu.Lock()
	persister.hold[100] = make(chan error, 1)
	persister.mu.Unlock()
	relocated := make(chan error, 1)
	go func() {
		endpoint := moving.MMEControl
		endpoint.TEID++
		relocated <- store.RelocateMME([]Session{moving}, endpoint, nil)
	}()
	persister.await(t, 100)
	if result := finishes(t, createAsync(store, ue(200)), "another UE's Create Session"); result.err != nil {
		t.Fatal(result.err)
	}
	modified := make(chan error, 1)
	go func() {
		_, err := store.Update(moving.ID, moving.Revision, func(candidate *Session) error {
			candidate.State = StateActive
			return nil
		})
		modified <- err
	}()
	stillWaiting(t, modified, "a Modify Bearer of the relocating context")
	persister.hold[100] <- nil
	if err := finishes(t, relocated, "the relocation"); err != nil {
		t.Fatal(err)
	}
	if err := finishes(t, modified, "the waiting Modify Bearer"); !errors.Is(err, ErrConflict) {
		t.Fatalf("a modification of the pre-relocation revision returned %v", err)
	}
}
