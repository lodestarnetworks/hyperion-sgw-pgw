package gateway

import (
	"testing"
	"time"
)

func TestDDNGateOnePerUEUnlessHigherPriority(t *testing.T) {
	gate := newDDNGate()
	target := pagingRequestKey{sessionID: 10, ebi: 5}
	now := time.Unix(1_800_000_000, 0)
	const ue, other = 0x1001, 0x1002
	if !gate.admit(ue, target, 9, now) {
		t.Fatal("first DDN for the UE was held")
	}
	if gate.admit(ue, target, 9, now.Add(time.Second)) || gate.admit(ue, target, 12, now.Add(time.Second)) {
		t.Fatal("equal or lower priority data triggered a second DDN")
	}
	if !gate.admit(other, target, 9, now.Add(time.Second)) {
		t.Fatal("another UE was held by this UE's paging")
	}
	if !gate.admit(ue, target, 2, now.Add(2*time.Second)) {
		t.Fatal("higher ARP priority data did not trigger a new DDN")
	}
	if gate.admit(ue, target, 5, now.Add(3*time.Second)) {
		t.Fatal("hold did not adopt the higher priority just notified")
	}
	if !gate.admit(ue, target, 9, now.Add(2*time.Second+ddnHoldTime)) {
		t.Fatal("hold did not expire")
	}
	gate.cancel(ue, now.Add(2*time.Second+ddnHoldTime))
	if !gate.admit(ue, target, 9, now.Add(2*time.Second+ddnHoldTime)) {
		t.Fatal("clear did not end the episode")
	}
}

func TestFailureCannotDiscardDuringOverlappingPages(t *testing.T) {
	gate := newDDNGate()
	target := pagingRequestKey{sessionID: 10, ebi: 5}
	now := time.Now()
	gate.released(1, 30)
	gate.admit(1, target, 9, now)
	gate.admit(1, target, 2, now.Add(time.Second))
	if _, ok := gate.consumeFailure(1, 31, now.Add(2*time.Second)); ok {
		t.Fatal("uncorrelated failure consumed overlapping DDNs")
	}
}

func TestSupersededDDNRejectionDoesNotCancelHigherPriorityHold(t *testing.T) {
	gate := newDDNGate()
	target := pagingRequestKey{sessionID: 10, ebi: 5}
	now := time.Now()
	gate.admit(1, target, 9, now)
	gate.admit(1, target, 2, now.Add(time.Millisecond))
	gate.cancel(1, now)
	if gate.admit(1, target, 8, now.Add(2*time.Millisecond)) {
		t.Fatal("late rejection cancelled another PDN's higher-priority DDN")
	}
}
