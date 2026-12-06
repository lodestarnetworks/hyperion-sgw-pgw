package gateway

import (
	"testing"
	"time"
)

// a procedure that waits on a remote peer for one UE must not
// stall another UE. Keys 1 and 257 shared stripe 1 of the old 256-way lock
// set, so holding 1 delayed 257 for the whole remote wait.
func TestLockSetKeepsUnrelatedKeysIndependent(t *testing.T) {
	var locks lockSet
	unlockA := locks.lock(1)
	other := make(chan struct{})
	go func() {
		locks.lock(257)()
		locks.lockMany([]uint64{257, 513})()
		close(other)
	}()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Fatal("key 257 waited for unrelated key 1")
	}

	same := make(chan struct{})
	go func() {
		locks.lockMany([]uint64{2, 1, 1})()
		close(same)
	}()
	select {
	case <-same:
		t.Fatal("lockMany took key 1 while it was held")
	case <-time.After(50 * time.Millisecond):
	}
	unlockA()
	select {
	case <-same:
	case <-time.After(time.Second):
		t.Fatal("lockMany did not proceed after key 1 was released")
	}
}
