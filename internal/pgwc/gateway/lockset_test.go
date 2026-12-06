package gateway

import (
	"testing"
	"time"
)

// keys 1 and 257 shared a stripe of the old 256-way lock set, so
// one UE's remote wait (SGW, PGW-U, PCRF) stalled the other UE.
func TestLockSetKeepsUnrelatedKeysIndependent(t *testing.T) {
	var locks lockSet
	unlockA := locks.lock(1)
	defer unlockA()
	other := make(chan struct{})
	go func() {
		locks.lock(257)()
		close(other)
	}()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Fatal("key 257 waited for unrelated key 1")
	}
	same := make(chan struct{})
	go func() {
		locks.lock(1)()
		close(same)
	}()
	select {
	case <-same:
		t.Fatal("key 1 was taken twice")
	case <-time.After(50 * time.Millisecond):
	}
}
