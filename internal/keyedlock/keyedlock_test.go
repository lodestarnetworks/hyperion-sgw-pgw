package keyedlock

import (
	"sync"
	"testing"
	"time"
)

func TestKeysAreIndependentAndExclusive(t *testing.T) {
	var set Set
	unlockA := set.Lock(1)
	other := make(chan struct{})
	go func() { set.Lock(2)(); close(other) }()
	select {
	case <-other:
	case <-time.After(time.Second):
		t.Fatal("holding key 1 blocked key 2")
	}
	same := make(chan struct{})
	go func() { set.Lock(1)(); close(same) }()
	select {
	case <-same:
		t.Fatal("key 1 was not exclusive")
	case <-time.After(50 * time.Millisecond):
	}
	unlockA()
	unlockA() // idempotent
	<-same
	if set.Len() != 0 {
		t.Fatalf("entries leaked: %d", set.Len())
	}
}

func TestConcurrentCountersStayConsistent(t *testing.T) {
	var set Set
	var wg sync.WaitGroup
	counts := make([]int, 4)
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(key int) {
			defer wg.Done()
			unlock := set.Lock(uint64(key))
			counts[key]++
			unlock()
		}(i % 4)
	}
	wg.Wait()
	for key, count := range counts {
		if count != 100 {
			t.Fatalf("key %d count %d", key, count)
		}
	}
	if set.Len() != 0 {
		t.Fatalf("entries leaked: %d", set.Len())
	}
}

func TestExclusiveOwnerWaitsForAllReadersOfItsKey(t *testing.T) {
	var set Set
	const key = 17
	first := set.RLock(key)
	second := set.RLock(key)
	written := make(chan struct{})
	go func() {
		set.Lock(key)()
		close(written)
	}()
	// A different UE continues while this key has a pending writer.
	set.Lock(key + 1)()
	first()
	select {
	case <-written:
		t.Fatal("exclusive ownership passed a remaining reader")
	case <-time.After(50 * time.Millisecond):
	}
	second()
	select {
	case <-written:
	case <-time.After(time.Second):
		t.Fatal("exclusive ownership did not pass after the last reader")
	}
	if n := set.Len(); n != 0 {
		t.Fatalf("%d owner keys leaked", n)
	}
}
