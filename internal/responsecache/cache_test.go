package responsecache

import (
	"bytes"
	"testing"
	"time"
)

func TestCacheEvictsLeastRecentlyUsedInConstantSpace(t *testing.T) {
	cache := New[string](2, time.Minute)
	cache.Put("first", []byte{1})
	cache.Put("second", []byte{2})
	if _, ok := cache.Get("first"); !ok {
		t.Fatal("first response was not cached")
	}
	cache.Put("third", []byte{3})
	if _, ok := cache.Get("second"); ok {
		t.Fatal("least recently used response was not evicted")
	}
	if cache.Len() != 2 {
		t.Fatalf("cache length = %d, want 2", cache.Len())
	}
}

func TestCacheCopiesWireDataAndExpiresEntries(t *testing.T) {
	cache := New[string](1, time.Millisecond)
	wire := []byte{1, 2, 3}
	cache.Put("key", wire)
	wire[0] = 9
	got, ok := cache.Get("key")
	if !ok || !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("cached response = %v, found=%v", got, ok)
	}
	got[1] = 9
	again, ok := cache.Get("key")
	if !ok || !bytes.Equal(again, []byte{1, 2, 3}) {
		t.Fatalf("cache returned aliased data: %v, found=%v", again, ok)
	}
	time.Sleep(2 * time.Millisecond)
	if _, ok := cache.Get("key"); ok || cache.Len() != 0 {
		t.Fatal("expired response remained in the cache")
	}
}

func TestDisabledCacheNeverStoresResponses(t *testing.T) {
	for _, cache := range []*Cache[string]{New[string](0, time.Minute), New[string](1, 0)} {
		cache.Put("key", []byte{1})
		if _, ok := cache.Get("key"); ok || cache.Len() != 0 {
			t.Fatal("disabled cache stored a response")
		}
	}
}

func TestFullCacheReusesEqualSizedResponseStorage(t *testing.T) {
	cache := New[int](2, time.Minute)
	wire := []byte{4, 5, 6}
	cache.Put(0, wire)
	cache.Put(1, wire)
	key := 1
	allocations := testing.AllocsPerRun(1000, func() {
		key = (key + 1) % 3
		cache.Put(key, wire)
	})
	if allocations > 0.1 {
		t.Fatalf("same-sized new responses in a full cache allocate %.2f objects per insertion", allocations)
	}
	// Both directions keep independent ownership across an eviction.
	wire[0] = 0
	cached, ok := cache.Get(key)
	if !ok || !bytes.Equal(cached, []byte{4, 5, 6}) {
		t.Fatalf("cached response after caller mutation = %v, found=%v", cached, ok)
	}
	cache.Put((key+1)%3, []byte{7, 8, 9})
	cache.Put((key+2)%3, []byte{10})
	if _, found := cache.Get(key); found || !bytes.Equal(cached, []byte{4, 5, 6}) {
		t.Fatal("later eviction kept the old key or mutated a previously returned response")
	}
}
