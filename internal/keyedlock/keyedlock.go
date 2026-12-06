// Package keyedlock provides one mutex per exact key. Unlike the striped
// lock sets used for short critical sections, holding a key here never blocks
// an unrelated key, so it is safe to hold across a remote transaction (for
// example a bearer procedure that waits for paging and the UE).
package keyedlock

import "sync"

type Set struct {
	mu      sync.Mutex
	entries map[uint64]*entry
}

type entry struct {
	mu   sync.RWMutex
	refs int
}

// Lock blocks until key is free and returns its unlock function, which must
// be called exactly once.
func (s *Set) Lock(key uint64) func() {
	return s.acquire(key, false)
}

// RLock allows concurrent readers of the same key. A writer taking Lock
// waits for its readers to finish and excludes new readers until it releases.
func (s *Set) RLock(key uint64) func() {
	return s.acquire(key, true)
}

func (s *Set) acquire(key uint64, shared bool) func() {
	s.mu.Lock()
	if s.entries == nil {
		s.entries = make(map[uint64]*entry)
	}
	current := s.entries[key]
	if current == nil {
		current = &entry{}
		s.entries[key] = current
	}
	current.refs++
	s.mu.Unlock()

	lock, unlock := current.mu.Lock, current.mu.Unlock
	if shared {
		lock, unlock = current.mu.RLock, current.mu.RUnlock
	}
	lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			unlock()
			s.mu.Lock()
			current.refs--
			if current.refs == 0 {
				delete(s.entries, key)
			}
			s.mu.Unlock()
		})
	}
}

// Len reports how many keys are held or awaited, for tests and metrics.
func (s *Set) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries)
}
