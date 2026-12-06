// Package claims orders a store's transitions whose durable record is
// written outside the store's lock.
//
// A store validates a transition under its lock, takes a claim on every key
// the transition adds, changes or removes, and releases the lock while the
// record is written. A later transition that needs a claimed key waits for
// the claim to settle and then re-reads the committed state. Transitions that
// share a key therefore keep the order of one lock, while transitions on
// unrelated keys write their records concurrently and can share fsyncs.
package claims

// Set holds the in-flight transitions by every key they claim. It has no
// lock of its own: the owning store calls it while holding its lock. Keys
// must be comparable; distinct key kinds should use distinct named types.
type Set struct {
	holders map[any]*Claim
}

// Claim is one in-flight transition.
type Claim struct {
	keys []any
	done chan struct{}
}

// Done is closed when the transition has settled: published or abandoned.
func (c *Claim) Done() <-chan struct{} { return c.done }

// Holder returns the in-flight transition that claims any of keys, or nil.
func (s *Set) Holder(keys []any) *Claim {
	if len(s.holders) == 0 {
		return nil
	}
	for _, key := range keys {
		if held := s.holders[key]; held != nil {
			return held
		}
	}
	return nil
}

// Take claims keys for one transition. The caller has held its lock since
// Holder last returned nil for them.
func (s *Set) Take(keys []any) *Claim {
	if s.holders == nil {
		s.holders = make(map[any]*Claim)
	}
	held := &Claim{keys: keys, done: make(chan struct{})}
	for _, key := range keys {
		s.holders[key] = held
	}
	return held
}

// Release forgets a settled transition's keys and wakes every waiter.
func (s *Set) Release(held *Claim) {
	for _, key := range held.keys {
		if s.holders[key] == held {
			delete(s.holders, key)
		}
	}
	close(held.done)
}

// Len reports the number of claimed keys.
func (s *Set) Len() int { return len(s.holders) }
