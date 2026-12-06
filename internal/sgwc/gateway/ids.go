package gateway

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"slices"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/keyedlock"
)

var errIDSpaceExhausted = errors.New("sgwc: tunnel identifier space exhausted")

type idAllocator struct {
	mu    sync.Mutex
	teids map[uint32]struct{}
	seids map[uint64]struct{}
}

func newIDAllocator() *idAllocator {
	return &idAllocator{teids: make(map[uint32]struct{}), seids: make(map[uint64]struct{})}
}

func (a *idAllocator) allocateTEID() (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for attempt := 0; attempt < 512; attempt++ {
		var raw [4]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint32(raw[:])
		if id == 0 {
			continue
		}
		if _, exists := a.teids[id]; exists {
			continue
		}
		a.teids[id] = struct{}{}
		return id, nil
	}
	return 0, errIDSpaceExhausted
}

func (a *idAllocator) allocateSEID() (uint64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for attempt := 0; attempt < 512; attempt++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		id := binary.BigEndian.Uint64(raw[:])
		if id == 0 {
			continue
		}
		if _, exists := a.seids[id]; exists {
			continue
		}
		a.seids[id] = struct{}{}
		return id, nil
	}
	return 0, errIDSpaceExhausted
}

func (a *idAllocator) releaseTEIDs(ids ...uint32) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range ids {
		delete(a.teids, id)
	}
}

func (a *idAllocator) releaseSEID(id uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.seids, id)
}

func (a *idAllocator) reserveTEID(id uint32) bool {
	if id == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.teids[id]; exists {
		return false
	}
	a.teids[id] = struct{}{}
	return true
}

func (a *idAllocator) reserveSEID(id uint64) bool {
	if id == 0 {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.seids[id]; exists {
		return false
	}
	a.seids[id] = struct{}{}
	return true
}

// lockSet serialises work on one exact key: a session ID or a subscriber key.
// It used to stripe keys over 256 mutexes, so a procedure waiting on a remote
// peer (PGW, SGW-U, MME) for one UE also stalled every UE whose key shared the
// stripe, about 1/256 of all subscribers per in-flight request.
// Exact keys confine a wait to the UE whose procedure is waiting; procedures
// for one UE stay serialised (TS 23.401 clause 5.4 handles their collisions).
type lockSet struct {
	keys keyedlock.Set
}

func (s *lockSet) lock(value uint64) func() {
	return s.keys.Lock(value)
}

// lockMany acquires every distinct key in ascending order, so one S11
// procedure can update several PDN contexts atomically, and callers locking
// overlapping sets cannot deadlock against each other.
func (s *lockSet) lockMany(values []uint64) func() {
	if len(values) == 1 {
		return s.keys.Lock(values[0])
	}
	keys := slices.Compact(slices.Sorted(slices.Values(values)))
	unlocks := make([]func(), 0, len(keys))
	for _, key := range keys {
		unlocks = append(unlocks, s.keys.Lock(key))
	}
	return func() {
		for index := len(unlocks) - 1; index >= 0; index-- {
			unlocks[index]()
		}
	}
}
