package gateway

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/keyedlock"
	"sync"
)

var errIDSpaceExhausted = errors.New("pgwc: identifier space exhausted")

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

func (a *idAllocator) release(teids []uint32, seid uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, teid := range teids {
		delete(a.teids, teid)
	}
	delete(a.seids, seid)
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
// peer (SGW, PGW-U, PCRF) for one UE also stalled every UE whose key shared the
// stripe, about 1/256 of all subscribers per in-flight request.
// Exact keys confine a wait to the UE whose procedure is waiting; procedures
// for one UE stay serialised (TS 23.401 clause 5.4 handles their collisions).
type lockSet struct {
	keys keyedlock.Set
}

func (s *lockSet) lock(value uint64) func() {
	return s.keys.Lock(value)
}
