package pathmgmt

import (
	"context"
	"sync"
	"time"
)

// Releaser times the maximum path failure duration of TS 23.007 clause 20. A
// node may keep the PDN connections behind a failed GTP-C path for an operator
// configured time and release them if the path has not recovered by then.
//
// Echo path management reports every path transition to Changed. A failure
// starts the peer's timer and a recovery cancels it. When a timer expires for
// a failure still in progress, the release function runs in the serving
// context. A release that reports itself incomplete is retried after the same
// duration while the path stays down.
type Releaser[K comparable] struct {
	after   time.Duration
	release func(context.Context, K) bool

	mu  sync.Mutex
	ctx context.Context
	// down holds the generation of each peer whose path is currently failed.
	down map[K]uint64
	next uint64
}

// NewReleaser returns nil when after is not positive. A nil Releaser ignores
// every transition, so failed paths only raise the alarm.
func NewReleaser[K comparable](after time.Duration, release func(context.Context, K) bool) *Releaser[K] {
	if after <= 0 || release == nil {
		return nil
	}
	return &Releaser[K]{after: after, release: release, down: make(map[K]uint64)}
}

// Start gives the releaser the serving context. Releases run in it, and none
// starts after it ends.
func (r *Releaser[K]) Start(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ctx = ctx
	r.mu.Unlock()
}

// Changed receives a path transition for key.
func (r *Releaser[K]) Changed(key K, up bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if up {
		delete(r.down, key)
		return
	}
	if _, failed := r.down[key]; failed {
		return
	}
	r.next++
	r.down[key] = r.next
	r.armLocked(key, r.next)
}

func (r *Releaser[K]) armLocked(key K, generation uint64) {
	time.AfterFunc(r.after, func() { r.expire(key, generation) })
}

// expire releases the peer's PDN connections if the same failure is still in
// progress. A recovery, or a recovery followed by a new failure, makes the
// timer stale.
func (r *Releaser[K]) expire(key K, generation uint64) {
	r.mu.Lock()
	ctx := r.ctx
	current, failed := r.down[key]
	r.mu.Unlock()
	if !failed || current != generation || ctx == nil || ctx.Err() != nil {
		return
	}
	complete := r.release(ctx, key)
	r.mu.Lock()
	defer r.mu.Unlock()
	if current, failed := r.down[key]; !failed || current != generation {
		return
	}
	if complete {
		// Nothing is left behind this path. Once the peer serves PDN
		// connections again, a later failure is a new one.
		delete(r.down, key)
		return
	}
	if ctx.Err() == nil {
		r.armLocked(key, generation)
	}
}
