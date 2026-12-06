package pathmgmt

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// A path that recovers cancels its release; a new failure waits the full
// duration again.
func TestReleaserRecoveryCancelsRelease(t *testing.T) {
	released := make(chan time.Time, 4)
	r := NewReleaser(80*time.Millisecond, func(context.Context, netip.Addr) bool {
		released <- time.Now()
		return true
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	peer := netip.MustParseAddr("127.86.0.2")
	r.Changed(peer, false)
	time.Sleep(50 * time.Millisecond)
	r.Changed(peer, true)
	failed := time.Now()
	r.Changed(peer, false)
	select {
	case at := <-released:
		if at.Sub(failed) < 75*time.Millisecond {
			t.Fatalf("released %s after the second failure, before its full duration", at.Sub(failed))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("never released")
	}
	select {
	case <-released:
		t.Fatal("released twice for one failure")
	case <-time.After(200 * time.Millisecond):
	}
}

// An incomplete release is retried while the path stays down, and not after
// it recovers.
func TestReleaserRetriesWhileThePathStaysDown(t *testing.T) {
	var calls atomic.Int32
	retried := make(chan struct{})
	r := NewReleaser(30*time.Millisecond, func(context.Context, netip.Addr) bool {
		if calls.Add(1) == 2 {
			close(retried)
		}
		return calls.Load() >= 2
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	peer := netip.MustParseAddr("127.86.0.9")
	r.Changed(peer, false)
	select {
	case <-retried:
	case <-time.After(2 * time.Second):
		t.Fatal("incomplete release was not retried")
	}
	time.Sleep(100 * time.Millisecond)
	if calls.Load() != 2 {
		t.Fatalf("release ran %d times, want 2", calls.Load())
	}

	var later atomic.Int32
	r2 := NewReleaser(30*time.Millisecond, func(context.Context, netip.Addr) bool {
		later.Add(1)
		return false
	})
	r2.Start(ctx)
	r2.Changed(peer, false)
	deadline := time.Now().Add(2 * time.Second)
	for later.Load() < 1 {
		if time.Now().After(deadline) {
			t.Fatal("first release never ran")
		}
		time.Sleep(5 * time.Millisecond)
	}
	r2.Changed(peer, true)
	settled := later.Load()
	time.Sleep(120 * time.Millisecond)
	if later.Load() > settled+1 {
		t.Fatalf("release kept retrying after recovery: %d then %d", settled, later.Load())
	}
}

// Without a duration the releaser is off, and a stopped serving context starts
// no release.
func TestReleaserOffAndStopped(t *testing.T) {
	if NewReleaser(0, func(context.Context, netip.Addr) bool { return true }) != nil {
		t.Fatal("zero duration armed a releaser")
	}
	var off *Releaser[netip.Addr]
	off.Start(context.Background())
	off.Changed(netip.MustParseAddr("127.86.0.2"), false)

	var calls atomic.Int32
	r := NewReleaser(20*time.Millisecond, func(context.Context, netip.Addr) bool { calls.Add(1); return true })
	ctx, cancel := context.WithCancel(context.Background())
	r.Start(ctx)
	r.Changed(netip.MustParseAddr("127.86.0.2"), false)
	cancel()
	time.Sleep(80 * time.Millisecond)
	if calls.Load() != 0 {
		t.Fatal("released after the serving context ended")
	}
}
