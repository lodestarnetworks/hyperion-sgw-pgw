package association

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Two starts within one second must still announce different stamps, so the
// peer's heartbeat detects the second restart.
func TestRecoveryTimeStampAdvancesAcrossSameSecondRestarts(t *testing.T) {
	base := time.Date(2026, 11, 23, 4, 31, 21, 0, time.UTC)
	for _, offsets := range [][2]time.Duration{
		{540 * time.Millisecond, 920 * time.Millisecond},
		{0, 999 * time.Millisecond},
		{999 * time.Millisecond, 1000 * time.Millisecond},
		{300 * time.Millisecond, 5 * time.Second},
	} {
		previousStart := base.Add(offsets[0])
		previous := RecoveryTimeStamp(previousStart)
		// The previous instance announced its stamp only once the clock reached
		// it, so the next instance starts at or after that stamp.
		next := RecoveryTimeStamp(maxTime(previous, base.Add(offsets[1])))
		if !next.After(previous) {
			t.Fatalf("starts at %v and %v announced %v then %v", offsets[0], offsets[1], previous, next)
		}
		// An older build announced its start time rounded down.
		if legacy := previousStart.Truncate(time.Second); !RecoveryTimeStamp(previousStart.Add(time.Millisecond)).After(legacy) {
			t.Fatalf("stamp after a legacy start at %v did not advance", previousStart)
		}
	}
	if stamp := RecoveryTimeStamp(base.Add(250 * time.Millisecond)); stamp.Nanosecond() != 0 || stamp.Location() != time.UTC {
		t.Fatalf("stamp %v is not a whole UTC second", stamp)
	}
}

func TestWaitForRecoveryTimeStamp(t *testing.T) {
	if err := WaitForRecoveryTimeStamp(context.Background(), time.Now().Add(-time.Second)); err != nil {
		t.Fatalf("past stamp: %v", err)
	}
	stamp := time.Now().Add(30 * time.Millisecond)
	if err := WaitForRecoveryTimeStamp(context.Background(), stamp); err != nil || time.Now().Before(stamp) {
		t.Fatalf("returned before the stamp: err=%v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := WaitForRecoveryTimeStamp(ctx, time.Now().Add(time.Hour)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled wait returned %v", err)
	}
}

func maxTime(left, right time.Time) time.Time {
	if left.After(right) {
		return left
	}
	return right
}
