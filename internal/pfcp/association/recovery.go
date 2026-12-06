package association

import (
	"context"
	"time"
)

// RecoveryTimeStamp returns the PFCP Recovery Time Stamp for a node that
// starts at now: the next whole second. The IE has one-second resolution
// (TS 29.244 clause 8.2.65). A node that restarts within the same second as
// its previous start would otherwise announce an unchanged value, and its
// peer's heartbeat could not tell that the node and its association were lost.
//
// Rounding up yields a value strictly later than any value a previous instance
// announced, provided the node announces nothing before the wall clock reaches
// the stamp (WaitForRecoveryTimeStamp). Older builds announced the start time
// rounded down, which is also strictly earlier.
func RecoveryTimeStamp(now time.Time) time.Time {
	return now.UTC().Truncate(time.Second).Add(time.Second)
}

// WaitForRecoveryTimeStamp blocks until the wall clock reaches stamp, so the
// stamp is never announced ahead of time.
func WaitForRecoveryTimeStamp(ctx context.Context, stamp time.Time) error {
	wait := time.Until(stamp)
	if wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
