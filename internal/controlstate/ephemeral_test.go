package controlstate

import "testing"

// without a state file the advertised counter used to be the
// configured constant, so peers never noticed a restart that lost every
// context. Restarts a few seconds apart must advertise different values.
func TestEphemeralRecoveryChangesAcrossRestarts(t *testing.T) {
	const base = 7
	first := EphemeralRecovery(base, 1_795_600_000)
	for _, later := range []int64{1, 2, 30, 255} {
		if EphemeralRecovery(base, 1_795_600_000+later) == first {
			t.Fatalf("restart %d s later advertised the same counter %d", later, first)
		}
	}
	if EphemeralRecovery(base, 1_795_600_000) != first {
		t.Fatal("the counter must be a pure function of base and start time")
	}
}
