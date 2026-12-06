package config

import (
	"testing"
	"time"
)

func TestRestoredStateAfter(t *testing.T) {
	for _, tc := range []struct {
		value, state string
		want         time.Duration
	}{
		{"", "", 0}, {"", "/var/lib/sgw/state.wal", 0}, {"1m", "/s.wal", time.Minute}, {"6h", "/s.wal", 6 * time.Hour},
	} {
		got, err := RestoredStateAfter(tc.value, tc.state)
		if err != nil || got != tc.want {
			t.Fatalf("RestoredStateAfter(%q, %q) = %v %v, want %v", tc.value, tc.state, got, err, tc.want)
		}
	}
	// Shorter than a minute would make an ordinary restart look like a
	// restored backup, and without a state file there is nothing to guard.
	for _, tc := range []struct{ value, state string }{
		{"59s", "/s.wal"}, {"0s", "/s.wal"}, {"-1h", "/s.wal"}, {"daily", "/s.wal"}, {"6h", ""},
	} {
		if _, err := RestoredStateAfter(tc.value, tc.state); err == nil {
			t.Fatalf("RestoredStateAfter(%q, %q) accepted", tc.value, tc.state)
		}
	}
}
