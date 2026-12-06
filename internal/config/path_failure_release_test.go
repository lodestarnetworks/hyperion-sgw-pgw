package config

import (
	"testing"
	"time"
)

// path_failure_release_after is off when empty, needs a positive duration, and
// needs Echo path management because Echo detects the path failure.
func TestPathFailureReleaseAfter(t *testing.T) {
	for _, tc := range []struct {
		value, echo string
		want        time.Duration
	}{
		{"", "", 0}, {"", "0s", 0}, {"5m", "", 5 * time.Minute}, {"90s", "30s", 90 * time.Second},
	} {
		got, err := PathFailureReleaseAfter(tc.value, tc.echo)
		if err != nil || got != tc.want {
			t.Fatalf("PathFailureReleaseAfter(%q, %q) = %v %v, want %v", tc.value, tc.echo, got, err, tc.want)
		}
	}
	for _, tc := range []struct{ value, echo string }{
		{"0s", ""}, {"-1m", ""}, {"soon", ""}, {"5m", "0s"}, {"5m", "soon"},
	} {
		if _, err := PathFailureReleaseAfter(tc.value, tc.echo); err == nil {
			t.Fatalf("PathFailureReleaseAfter(%q, %q) accepted", tc.value, tc.echo)
		}
	}
}
