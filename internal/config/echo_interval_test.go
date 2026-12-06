package config

import (
	"testing"
	"time"
)

func TestEchoInterval(t *testing.T) {
	for value, want := range map[string]time.Duration{"": 0, "0s": -1, "0": -1, "90s": 90 * time.Second} {
		got, err := EchoInterval(value)
		if err != nil || got != want {
			t.Fatalf("EchoInterval(%q) = %v %v, want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"-1s", "soon"} {
		if _, err := EchoInterval(value); err == nil {
			t.Fatalf("EchoInterval(%q) accepted", value)
		}
	}
}
