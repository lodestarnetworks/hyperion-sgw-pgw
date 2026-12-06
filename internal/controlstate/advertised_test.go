package controlstate

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAdvertisedRecoveryChangesOnlyWhenStateIsLost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.recovery")
	steps := []struct {
		fresh bool
		epoch uint8
		want  uint8
	}{
		{fresh: true, epoch: 1, want: 1},  // first boot
		{fresh: false, epoch: 2, want: 1}, // WAL replayed: keep the value
		{fresh: false, epoch: 3, want: 1},
		{fresh: true, epoch: 1, want: 2},  // WAL lost, epoch restarts at the seed
		{fresh: true, epoch: 7, want: 3},  // lost again with a different epoch
		{fresh: false, epoch: 8, want: 3}, // and kept again
		{fresh: true, epoch: 255, want: 4},
		{fresh: true, epoch: 255, want: 5}, // a repeated seed still advances
	}
	for index, step := range steps {
		got, err := ResolveAdvertisedRecovery(path, step.fresh, step.epoch)
		if err != nil || got != step.want {
			t.Fatalf("step %d: got %d %v, want %d", index, got, err, step.want)
		}
	}
}

func TestAdvertisedRecoveryRejectsCorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.recovery")
	if err := os.WriteFile(path, []byte("not-a-counter"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveAdvertisedRecovery(path, false, 3); err == nil {
		t.Fatal("corrupt counter file accepted")
	}
}

func TestUpgradeReplaysLegacyAdvertisedRecovery(t *testing.T) {
	for _, legacy := range []uint8{0, 41, 255} {
		path := filepath.Join(t.TempDir(), "state.recovery")
		got, err := ResolveAdvertisedRecovery(path, false, legacy+1)
		if err != nil || got != legacy {
			t.Fatalf("upgrade from legacy counter %d returned %d, err %v", legacy, got, err)
		}
		got, err = ResolveAdvertisedRecovery(path, false, legacy+2)
		if err != nil || got != legacy {
			t.Fatalf("replay after upgrade from %d returned %d, err %v", legacy, got, err)
		}
	}
}

func TestRepeatedFreshWALLossDoesNotCycleTwoRecoveryValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "counter")
	if err := writeAdvertised(path, 253); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint8{254, 255, 0, 1, 2} {
		got, err := ResolveAdvertisedRecovery(path, true, 1)
		if err != nil || got != want {
			t.Fatalf("fresh WAL reused seed: got %d, want %d, err %v", got, want, err)
		}
		warm, err := ResolveAdvertisedRecovery(path, false, 87)
		if err != nil || warm != want {
			t.Fatal("intact restart changed the advertised counter", err)
		}
	}
}
