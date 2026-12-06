package session

import (
	"errors"
	"testing"
)

func TestDrainInventoryRejectsMixedOwnerAndPoison(t *testing.T) {
	store := NewStore()
	first := validSession(19)
	if _, err := store.Create(first); err != nil {
		t.Fatal(err)
	}
	rows, err := store.DrainInventory(first.S11Control.IP, first.MMEControl.IP)
	if err != nil || len(rows) != 1 || rows[0].LinkedEBI != 5 || rows[0].MMETEID != first.MMEControl.TEID {
		t.Fatalf("unexpected inventory: %+v, %v", rows, err)
	}
	if _, err := store.DrainInventory(first.MMEControl.IP, first.S11Control.IP); err == nil {
		t.Fatal("mixed endpoints accepted")
	}
	store.poisoned = errors.New("journal commit failed")
	if _, err := store.DrainInventory(first.S11Control.IP, first.MMEControl.IP); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("poisoned store yielded inventory: %v", err)
	}
}
