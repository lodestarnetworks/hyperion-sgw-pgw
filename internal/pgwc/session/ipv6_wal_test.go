package session

import (
	"errors"
	"net/netip"
	"path/filepath"
	"testing"
)

func TestIPv6OnlyPrefixIndexSurvivesWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.wal")
	key := []byte("IPv6 unit fixture")
	wal, _, err := OpenWAL(path, 1<<20, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := wal.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(4, wal)
	a := testSession(1)
	a.UEIPv4 = netip.Addr{}
	a.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:feed::/64")
	b := testSession(2)
	b.UEIPv4 = netip.Addr{}
	b.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:feed:1::/64")
	first, err := store.Create(a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Create(b); err != nil {
		t.Fatal(err)
	}
	dup := testSession(3)
	dup.UEIPv6Prefix = b.UEIPv6Prefix
	if _, err := store.Create(dup); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate prefix: %v", err)
	}
	if _, err := store.Update(first.ID, first.Revision, func(s *Session) error { s.UEIPv6Prefix = b.UEIPv6Prefix; return nil }); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("owner migration: %v", err)
	}
	if err := wal.Close(); err != nil {
		t.Fatal(err)
	}
	wal, recovered, err := OpenWAL(path, 1<<20, key, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wal.Close()
	restored := NewStoreWithPersister(4, wal)
	if err := restored.Restore(recovered); err != nil {
		t.Fatal(err)
	}
	if err := wal.Start(); err != nil {
		t.Fatal(err)
	}
	privacy := netip.MustParseAddr("2001:db8:feed::8002:48fd:123:46")
	got, ok := restored.FindByUEAddress(privacy)
	if !ok || got.ID != first.ID || got.UEIPv4.IsValid() {
		t.Fatal("wrong v6-only restored PDN")
	}
	if err := restored.Delete(got.ID, got.Revision); err != nil {
		t.Fatal(err)
	}
	if _, ok = restored.FindByUEAddress(privacy); ok {
		t.Fatal("stale privacy address")
	}
}
