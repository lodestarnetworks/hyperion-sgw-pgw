package ipam

import (
	"errors"
	"net/netip"
	"testing"
)

func TestExclusive64AndAtomicRestore(t *testing.T) {
	aggregate := netip.MustParsePrefix("2001:db8:500::/63")
	p, err := NewPrefixPool(aggregate, 2)
	if err != nil {
		t.Fatal(err)
	}
	a, err := p.Acquire("first")
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := p.Acquire("first")
	if err != nil || repeat != a {
		t.Fatalf("repeat %v %v", repeat, err)
	}
	b, err := p.Acquire("second")
	if err != nil || b.Prefix == a.Prefix || !aggregate.Contains(b.Prefix.Addr()) {
		t.Fatalf("second %v %v", b, err)
	}
	if _, err := p.Acquire("third"); !errors.Is(err, ErrExhausted) {
		t.Fatalf("limit %v", err)
	}
	if err := p.Restore([]PrefixLease{a, {Owner: "other", Prefix: a.Prefix}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate restore: %v", err)
	}
	if got, _ := p.Acquire("second"); got != b {
		t.Fatal("invalid restore changed live leases")
	}
	if err := p.Release("second", a.Prefix); !errors.Is(err, ErrNotFound) {
		t.Fatal("wrong owner released prefix")
	}
	if err := p.Restore([]PrefixLease{b}); err != nil {
		t.Fatal(err)
	}
	if got, err := p.Acquire("third"); err != nil || got.Prefix != a.Prefix {
		t.Fatalf("reuse %+v %v", got, err)
	}
	for _, bad := range []string{"2001:db8:500::7/64", "2001:db8::/96", "ff00::/8", "fe80::/64", "10.0.0.0/24", "8000::/1", "fc00::/6"} {
		if _, err := NewPrefixPool(netip.MustParsePrefix(bad), 10); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}
