package ipam

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
)

// PrefixPool assigns one exclusive /64 to each IPv6 PDN. Its memory use is
// proportional to active subscribers, even when the operator routes a large aggregate.
type PrefixPool struct {
	mu                            sync.Mutex
	aggregate                     netip.Prefix
	base, capacity, limit, cursor uint64
	owners                        map[string]uint64
	used                          map[uint64]string
}

type PrefixLease struct {
	Owner  string
	Prefix netip.Prefix
}

// ValidUEAggregate accepts a delegated pool fully contained in global unicast
// or unique-local space. Checking its first address alone can admit a pool
// whose later /64s fall into reserved address space.
func ValidUEAggregate(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Bits() > 64 {
		return false
	}
	for _, space := range []netip.Prefix{netip.MustParsePrefix("2000::/3"), netip.MustParsePrefix("fc00::/7")} {
		if prefix.Bits() >= space.Bits() && space.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func NewPrefixPool(aggregate netip.Prefix, maxLeases int) (*PrefixPool, error) {
	a := aggregate.Addr()
	if !ValidUEAggregate(aggregate) || maxLeases < 0 {
		return nil, errors.New("pgwc ipam: expected a canonical IPv6 unicast aggregate no longer than /64")
	}
	ip := a.As16()
	count := uint64(1) << uint(64-aggregate.Bits())
	limit := count
	if maxLeases > 0 && uint64(maxLeases) < limit {
		limit = uint64(maxLeases)
	}
	return &PrefixPool{aggregate: aggregate, base: binary.BigEndian.Uint64(ip[:]), capacity: count, limit: limit, owners: make(map[string]uint64), used: make(map[uint64]string)}, nil
}

func (p *PrefixPool) Prefix() netip.Prefix { return p.aggregate }

func (p *PrefixPool) subnet(index uint64) netip.Prefix {
	var a [16]byte
	binary.BigEndian.PutUint64(a[:8], p.base+index)
	return netip.PrefixFrom(netip.AddrFrom16(a), 64)
}

func (p *PrefixPool) Acquire(owner string) (PrefixLease, error) {
	if owner == "" {
		return PrefixLease{}, errors.New("pgwc ipam: prefix owner required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if n, ok := p.owners[owner]; ok {
		return PrefixLease{owner, p.subnet(n)}, nil
	}
	if uint64(len(p.used)) >= p.limit {
		return PrefixLease{}, ErrExhausted
	}
	for {
		n := p.cursor
		p.cursor = (n + 1) % p.capacity
		if _, busy := p.used[n]; busy {
			continue
		}
		p.owners[owner], p.used[n] = n, owner
		return PrefixLease{owner, p.subnet(n)}, nil
	}
}

func (p *PrefixPool) Release(owner string, prefix netip.Prefix) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, ok := p.owners[owner]
	if !ok || owner == "" || p.subnet(n) != prefix {
		return ErrNotFound
	}
	delete(p.owners, owner)
	delete(p.used, n)
	if n < p.cursor {
		p.cursor = n
	}
	return nil
}

func (p *PrefixPool) Restore(leases []PrefixLease) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if uint64(len(leases)) > p.limit {
		return ErrExhausted
	}
	owners := make(map[string]uint64, len(leases))
	used := make(map[uint64]string, len(leases))
	for _, l := range leases {
		if l.Owner == "" || l.Prefix.Bits() != 64 || l.Prefix != l.Prefix.Masked() || !p.aggregate.Contains(l.Prefix.Addr()) {
			return ErrConflict
		}
		ip := l.Prefix.Addr().As16()
		n := binary.BigEndian.Uint64(ip[:8]) - p.base
		if _, dup := owners[l.Owner]; dup {
			return ErrConflict
		}
		if _, dup := used[n]; dup {
			return ErrConflict
		}
		owners[l.Owner], used[n] = n, l.Owner
	}
	p.owners, p.used, p.cursor = owners, used, 0
	return nil
}
