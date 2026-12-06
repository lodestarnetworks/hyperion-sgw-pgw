// Pool ownership is a commissioning constraint on the PDN address allocation
// described in TS 23.401 clause 5.3.1. It has no on-wire or WAL representation.
package config

import (
	"fmt"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
)

type PoolOwnership struct {
	Site      string `yaml:"site"`
	PGW       string `yaml:"pgw"`
	Inventory string `yaml:"inventory"`
}

type poolOwner struct{ site, pgw string }
type poolAssignment struct {
	owner poolOwner
	apn   string
}

type poolInventory struct {
	Owners []struct {
		Site string              `yaml:"site"`
		PGW  string              `yaml:"pgw"`
		APNs map[string][]string `yaml:"apns"`
	} `yaml:"owners"`
}

func canonicalLabel(s string) bool {
	normalized, err := normalizeAPNRoute(s)
	return err == nil && s == normalized
}

func (v poolInventory) assignments() (map[netip.Prefix]poolAssignment, error) {
	owners := make(map[poolOwner]bool)
	ranges := make(map[netip.Prefix]poolAssignment)
	privateV4 := netip.MustParsePrefix("10.0.0.0/8")
	for _, entry := range v.Owners {
		owner := poolOwner{entry.Site, entry.PGW}
		if !canonicalLabel(entry.Site) || !canonicalLabel(entry.PGW) || owners[owner] || len(entry.APNs) == 0 {
			return nil, fmt.Errorf("pool inventory: invalid, empty or repeated owner %q/%q", entry.Site, entry.PGW)
		}
		owners[owner] = true
		for apn, prefixes := range entry.APNs {
			if !canonicalLabel(apn) || len(prefixes) == 0 {
				return nil, fmt.Errorf("pool inventory: invalid or empty APN %q", apn)
			}
			for _, raw := range prefixes {
				p, err := netip.ParsePrefix(raw)
				if err != nil || p != p.Masked() {
					return nil, fmt.Errorf("pool inventory: invalid network prefix %q", raw)
				}
				if p.Addr().Is4() {
					if p.Bits() < 8 || p.Bits() > 30 || !privateV4.Contains(p.Addr()) {
						return nil, fmt.Errorf("pool inventory: unsupported IPv4 UE pool %s", p)
					}
				} else if !ipam.ValidUEAggregate(p) {
					return nil, fmt.Errorf("pool inventory: unsupported IPv6 UE pool %s", p)
				}
				if _, found := ranges[p]; found {
					return nil, fmt.Errorf("pool inventory: duplicate prefix %s", p)
				}
				ranges[p] = poolAssignment{owner, apn}
			}
		}
	}
	if len(ranges) == 0 {
		return nil, fmt.Errorf("pool inventory: no allocations declared")
	}
	ordered := slices.SortedFunc(maps.Keys(ranges), func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].Overlaps(ordered[i]) {
			return nil, fmt.Errorf("pool inventory: overlapping prefixes %s and %s", ordered[i-1], ordered[i])
		}
	}
	return ranges, nil
}

func (v *PGWC) validatePoolOwnership(configPath string, fleet *map[netip.Prefix]poolAssignment) error {
	ref := v.PoolOwnership
	if ref.Inventory == "" || !canonicalLabel(ref.Site) || !canonicalLabel(ref.PGW) {
		return fmt.Errorf("pool_ownership requires site, pgw and inventory")
	}
	path := ref.Inventory
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(configPath), path)
	}
	var inventory poolInventory
	if err := loadYAML(path, &inventory); err != nil {
		return err
	}
	ranges, err := inventory.assignments()
	if err != nil {
		return err
	}
	owner := poolOwner{ref.Site, ref.PGW}
	expected := make(map[netip.Prefix]string)
	for p, assignment := range ranges {
		if assignment.owner == owner {
			expected[p] = assignment.apn
		}
	}
	actual := make(map[netip.Prefix]string)
	add := func(apn, v4, v6 string) {
		for _, s := range []string{v4, v6} {
			if s != "" {
				// Worker and APN normalization have already validated these ranges.
				actual[netip.MustParsePrefix(s)] = apn
			}
		}
	}
	if len(v.Workers) > 0 {
		for _, w := range v.Workers {
			add(v.APNProfiles[0].APN, w.UEPoolPrefix, w.UEIPv6PoolPrefix)
		}
	} else {
		for _, profile := range v.APNProfiles {
			add(profile.APN, profile.UEPoolPrefix, profile.UEIPv6PoolPrefix)
		}
	}
	if !maps.Equal(expected, actual) {
		return fmt.Errorf("pool_ownership: the configured APN and worker pools must match the complete allocation for %s/%s", ref.Site, ref.PGW)
	}
	if fleet != nil {
		*fleet = ranges
	}
	return nil
}

// CheckPGWPoolFleet reads the actual PGW-C configurations with the normal
// startup loader. Every owner must appear once and agree on the whole fleet.
func CheckPGWPoolFleet(paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("pool inventory: no PGW-C configurations supplied")
	}
	var reference map[netip.Prefix]poolAssignment
	seen := make(map[poolOwner]bool)
	for _, path := range paths {
		var pools map[netip.Prefix]poolAssignment
		cfg, err := loadPGWC(path, &pools)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		ref := cfg.PoolOwnership
		if ref == nil {
			return fmt.Errorf("%s: pool_ownership is required for fleet validation", path)
		}
		owner := poolOwner{ref.Site, ref.PGW}
		if seen[owner] {
			return fmt.Errorf("pool inventory: repeated PGW-C owner %s/%s", ref.Site, ref.PGW)
		}
		seen[owner] = true
		if reference == nil {
			reference = pools
		} else if !maps.Equal(reference, pools) {
			return fmt.Errorf("%s: PGW-Cs disagree on fleet pool assignments", path)
		}
	}
	for _, a := range reference {
		if !seen[a.owner] {
			return fmt.Errorf("pool inventory: missing configuration for %s/%s", a.owner.site, a.owner.pgw)
		}
	}
	return nil
}
