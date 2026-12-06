package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func newPDNPools(v4, gateway, v6 string, max int) (*ipam.Pool, *ipam.PrefixPool, error) {
	var pool *ipam.Pool
	var pool6 *ipam.PrefixPool
	if v4 != "" {
		prefix, err := netip.ParsePrefix(v4)
		if err != nil {
			return nil, nil, err
		}
		addr, err := netip.ParseAddr(gateway)
		if err != nil {
			return nil, nil, err
		}
		pool, err = ipam.New(prefix, addr, max)
		if err != nil {
			return nil, nil, err
		}
	}
	if v6 != "" {
		prefix, err := netip.ParsePrefix(v6)
		if err != nil {
			return nil, nil, err
		}
		pool6, err = ipam.NewPrefixPool(prefix, max)
		if err != nil {
			return nil, nil, err
		}
	}
	if pool == nil && pool6 == nil {
		return nil, nil, fmt.Errorf("missing UE address pool")
	}
	return pool, pool6, nil
}

func restorePDNLeases(v4 *ipam.Pool, v6 *ipam.PrefixPool, owned []session.Session) error {
	var addresses []ipam.Lease
	var prefixes []ipam.PrefixLease
	for _, s := range owned {
		owner := s.SubscriberKey + "\x00" + strings.ToLower(strings.TrimSpace(s.APN))
		if !s.UEIPv4.IsValid() && !s.UEIPv6Prefix.IsValid() {
			return fmt.Errorf("session %d lacks a UE address", s.ID)
		}
		if s.UEIPv4.IsValid() {
			if v4 == nil || !v4.Prefix().Contains(s.UEIPv4) {
				return fmt.Errorf("session %d is outside configured IPv4 pool", s.ID)
			}
			addresses = append(addresses, ipam.Lease{Owner: owner, Addr: s.UEIPv4})
		}
		if s.UEIPv6Prefix.IsValid() {
			if v6 == nil || !v6.Prefix().Contains(s.UEIPv6Prefix.Addr()) {
				return fmt.Errorf("session %d is outside configured IPv6 pool", s.ID)
			}
			prefixes = append(prefixes, ipam.PrefixLease{Owner: owner, Prefix: s.UEIPv6Prefix})
		}
	}
	if v4 != nil {
		if err := v4.Restore(addresses); err != nil {
			return err
		}
	}
	if v6 != nil {
		return v6.Restore(prefixes)
	}
	return nil
}
