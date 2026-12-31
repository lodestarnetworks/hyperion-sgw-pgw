package config

import (
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func privatePFCPAddress(a netip.Addr) bool {
	return netip.MustParsePrefix("10.0.0.0/8").Contains(a) || (a.Is6() && a.IsPrivate() && a.Zone() == "")
}

// One local PFCP socket belongs to one address family. Each sharded worker
// independently selects that family. Retain the Lodestar private-plane profile.
func validatePFCPProfile(prefix, listen, advertise, remote string, allowed []string, site ...netip.Prefix) error {
	local, err := AddrPort(listen, prefix+"pfcp_listen")
	if err != nil {
		return err
	}
	owner := local.Addr()
	if local.Port() == 0 || !siteAddress(owner, site) {
		return fmt.Errorf("config: %spfcp_listen requires a permitted private control address and non-zero port", prefix)
	}
	check := func(address netip.Addr, field string) error {
		if !pfcp.SameEndpointFamily(owner, address) || !siteAddress(address, site) {
			return fmt.Errorf("config: %s%s requires a private PFCP address in the local socket family", prefix, field)
		}
		return nil
	}
	addr, err := Addr(advertise, prefix+"pfcp_advertise")
	if err != nil {
		return err
	}
	if err := check(addr, "pfcp_advertise"); err != nil {
		return err
	}
	if owner.Is6() && addr != owner {
		return fmt.Errorf("config: %spfcp_advertise must match the bound IPv6 address", prefix)
	}
	if remote != "" || allowed == nil {
		peer, err := AddrPort(remote, prefix+"pfcp_remote")
		if err != nil {
			return err
		}
		if peer.Port() == 0 {
			return fmt.Errorf("config: %spfcp_remote requires a non-zero port", prefix)
		}
		if err := check(peer.Addr(), "pfcp_remote"); err != nil {
			return err
		}
	}
	for i, item := range allowed {
		field := fmt.Sprintf("allowed PFCP peer[%d]", i)
		peer, err := Addr(item, prefix+field)
		if err != nil {
			return err
		}
		if err := check(peer, field); err != nil {
			return err
		}
	}
	return nil
}

// A deployment can add specific RFC1918 IPv4 subnets for its MME and Sxa
// endpoints (site_control_prefixes) and for S1-U (site_access_prefixes).
// Configured peer lists continue to control ingress.
func validateSitePrefixes(field string, prefixes []netip.Prefix) error {
	for _, p := range prefixes {
		valid := false
		for _, block := range []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16")} {
			if p == p.Masked() && p.Bits() >= block.Bits() && block.Contains(p.Addr()) {
				valid = true
				break
			}
		}
		if !valid {
			return fmt.Errorf("config: %s requires canonical RFC1918 subnets: %v", field, p)
		}
	}
	return nil
}
func siteAddress(address netip.Addr, site []netip.Prefix) bool {
	if privatePFCPAddress(address) {
		return true
	}
	for _, p := range site {
		if p.Contains(address) {
			return true
		}
	}
	return false
}
