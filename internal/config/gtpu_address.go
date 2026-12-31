package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func requireGTPUAddress(raw, field string, site ...netip.Prefix) error {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return fmt.Errorf("config: %s: %w", field, err)
	}
	if !pfcp.EndpointAddress(address) || !siteAddress(address, site) {
		return fmt.Errorf("config: %s requires a 10.0.0.0/8 address or an IPv6 ULA", field)
	}
	return nil
}

// Each GTP-U interface owns one socket family independently of Sxa/Sxb.
func validateGTPUInterface(listen, field string, peers []string, portable bool, site ...netip.Prefix) error {
	local, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("config: %s: %w", field, err)
	}
	if local.Port() == 0 || !pfcp.EndpointAddress(local.Addr()) || !siteAddress(local.Addr(), site) {
		return fmt.Errorf("config: %s requires an assigned private address and port", field)
	}
	if !portable && local.Addr().Is6() {
		return fmt.Errorf("config: %s outer IPv6 requires the portable GTP-U datapath", field)
	}
	for _, raw := range peers {
		peer, err := netip.ParseAddr(raw)
		if err != nil || !siteAddress(peer, site) || !pfcp.SameEndpointFamily(local.Addr(), peer) {
			return fmt.Errorf("config: %s peer must have a private address in the bound family", field)
		}
	}
	return nil
}

// AccessPeers returns the eNodeBs admitted on S1-U: exact addresses, and
// subnets for radios whose address is not known in advance. Every entry lies in
// 10.0.0.0/8, an IPv6 ULA or site_access_prefixes, in the family of the S1-U
// socket. The dataplane keeps a small record per admitted sender, so a subnet
// is IPv4 and no wider than /16.
func (v SGWU) AccessPeers() ([]netip.Addr, []netip.Prefix, error) {
	local, err := AddrPort(v.AccessGTPUListen, "access_gtpu_listen")
	if err != nil {
		return nil, nil, err
	}
	var addresses []netip.Addr
	var subnets []netip.Prefix
	for _, raw := range v.AllowedAccessPeers {
		if !strings.Contains(raw, "/") {
			address, err := netip.ParseAddr(raw)
			if err != nil || !siteAddress(address, v.SiteAccessPrefixes) || !pfcp.SameEndpointFamily(local.Addr(), address) {
				return nil, nil, fmt.Errorf("config: allowed_access_peers entry %q must be a private address in the access_gtpu_listen family", raw)
			}
			addresses = append(addresses, address)
			continue
		}
		subnet, err := netip.ParsePrefix(raw)
		if err != nil || subnet != subnet.Masked() || subnet.Bits() < 16 || !local.Addr().Is4() || !siteSubnet(subnet, v.SiteAccessPrefixes) {
			return nil, nil, fmt.Errorf("config: allowed_access_peers entry %q must be a canonical private IPv4 subnet from /16 to /32, on an IPv4 access_gtpu_listen", raw)
		}
		subnets = append(subnets, subnet)
	}
	return addresses, subnets, nil
}

// siteSubnet is siteAddress for every address of an IPv4 subnet.
func siteSubnet(subnet netip.Prefix, site []netip.Prefix) bool {
	inside := func(block netip.Prefix) bool {
		return block.Bits() <= subnet.Bits() && block.Contains(subnet.Addr())
	}
	return inside(netip.MustParsePrefix("10.0.0.0/8")) || slices.ContainsFunc(site, inside)
}
