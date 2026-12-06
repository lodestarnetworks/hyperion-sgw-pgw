package config

import (
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// TS 29.274 clause 8.22. Each S11 or S5 control socket advertises a
// reachable F-TEID in its configured family. The two legs are independent.
func validateGTPCAddress(local, address netip.Addr, field string, allowLoopback bool, site ...netip.Prefix) error {
	if !pfcp.SameEndpointFamily(local, address) || !(siteControlAddress(address, site) || allowLoopback && address.Is4() && address.IsLoopback()) {
		if len(site) == 0 {
			return fmt.Errorf("config: %s requires 10.0.0.0/8 or an IPv6 ULA in the bound socket family", field)
		}
		return fmt.Errorf("config: %s requires a permitted site control address in the bound socket family", field)
	}
	return nil
}

func validateGTPCInterface(listen, advertise string, peers []string, leg string, allowLoopback bool, site ...netip.Prefix) error {
	local, err := AddrPort(listen, leg+"_listen")
	if err != nil {
		return err
	}
	if local.Port() == 0 {
		return fmt.Errorf("config: %s_listen requires a non-zero port", leg)
	}
	if err := validateGTPCAddress(local.Addr(), local.Addr(), leg+"_listen", allowLoopback, site...); err != nil {
		return err
	}
	check := func(raw, field string) error {
		address, err := Addr(raw, field)
		if err != nil {
			return err
		}
		return validateGTPCAddress(local.Addr(), address, field, allowLoopback, site...)
	}
	if err := check(advertise, leg+"_advertise"); err != nil {
		return err
	}
	for _, peer := range peers {
		if err := check(peer, leg+" peer"); err != nil {
			return err
		}
	}
	return nil
}

// PGWControlPeers is the explicit S5-C transport policy. Bind each IP to one
// UDP port because the GTP-C F-TEID (TS 29.274 clause 8.22) has no port.
func (v SGWC) PGWControlPeers() (map[netip.Addr]netip.AddrPort, error) {
	if v.AllowedPGWControlPeers == nil {
		return nil, nil
	}
	if len(v.AllowedPGWControlPeers) == 0 {
		return nil, fmt.Errorf("config: explicit allowed_pgw_control_peers requires at least one PGW")
	}
	peers := make(map[netip.Addr]netip.AddrPort, len(v.AllowedPGWControlPeers))
	for _, s := range v.AllowedPGWControlPeers {
		a, err := netip.ParseAddrPort(s)
		if err != nil || a.Port() == 0 || !pfcp.EndpointAddress(a.Addr()) {
			return nil, fmt.Errorf("config: invalid explicit PGW control endpoint %q", s)
		}
		if _, ok := peers[a.Addr()]; ok {
			return nil, fmt.Errorf("config: duplicate IP in allowed_pgw_control_peers: %s", a.Addr())
		}
		peers[a.Addr()] = a
	}
	check := func(raw string) error {
		a, err := netip.ParseAddrPort(raw)
		if err != nil || peers[a.Addr()] != a {
			return fmt.Errorf("config: PGW route %q absent from allowed_pgw_control_peers", raw)
		}
		return nil
	}
	if err := check(v.PGWControl); err != nil {
		return nil, err
	}
	for _, r := range v.PGWRoutes {
		if err := check(r.Address); err != nil {
			return nil, err
		}
	}
	return peers, nil
}
