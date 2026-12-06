package config

import (
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func requireGTPUAddress(raw, field string) error {
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return fmt.Errorf("config: %s: %w", field, err)
	}
	if !pfcp.EndpointAddress(address) || !privatePFCPAddress(address) {
		return fmt.Errorf("config: %s requires a 10.0.0.0/8 address or an IPv6 ULA", field)
	}
	return nil
}

// Each GTP-U interface owns one socket family independently of Sxa/Sxb.
func validateGTPUInterface(listen, field string, peers []string, portable bool) error {
	local, err := netip.ParseAddrPort(listen)
	if err != nil {
		return fmt.Errorf("config: %s: %w", field, err)
	}
	if local.Port() == 0 || !pfcp.EndpointAddress(local.Addr()) || !privatePFCPAddress(local.Addr()) {
		return fmt.Errorf("config: %s requires an assigned private address and port", field)
	}
	if !portable && local.Addr().Is6() {
		return fmt.Errorf("config: %s outer IPv6 requires the portable GTP-U datapath", field)
	}
	for _, raw := range peers {
		peer, err := netip.ParseAddr(raw)
		if err != nil || !privatePFCPAddress(peer) || !pfcp.SameEndpointFamily(local.Addr(), peer) {
			return fmt.Errorf("config: %s peer must have a private address in the bound family", field)
		}
	}
	return nil
}
