package config

import (
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func validatePGWCIPv6Pool(value string, configured []netip.Prefix) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(value)
	if err != nil || !ipam.ValidUEAggregate(prefix) {
		return netip.Prefix{}, fmt.Errorf("ue_ipv6_pool_prefix %q must be a canonical IPv6 unicast aggregate containing at least one /64", value)
	}
	for _, other := range configured {
		if other.Overlaps(prefix) {
			return netip.Prefix{}, fmt.Errorf("IPv6 UE pool %s overlaps %s", prefix, other)
		}
	}
	return prefix, nil
}

func pgwcIPv6Profile(profile *PGWCAPNProfile, configured []netip.Prefix) error {
	if profile.UEIPv6PoolPrefix == "" {
		if len(profile.DNSIPv6)+len(profile.PCSCFIPv6) > 0 {
			return fmt.Errorf("IPv6 PCO servers require ue_ipv6_pool_prefix")
		}
		return nil
	}
	prefix, err := validatePGWCIPv6Pool(profile.UEIPv6PoolPrefix, configured)
	if err != nil {
		return err
	}
	profile.UEIPv6PoolPrefix = prefix.String()
	if len(profile.DNSIPv6) > 2 || len(profile.PCSCFIPv6) > gtpv2.MaxPCSCFAddresses {
		return fmt.Errorf("IPv6 PCO supports two DNS servers and up to %d P-CSCF addresses", gtpv2.MaxPCSCFAddresses)
	}
	for _, servers := range [][]string{profile.DNSIPv6, profile.PCSCFIPv6} {
		for _, value := range servers {
			a, err := netip.ParseAddr(value)
			if err != nil || !a.Is6() || a.Is4In6() || !a.IsGlobalUnicast() || a.Zone() != "" {
				return fmt.Errorf("invalid IPv6 PCO server %q", value)
			}
		}
	}
	return nil
}
