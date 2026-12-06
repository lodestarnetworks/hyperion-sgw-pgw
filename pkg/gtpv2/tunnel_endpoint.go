package gtpv2

import "net/netip"

// EndpointFTEID advertises the address family owned by the local interface.
func EndpointFTEID(iface uint8, teid uint32, address netip.Addr) FTEID {
	f := FTEID{InterfaceType: iface, TEID: teid}
	if address.Is4() {
		f.IPv4 = address
	} else {
		f.IPv6 = address
	}
	return f
}

// ControlBindFamily checks a GTP-C socket against its advertised, assigned address.
// Embedded callers may bind a wildcard of the same family.
func ControlBindFamily(listen, advertise netip.Addr) bool {
	if !listen.IsValid() || listen.Is4In6() || listen.Zone() != "" || listen.BitLen() != advertise.BitLen() {
		return false
	}
	return !advertise.Is4In6() && advertise.Zone() == "" && (advertise.IsGlobalUnicast() || advertise.IsLoopback())
}

// InFamily selects the peer address usable by the local GTP-C or GTP-U socket.
// Keeping the original interface type and TEID lets callers validate them normally.
func (f FTEID) InFamily(local netip.Addr) FTEID {
	if local.Is4() {
		f.IPv6 = netip.Addr{}
	} else if local.Is6() {
		f.IPv4 = netip.Addr{}
	} else {
		f.IPv4, f.IPv6 = netip.Addr{}, netip.Addr{}
	}
	return f
}

// UserAddress returns the programmed address. With an unselected dual offer,
// retain the existing IPv4 preference until the local interface is available.
func (f FTEID) UserAddress() netip.Addr {
	address := f.IPv4
	if !address.IsValid() {
		address = f.IPv6
	}
	if address.Is4In6() || address.Zone() != "" || (!address.IsGlobalUnicast() && !address.IsLoopback()) {
		return netip.Addr{}
	}
	return address
}
