package pfcp

import "net/netip"

// TunnelFTEID constructs a single-address PDI or Error Indication Report F-TEID.
func TunnelFTEID(teid uint32, address netip.Addr) FTEID {
	f := FTEID{TEID: teid}
	if address.Is4() {
		f.IPv4 = address
	} else {
		f.IPv6 = address
	}
	return f
}

// TunnelAddress resolves an explicitly programmed, single-interface tunnel.
// A dual-address PDI would require two receiving bindings.
func (f FTEID) TunnelAddress() netip.Addr {
	if f.IPv4.IsValid() == f.IPv6.IsValid() {
		return netip.Addr{}
	}
	if f.IPv4.IsValid() {
		return f.IPv4
	}
	return f.IPv6
}

func GTPUHeader(teid uint32, address netip.Addr) OuterHeader {
	if address.Is4() {
		return OuterHeader{Description: OuterHeaderGTPUUDPIPv4, TEID: teid, IPv4: address}
	}
	return OuterHeader{Description: OuterHeaderGTPUUDPIPv6, TEID: teid, IPv6: address}
}

func (h OuterHeader) TunnelAddress() netip.Addr {
	switch h.Description {
	case OuterHeaderGTPUUDPIPv4:
		return h.IPv4
	case OuterHeaderGTPUUDPIPv6:
		return h.IPv6
	}
	return netip.Addr{}
}

func GTPURemoval(address netip.Addr) uint8 {
	if address.Is6() {
		return OuterHeaderRemovalGTPUUDPIPv6
	}
	return OuterHeaderRemovalGTPUUDPIPv4
}
