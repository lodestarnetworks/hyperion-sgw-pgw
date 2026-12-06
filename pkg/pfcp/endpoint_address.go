package pfcp

import (
	"fmt"
	"net/netip"
)

// EndpointAddress reports whether an address can identify a single PFCP node
// on the wire. A link-local zone is not carried by an IP Node ID or F-SEID.
func EndpointAddress(a netip.Addr) bool {
	return a.Zone() == "" && !a.Is4In6() && (a.IsGlobalUnicast() || a.IsLoopback())
}

// SameEndpointFamily checks the transport used by one PFCP association.
func SameEndpointFamily(local, peer netip.Addr) bool {
	return EndpointAddress(local) && EndpointAddress(peer) && local.BitLen() == peer.BitLen()
}

// EndpointFSEIDIE advertises the single control address owned by this node.
// F-TEIDs in PDRs continue to describe the independent user-plane interfaces.
func EndpointFSEIDIE(seid uint64, address netip.Addr) (IE, error) {
	if !EndpointAddress(address) {
		return IE{}, fmt.Errorf("%w: invalid control endpoint address", ErrMalformedIE)
	}
	f := FSEID{SEID: seid}
	if address.Is4() {
		f.IPv4 = address
	} else {
		f.IPv6 = address
	}
	return NewFSEIDIE(f)
}

// HasEndpoint checks the address of the direct single-homed association.
func (f FSEID) HasEndpoint(address netip.Addr) bool {
	return EndpointAddress(address) && (address == f.IPv4 || address == f.IPv6)
}
