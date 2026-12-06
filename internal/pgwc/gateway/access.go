package gateway

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// accessProfile is the GTP-C shape of one access reference point. S5/S8, S2b
// and S2a run the same procedures with their own F-TEID interface types
// (TS 29.274 table 8.22-1) and bearer-context instances (tables 7.2.1-2,
// 7.2.2-2, 7.2.3-2 and 7.2.4-2).
type accessProfile struct {
	access session.Access
	// Interface types of the access peer's and of this PGW's F-TEIDs.
	peerControl, peerUser   uint8
	localControl, localUser uint8
	// Instances of the user-plane F-TEIDs: the peer's in Create Session
	// Request, this PGW's in Create Session Response and Create Bearer
	// Request, and the peer's and the returned PGW's in Create Bearer
	// Response.
	createPeerUser, createLocalUser                uint8
	bearerLocalUser, bearerPeerUser, bearerEchoPGW uint8
	// configuration lists the IEs that carry the UE's configuration request
	// and this PGW's answer: PCO and ePCO through an MME or a TWAN (WLCP),
	// APCO through an ePDG (IKEv2, TS 24.302).
	configuration []uint8
}

var accessProfiles = map[session.Access]accessProfile{
	session.AccessS5: {
		access:      session.AccessS5,
		peerControl: gtpv2.InterfaceS5S8SGWGTPC, peerUser: gtpv2.InterfaceS5S8SGWGTPU,
		localControl: gtpv2.InterfaceS5S8PGWGTPC, localUser: gtpv2.InterfaceS5S8PGWGTPU,
		createPeerUser: 2, createLocalUser: 2,
		bearerLocalUser: 1, bearerPeerUser: 2, bearerEchoPGW: 3,
		configuration: []uint8{gtpv2.IEPCO, gtpv2.IEEPCO},
	},
	// TS 23.402 clause 7 (untrusted WLAN through an ePDG).
	session.AccessS2b: {
		access:      session.AccessS2b,
		peerControl: gtpv2.InterfaceS2bePDGGTPC, peerUser: gtpv2.InterfaceS2bUePDGGTPU,
		localControl: gtpv2.InterfaceS2bPGWGTPC, localUser: gtpv2.InterfaceS2bUPGWGTPU,
		createPeerUser: 5, createLocalUser: 4,
		bearerLocalUser: 4, bearerPeerUser: 8, bearerEchoPGW: 9,
		configuration: []uint8{gtpv2.IEAPCO},
	},
	// TS 23.402 clause 16 (trusted WLAN through a TWAN).
	session.AccessS2a: {
		access:      session.AccessS2a,
		peerControl: gtpv2.InterfaceS2aTWANGTPC, peerUser: gtpv2.InterfaceS2aTWANGTPU,
		localControl: gtpv2.InterfaceS2aPGWGTPC, localUser: gtpv2.InterfaceS2aPGWGTPU,
		createPeerUser: 6, createLocalUser: 5,
		bearerLocalUser: 5, bearerPeerUser: 10, bearerEchoPGW: 11,
		configuration: []uint8{gtpv2.IEPCO, gtpv2.IEEPCO},
	},
}

func profileOf(access session.Access) accessProfile {
	if profile, ok := accessProfiles[access]; ok {
		return profile
	}
	return accessProfiles[session.AccessS5]
}

// accessOf names the access a GTP-C peer serves. Each peer address belongs
// to exactly one allowlist (see validateAccessPeers).
func (g *Gateway) accessOf(peer netip.Addr) (session.Access, bool) {
	peer = peer.Unmap()
	switch {
	case g.allowedSGW(peer):
		return session.AccessS5, true
	case containsAddr(g.config.AllowedEPDG, peer):
		return session.AccessS2b, true
	case containsAddr(g.config.AllowedTWAN, peer):
		return session.AccessS2a, true
	}
	return "", false
}

// allowedPeer reports whether peer may hold PDN connections on any access.
func (g *Gateway) allowedPeer(peer netip.Addr) bool {
	_, ok := g.accessOf(peer)
	return ok
}

func containsAddr(list []netip.Addr, addr netip.Addr) bool {
	for _, candidate := range list {
		if candidate == addr {
			return true
		}
	}
	return false
}

// accessPeers lists every allowed GTP-C peer of every access.
func (g *Gateway) accessPeers() []netip.Addr {
	peers := append([]netip.Addr(nil), g.config.AllowedSGW...)
	peers = append(peers, g.config.AllowedEPDG...)
	return append(peers, g.config.AllowedTWAN...)
}

// validateAccessPeers normalises the ePDG and TWAN allowlists. A peer serves
// one access only, so a request's access follows from its source address.
func validateAccessPeers(config *Config) error {
	seen := make(map[netip.Addr]string, len(config.AllowedSGW)+len(config.AllowedEPDG)+len(config.AllowedTWAN))
	for _, sgw := range config.AllowedSGW {
		seen[sgw.Unmap()] = "SGW"
	}
	for _, list := range []struct {
		role  string
		peers []netip.Addr
	}{{"ePDG", config.AllowedEPDG}, {"TWAN", config.AllowedTWAN}} {
		for index, address := range list.peers {
			address = address.Unmap()
			if !pfcp.EndpointAddress(address) || !pfcp.SameEndpointFamily(config.S5Advertise, address) {
				return fmt.Errorf("pgwc: allowed %s address %d is outside the bound S5 socket family", list.role, index)
			}
			if role, duplicate := seen[address]; duplicate {
				return fmt.Errorf("pgwc: %s address %s is already allowed as %s", list.role, address, role)
			}
			seen[address] = list.role
			list.peers[index] = address
		}
	}
	return nil
}

// nonThreeGPPRequest admits the S2a/S2b procedures (TS 29.274 clause 7.2:
// session management on S2a and S2b) and answers every S5-only procedure
// from a TWAN or ePDG with cause #68.
func nonThreeGPPRequest(messageType uint8) bool {
	switch messageType {
	case gtpv2.MessageEchoRequest, gtpv2.MessageCreateSessionRequest, gtpv2.MessageModifyBearerRequest, gtpv2.MessageDeleteSessionRequest:
		return true
	}
	return false
}

var errWrongAccessPeer = errors.New("request does not come from the PDN connection's access peer")
