package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// validatePGWCAccessPeers checks the S2a/S2b peers: each an address the S5-C
// socket can reach, as for an SGW, and each serving one access only, because
// the PGW-C tells a request's access from its source address.
func validatePGWCAccessPeers(v PGWC) error {
	seen := make(map[netip.Addr]string)
	for _, raw := range v.AllowedSGW {
		if address, err := Addr(raw, "allowed_sgw"); err == nil {
			seen[address] = "allowed_sgw"
		}
	}
	for _, list := range []struct {
		field string
		peers []string
	}{{"allowed_epdg", v.AllowedEPDG}, {"allowed_twan", v.AllowedTWAN}} {
		if len(list.peers) == 0 {
			continue
		}
		if err := validateGTPCInterface(v.S5Listen, v.S5Advertise, list.peers, list.field, len(v.Workers) > 0); err != nil {
			return err
		}
		for _, raw := range list.peers {
			address, err := Addr(raw, list.field)
			if err != nil {
				return err
			}
			if field, duplicate := seen[address]; duplicate {
				return fmt.Errorf("config: %s address %s is already in %s", list.field, address, field)
			}
			seen[address] = list.field
		}
	}
	return nil
}

// AccessPeers lists every GTP-U peer whose G-PDUs the PGW-U accepts: the
// SGW-Us of S5-U, the ePDGs of S2b-U and the TWANs of S2a-U. Each address
// may appear once.
func (v PGWU) AccessPeers() ([]netip.Addr, error) {
	var peers []netip.Addr
	seen := make(map[netip.Addr]string)
	for _, list := range []struct {
		field string
		peers []string
	}{{"allowed_sgwu", v.AllowedSGWU}, {"allowed_epdgu", v.AllowedEPDGU}, {"allowed_twanu", v.AllowedTWANU}} {
		addresses, err := Addrs(list.peers, list.field)
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			if field, duplicate := seen[address]; duplicate {
				return nil, fmt.Errorf("config: %s address %s is already in %s", list.field, address, field)
			}
			seen[address] = list.field
			peers = append(peers, address)
		}
	}
	return peers, nil
}

// S6bPeer names the one private 3GPP AAA server and home PLMN served by
// this PGW. BindingKeyFile holds a 32-byte AES key as 64 hexadecimal digits.
type S6bPeer struct {
	OriginHost     string `yaml:"origin_host"`
	OriginRealm    string `yaml:"origin_realm"`
	PeerHost       string `yaml:"peer_host"`
	PeerRealm      string `yaml:"peer_realm"`
	BindIP         string `yaml:"bind_ip"`
	PeerAddress    string `yaml:"peer_address"`
	HomePLMN       string `yaml:"home_plmn"`
	BindingKeyFile string `yaml:"binding_key_file"`
	RegisterLTE    bool   `yaml:"register_lte,omitempty"`
}

func (c S6bPeer) DiameterPeer() GxPeer {
	return GxPeer{OriginHost: c.OriginHost, OriginRealm: c.OriginRealm, PeerHost: c.PeerHost, PeerRealm: c.PeerRealm, BindIP: c.BindIP, PeerAddress: c.PeerAddress}
}
func (c S6bPeer) Validate() error {
	if err := c.DiameterPeer().Validate(); err != nil {
		return fmt.Errorf("s6b: invalid Diameter peer identities or private transport addresses")
	}
	if len(c.OriginHost) > 210 || !strings.Contains(c.OriginHost, ".") {
		return fmt.Errorf("s6b: expected a fully qualified PGW origin_host of at most 210 characters")
	}
	if len(c.HomePLMN) != 5 && len(c.HomePLMN) != 6 || strings.Trim(c.HomePLMN, "0123456789") != "" {
		return fmt.Errorf("s6b: home_plmn must have 5 or 6 digits")
	}
	if !filepath.IsAbs(c.BindingKeyFile) {
		return fmt.Errorf("s6b: binding_key_file must be absolute")
	}
	return nil
}
