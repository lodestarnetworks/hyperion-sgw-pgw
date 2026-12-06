package config

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type GTPUPathEcho struct {
	AccessPeers     []string `json:"accessPeers" yaml:"access_peers"`
	CorePeers       []string `json:"corePeers" yaml:"core_peers"`
	Interval        string   `json:"interval" yaml:"interval"`
	ResponseTimeout string   `json:"responseTimeout" yaml:"response_timeout"`
	Retransmits     int      `json:"retransmits" yaml:"retransmits"`
}

func (c *GTPUPathEcho) validate(s SGWU) error {
	if c == nil {
		return nil
	}
	if len(s.AllowedSGWC) != 1 || (s.FastPath.Mode != "" && s.FastPath.Mode != "off") {
		return errors.New("config: gtpu_path_echo requires one Sxa controller and the portable SGW-U path")
	}
	return c.validatePeers(s.AccessGTPUListen, s.AllowedAccessPeers, s.CoreGTPUListen, s.AllowedCorePeers)
}

func (c *GTPUPathEcho) validatePGWU(s PGWU) error {
	if c == nil {
		return nil
	}
	if s.DatapathBackend != "tun-multiqueue" || len(s.AllowedPGWC) != 1 || len(c.CorePeers) != 0 {
		return errors.New("config: PGW-U gtpu_path_echo requires tun-multiqueue, one Sxb controller and access_peers on S5-U")
	}
	return c.validatePeers(s.S5GTPUListen, s.AllowedSGWU, "", nil)
}
func (c *GTPUPathEcho) validatePeers(access string, allowedAccess []string, core string, allowedCore []string) error {
	if n := len(c.AccessPeers) + len(c.CorePeers); n < 1 || n > 32 {
		return errors.New("config: gtpu_path_echo requires 1 to 32 explicit access or core peers")
	}
	if c.Interval == "" {
		c.Interval = "60s"
	}
	if c.ResponseTimeout == "" {
		c.ResponseTimeout = "3s"
	}
	if c.Retransmits == 0 {
		c.Retransmits = 3
	}
	interval, e1 := time.ParseDuration(c.Interval)
	timeout, e2 := time.ParseDuration(c.ResponseTimeout)
	if e1 != nil || interval < time.Minute || interval > time.Hour || e2 != nil || timeout < time.Second || timeout > 10*time.Second || c.Retransmits < 1 || c.Retransmits > 5 || timeout*time.Duration(1+c.Retransmits) >= interval {
		return errors.New("config: gtpu_path_echo requires interval 60s to 1h, response_timeout 1s to 10s, 1 to 5 retransmits with a transaction shorter than the interval")
	}
	seen := map[netip.Addr]bool{}
	for _, side := range []struct {
		listen         string
		peers, allowed []string
	}{{access, c.AccessPeers, allowedAccess}, {core, c.CorePeers, allowedCore}} {
		if len(side.peers) == 0 {
			continue
		}
		local, err := netip.ParseAddrPort(side.listen)
		if err != nil || local.Port() != 2152 {
			return errors.New("config: monitored GTP-U sockets must use port 2152")
		}
		permitted := map[netip.Addr]bool{}
		for _, raw := range side.allowed {
			a, _ := netip.ParseAddr(raw)
			permitted[a] = true
		}
		for _, raw := range side.peers {
			a, err := netip.ParseAddr(raw)
			// TS 29.281 clauses 4.4.3.1–2 and 7.2.1: supervise the path
			// between the two GTP-U endpoints, independent of PFCP transport.
			if err != nil || !pfcp.SameEndpointFamily(local.Addr(), a) || a == local.Addr() || !permitted[a] || seen[a] {
				return fmt.Errorf("config: gtpu_path_echo peer %q requires a unique allowlisted remote address in the bound family", raw)
			}
			seen[a] = true
		}
	}
	return nil
}
