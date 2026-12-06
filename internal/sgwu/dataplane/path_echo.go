package dataplane

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net"
	"net/netip"
	"time"
)

func (f *Forwarder) ConfigurePathEcho(cfg *config.GTPUPathEcho, c echo.Control[rules.UserPath]) error {
	if cfg == nil {
		return nil
	}
	if c == nil || f.fastPath != nil {
		return errors.New("SGW-U path echo requires a controller and portable GTP-U sockets")
	}
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil {
		return err
	}
	timeout, err := time.ParseDuration(cfg.ResponseTimeout)
	if err != nil {
		return err
	}
	total := len(cfg.AccessPeers) + len(cfg.CorePeers)
	if total == 0 || total > 32 {
		return errors.New("invalid GTP-U path echo peer count")
	}
	probes := make(map[rules.UserPath]*echo.Probe[rules.UserPath], total)
	var keys []rules.UserPath
	seen := make(map[netip.Addr]bool)
	for i, rawPeers := range [][]string{cfg.AccessPeers, cfg.CorePeers} {
		side := rules.DestinationInterface(i)
		socket, allowed := f.access[0].conn, f.allowedAccess
		if side == rules.DestinationCore {
			socket, allowed = f.core[0].conn, f.allowedCore
		}
		local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
		for _, raw := range rawPeers {
			peer, e := netip.ParseAddr(raw)
			_, ok := allowed[peer]
			if e != nil || !ok || !pfcp.SameEndpointFamily(local.Addr(), peer) || seen[peer] || peer == local.Addr() || local.Port() != GTPUPort {
				return errors.New("invalid monitored GTP-U peer or socket")
			}
			seen[peer] = true
			key := rules.UserPath{Side: side, Peer: peer}
			recordTX := func(n int) {
				if side == rules.DestinationAccess {
					f.metrics.accessTXPackets.Add(1)
					f.metrics.accessTXBytes.Add(uint64(n))
					f.metrics.accessPathTX.Add(1)
				} else {
					f.metrics.coreTXPackets.Add(1)
					f.metrics.coreTXBytes.Add(uint64(n))
					f.metrics.corePathTX.Add(1)
				}
			}
			probe, err := echo.New(key, peer, socket, c, interval, timeout, cfg.Retransmits, &f.echoStats, recordTX)
			if err != nil {
				return err
			}
			probes[key] = probe
			keys = append(keys, key)
		}
	}
	f.rules.MonitorUserPaths(keys)
	f.pathEchoes = probes
	return nil
}
