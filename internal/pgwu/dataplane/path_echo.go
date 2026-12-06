package dataplane

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"time"
)

// ConfigurePathEcho binds S5-U probes to the same UDP socket as this worker.
func (f *Forwarder) ConfigurePathEcho(cfg *config.GTPUPathEcho, control echo.Control[netip.Addr]) error {
	if cfg == nil {
		return nil
	}
	if control == nil || len(cfg.AccessPeers) < 1 || len(cfg.AccessPeers) > 32 || len(cfg.CorePeers) != 0 || f.localPort != 2152 {
		return errors.New("PGW-U path echo requires one S5-U listener and 1 to 32 SGW-U peers")
	}
	interval, err := time.ParseDuration(cfg.Interval)
	if err != nil {
		return err
	}
	timeout, err := time.ParseDuration(cfg.ResponseTimeout)
	if err != nil {
		return err
	}
	keys := make([]netip.Addr, 0, len(cfg.AccessPeers))
	probes := make(map[netip.Addr]*echo.Probe[netip.Addr], len(cfg.AccessPeers))
	for _, raw := range cfg.AccessPeers {
		addr, err := netip.ParseAddr(raw)
		_, allowed := f.allowed[addr]
		if err != nil || !allowed || !pfcp.SameEndpointFamily(f.localIP, addr) || addr == f.localIP || probes[addr] != nil {
			return errors.New("invalid monitored SGW-U address")
		}
		probe, err := echo.New(addr, addr, f.workers[0].conn, control, interval, timeout, cfg.Retransmits, &f.probeStats, func(n int) { f.metrics.downlinkTXPackets.Add(1); f.metrics.downlinkTXBytes.Add(uint64(n)) })
		if err != nil {
			return err
		}
		keys = append(keys, addr)
		probes[addr] = probe
	}
	f.rules.MonitorUserPaths(keys)
	f.pathEchoes = probes
	return nil
}
