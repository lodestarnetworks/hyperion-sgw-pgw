package dataplane

import (
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// SetErrorGuard is wired before Serve by the owning PFCP server.
func (f *Forwarder) SetErrorGuard(guard func(func(uint64))) { f.guardError = guard }

func (f *Forwarder) sendUnknown(peer netip.AddrPort, teid uint32) {
	if f.guardError == nil || !f.outgoingErrors.Allow(peer.Addr(), time.Now()) {
		return
	}
	sent, err := sendMissingTunnel(f.rules, f.guardError, gtpu.ErrorIndication{TEID: teid, Address: f.localIP, UDPPort: peer.Port()}, peer.Addr(), f.sendErrorGTP)
	if err != nil {
		f.drop(&f.metrics.writeErrors)
	} else if sent {
		f.metrics.errorIndications.Add(1)
	}
}

// sendMissingTunnel prevents a transient lookup miss from being advertised
// during a rule transaction or before the owning controllers finish replay.
func sendMissingTunnel(store *rules.Store, guard func(func(uint64)), e gtpu.ErrorIndication, peer netip.Addr, write func([]byte, netip.AddrPort) error) (bool, error) {
	wire, err := e.Marshal()
	if err != nil {
		return false, err
	}
	sent := false
	guard(func(_ uint64) {
		store.WithMissingTunnel(e.TEID, func() {
			err = write(wire, netip.AddrPortFrom(peer, GTPUPort))
			sent = err == nil
		})
	})
	return sent, err
}

// ErrorReporter forwards an SGW-U's Error Indication for a tunnel this PGW-U
// forwards downlink to, as a PFCP Session Report with ERIR (TS 29.244 clause
// 5.10). It runs on packet workers and must not block.
type ErrorReporter interface {
	QueueTunnelError(upSEID uint64, remote rules.Tunnel)
}

// SetErrorReporter is wired before Serve by the owning PFCP server.
func (f *Forwarder) SetErrorReporter(reporter ErrorReporter) { f.errorReporter = reporter }

// receiveError handles an SGW-U's Error Indication: the SGW-U has no context
// for one of the S5-U tunnels this PGW-U sends downlink to. The GTP-U Peer
// Address must be the sender itself, so one SGW-U cannot report another's
// tunnels. Before this, every Error Indication was dropped as malformed GTP.
func (f *Forwarder) receiveError(peer netip.AddrPort, h gtpu.Header, body []byte) {
	e, err := gtpu.ParseErrorIndication(h, body)
	if err != nil || e.Address != peer.Addr().Unmap() || (e.UDPPort != 0 && f.localPort != 0 && e.UDPPort != f.localPort) {
		f.drop(&f.metrics.malformedGTP)
		return
	}
	f.metrics.errorIndicationsReceived.Add(1)
	if f.errorReporter == nil || !f.incomingErrors.Allow(peer.Addr().Unmap(), time.Now()) {
		return
	}
	remote := rules.Tunnel{TEID: e.TEID, IP: e.Address}
	upSEID, ok := f.rules.LookupRemote(remote)
	if !ok {
		f.metrics.errorIndicationsUnmatched.Add(1)
		return
	}
	f.errorReporter.QueueTunnelError(upSEID, remote)
}
