package dataplane

import (
	"net"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

type ErrorControl interface {
	WithReconciledUserPlane(func(uint64))
	QueueAccessError(rules.FTEID)
}

// SetErrorControl is set before workers start. A missing controller suppresses indications.
func (f *Forwarder) SetErrorControl(c ErrorControl) { f.errorsControl = c }

func (f *Forwarder) sendUnknown(source rules.SourceInterface, peer netip.AddrPort, teid uint32) {
	if f.errorsControl == nil || !f.outgoingErrors[source].Allow(peer.Addr(), time.Now()) {
		return
	}
	socket := f.core[0].conn
	if source == rules.SourceAccess {
		socket = f.access[0].conn
	}
	local := socket.LocalAddr().(*net.UDPAddr).AddrPort()
	wire, err := (gtpu.ErrorIndication{TEID: teid, Address: local.Addr(), UDPPort: peer.Port()}).Marshal()
	if err != nil {
		return
	}
	dst := netip.AddrPortFrom(peer.Addr(), GTPUPort)
	f.errorsControl.WithReconciledUserPlane(func(_ uint64) {
		f.rules.WithMissingTunnel(source, teid, func() {
			if err := udpstats.SendControl(socket, wire, dst); err != nil {
				f.metrics.droppedPackets.Add(1)
			} else {
				f.metrics.errorIndications.Add(1)
			}
		})
	})
}

func (f *Forwarder) receiveError(source rules.SourceInterface, peer netip.AddrPort, h gtpu.Header, body []byte) {
	if source != rules.SourceAccess || f.errorsControl == nil {
		return
	}
	e, err := gtpu.ParseErrorIndication(h, body)
	if err != nil || e.Address != peer.Addr().Unmap() || (e.UDPPort != 0 && e.UDPPort != f.AccessAddr().Port()) {
		f.metrics.droppedPackets.Add(1)
		return
	}
	if f.incomingErrors.Allow(peer.Addr(), time.Now()) {
		f.errorsControl.QueueAccessError(rules.FTEID{TEID: e.TEID, IP: e.Address})
	}
}
