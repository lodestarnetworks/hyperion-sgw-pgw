package dataplane

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// SetErrorControl is wired after WAL restore and before either PFCP or the
// kernel control queue starts receiving packets.
func (f *KernelForwarder) SetErrorControl(store *rules.Store, guard func(func(uint64))) {
	f.errorStore = store
	f.errorGuard = guard
}

func (f *KernelForwarder) serveControl(ctx context.Context) error {
	results := make(chan error, len(f.control))
	for _, socket := range f.control {
		go func() { results <- f.readControl(socket) }()
	}
	var result error
	n := len(f.control)
	select {
	case <-ctx.Done():
	case <-f.closed:
	case result = <-results:
		n--
	}
	for _, socket := range f.control {
		_ = socket.SetReadDeadline(time.Now())
	}
	for i := 0; i < n; i++ {
		<-results
	}
	if errors.Is(result, net.ErrClosed) {
		return nil
	}
	return result
}

func (f *KernelForwarder) readControl(socket *net.UDPConn) error {
	local := socket.LocalAddr().(*net.UDPAddr).AddrPort().Addr()
	buffer := make([]byte, 65535)
	var rate gtpucontrol.PeerLimit
	for {
		n, peer, err := socket.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return err
		}
		if _, ok := f.allowed[peer.Addr().Unmap()]; !ok {
			continue
		}
		h, payload, err := gtpu.Parse(buffer[:n])
		if err != nil || h.FrameLength != n || h.MessageType != gtpu.MessageGPDU || h.TEID == 0 {
			continue
		}
		inner, valid := gtpv2.ParseIPPacket(payload)
		if !valid || inner.Length != len(payload) || !rate.Allow(peer.Addr(), time.Now()) {
			continue
		}
		sent, err := sendMissingTunnel(f.errorStore, f.errorGuard, gtpu.ErrorIndication{TEID: h.TEID, Address: local, UDPPort: peer.Port()}, peer.Addr(), func(wire []byte, dst netip.AddrPort) error { return udpstats.SendControl(socket, wire, dst) })
		if err != nil {
			f.controlWriteErrors.Add(1)
		} else if sent {
			f.errorIndications.Add(1)
		}
	}
}
