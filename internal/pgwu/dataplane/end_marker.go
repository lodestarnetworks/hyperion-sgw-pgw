package dataplane

import (
	"errors"
	"net/netip"
	"sync"
	"syscall"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func (f *Forwarder) switchGate(id uint64) (*sync.RWMutex, bool) {
	value, ok := f.switchGates.Load(id)
	if !ok {
		return nil, false
	}
	return value.(*sync.RWMutex), true
}

// LockPathSwitch waits for every old-path G-PDU send to leave the kernel
// socket API. The caller publishes all new FARs and sends all markers before
// it releases this PDN. Other PDNs continue independently.
func (f *Forwarder) LockPathSwitch(id uint64) (func(), bool) {
	gate, ok := f.switchGate(id)
	if !ok {
		return nil, false
	}
	gate.Lock()
	if current, ok := f.switchGate(id); !ok || current != gate {
		gate.Unlock()
		return nil, false
	}
	return gate.Unlock, true
}

// PrepareEndMarker validates source ownership before any route change. A
// marker uses the withdrawn bearer's DSCP, peer and TEID (TS 29.281 7.3.2).
func (f *Forwarder) PrepareEndMarker(local, old rules.Tunnel, mark pfcp.TransportMark) (func() error, error) {
	if !f.endMarkerEnabled || f.localPort != GTPUPort || local.IP != f.localIP || local.TEID == 0 || old.TEID == 0 {
		return nil, errors.New("pgwu end marker: no matching local bearer endpoint")
	}
	if _, ok := f.allowed[old.IP]; !ok {
		return nil, errors.New("pgwu end marker: withdrawn peer not allowed")
	}
	wire, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageEndMarker, TEID: old.TEID}, nil)
	if err != nil {
		return nil, err
	}
	peer := netip.AddrPortFrom(old.IP, GTPUPort)
	return func() error {
		err := f.sendGTP(wire, peer, mark)
		if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EINTR) {
			err = f.sendGTP(wire, peer, mark)
		}
		return err
	}, nil
}
