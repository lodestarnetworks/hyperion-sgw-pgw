//go:build linux

package udpstats

import (
	"errors"
	"net"
	"net/netip"

	"golang.org/x/sys/unix"
)

// SendControl writes one control datagram without waiting for socket capacity. Callers
// use this for an error response while holding the PFCP replay and store guards.
func SendControl(conn *net.UDPConn, wire []byte, dst netip.AddrPort) error {
	return sendDatagram(conn, wire, dst, nil)
}

// TryWriteToS sends a marked UDP datagram without waiting for socket capacity.
// A portable worker uses this while a path-switch barrier is held.
func TryWriteToS(conn *net.UDPConn, wire []byte, dst netip.AddrPort, tos uint8) error {
	control := tosControl(dst.Addr(), tos)
	return sendDatagram(conn, wire, dst, control)
}

func sendDatagram(conn *net.UDPConn, wire []byte, dst netip.AddrPort, control []byte) error {
	addr := dst.Addr().Unmap()
	var sockAddr unix.Sockaddr
	switch {
	case addr.Is4():
		sockAddr = &unix.SockaddrInet4{Port: int(dst.Port()), Addr: addr.As4()}
	case addr.Is6() && addr.Zone() == "":
		sockAddr = &unix.SockaddrInet6{Port: int(dst.Port()), Addr: addr.As16()}
	default:
		return errors.New("UDP control datagram requires an unscoped destination")
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sendErr error
	err = raw.Control(func(fd uintptr) {
		sendErr = unix.Sendmsg(int(fd), wire, control, sockAddr, unix.MSG_DONTWAIT)
	})
	if err != nil {
		return err
	}
	return sendErr
}
