//go:build !linux

package udpstats

import (
	"errors"
	"net"
	"net/netip"
)

// GTP-U worker sockets and their guarded nonblocking sends require Linux.
func SendControl(_ *net.UDPConn, _ []byte, _ netip.AddrPort) error { return errors.ErrUnsupported }

func TryWriteToS(_ *net.UDPConn, _ []byte, _ netip.AddrPort, _ uint8) error {
	return errors.ErrUnsupported
}
