//go:build !linux

package udpstats

import (
	"errors"
	"net"
	"net/netip"
)

func ListenGTPWorker(addr netip.AddrPort, count int) (*net.UDPConn, error) {
	if count != 1 {
		return nil, errors.New("gtp: multiple UDP workers require Linux")
	}
	return net.ListenUDP(gtpNetwork(addr.Addr()), net.UDPAddrFromAddrPort(addr))
}
func SteerGTPTunnels(*net.UDPConn, int) error {
	return errors.New("gtp: socket steering requires Linux")
}
