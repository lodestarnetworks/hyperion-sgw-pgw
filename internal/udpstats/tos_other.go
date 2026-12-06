//go:build !linux

package udpstats

import (
	"errors"
	"net"
	"net/netip"
)

const SupportsTransportMarking = false

func tosControl(netip.Addr, uint8) []byte          { return nil }
func (*Reader) EnableReceiveTOS() error            { return nil }
func datagramControl([]byte) (uint8, uint32, bool) { return 0, 0, false }
func WriteToS(*net.UDPConn, []byte, netip.AddrPort, uint8) (int, error) {
	return 0, errors.New("per-packet IPv4 DS field requires Linux")
}
