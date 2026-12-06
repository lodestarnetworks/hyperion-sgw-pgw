package udpstats

import (
	"fmt"
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// SetControlDSCP sets the default code point for locally originated signalling.
// RFC 2474 section 3 places it in the high six bits of the IP DS field.
func SetControlDSCP(conn *net.UDPConn, local netip.Addr, dscp uint8) error {
	if dscp > 63 {
		return fmt.Errorf("DSCP %d exceeds the six-bit range", dscp)
	}
	if dscp == 0 {
		return nil
	}
	if local.Unmap().Is4() {
		return ipv4.NewPacketConn(conn).SetTOS(int(dscp) << 2)
	}
	return ipv6.NewPacketConn(conn).SetTrafficClass(int(dscp) << 2)
}
