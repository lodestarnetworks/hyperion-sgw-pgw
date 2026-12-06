//go:build linux

package udpstats

import (
	"encoding/binary"
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/unix"
)

const SupportsTransportMarking = true

// Control data is immutable. Each sendmmsg slot can select its own DS field
// without changing a socket option shared by unrelated bearers.
var sendTOSControl = makeDSControl(unix.IPPROTO_IP, unix.IP_TOS)
var sendTClassControl = makeDSControl(unix.IPPROTO_IPV6, unix.IPV6_TCLASS)

func makeDSControl(level, typ int32) [256][]byte {
	var table [256][]byte
	for i := range table {
		buf := make([]byte, unix.CmsgSpace(4))
		h := (*unix.Cmsghdr)(unsafe.Pointer(&buf[0]))
		h.Level, h.Type = level, typ
		h.SetLen(unix.CmsgLen(4))
		binary.NativeEndian.PutUint32(buf[unix.CmsgLen(0):], uint32(i))
		table[i] = buf
	}
	return table
}

func tosControl(addr netip.Addr, tos uint8) []byte {
	if addr.Is6() && !addr.Is4In6() {
		return sendTClassControl[tos]
	}
	return sendTOSControl[tos]
}

func WriteToS(conn *net.UDPConn, payload []byte, dst netip.AddrPort, tos uint8) (int, error) {
	control := tosControl(dst.Addr(), tos)
	n, _, err := conn.WriteMsgUDPAddrPort(payload, control, dst)
	return n, err
}

func (r *Reader) EnableReceiveTOS() error {
	raw, err := r.conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	level, opt := unix.IPPROTO_IP, unix.IP_RECVTOS
	if r.conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Is6() {
		level, opt = unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS
	}
	if err = raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), level, opt, 1) }); err != nil {
		return err
	}
	if sockErr == nil {
		r.control = make([]byte, 2*unix.CmsgSpace(4))
	}
	return sockErr
}

// Linux returns IP_RECVTOS as one byte and SO_RXQ_OVFL as a native uint32.
func datagramControl(buf []byte) (tos uint8, drops uint32, hasDrops bool) {
	for len(buf) > 0 {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(buf)
		if err != nil {
			break
		}
		if hdr.Level == unix.IPPROTO_IP && hdr.Type == unix.IP_TOS && len(data) > 0 {
			tos = data[0]
		}
		if hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_TCLASS && len(data) >= 4 {
			tos = uint8(binary.NativeEndian.Uint32(data))
		}
		if hdr.Level == unix.SOL_SOCKET && hdr.Type == unix.SO_RXQ_OVFL && len(data) >= 4 {
			drops, hasDrops = binary.NativeEndian.Uint32(data), true
		}
		buf = rest
	}
	return
}
