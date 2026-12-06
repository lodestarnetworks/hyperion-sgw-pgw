package gtpv2

import (
	"encoding/binary"
	"net/netip"
)

// IPPacket is the network and transport metadata needed by bearer classifiers.
// Length excludes any trailing capture padding. Transport is the offset of the
// terminal protocol header. Later fragments never expose transport fields.
type IPPacket struct {
	Source, Destination       netip.Addr
	Protocol, TrafficClass    uint8
	Transport, Length         int
	LaterFragment, Fragmented bool
}

// ParseIPPacket accepts ordinary IPv4 datagrams and IPv6 payloads up to
// 65535 bytes. EPS packets fit into a GTPv1-U datagram. Limit extension
// traversal and reject active source routing so a filter sees the final peer.
func ParseIPPacket(b []byte) (IPPacket, bool) {
	if len(b) < 20 {
		return IPPacket{}, false
	}
	var h IPPacket
	switch b[0] >> 4 {
	case 4:
		h.Length = int(binary.BigEndian.Uint16(b[2:4]))
		h.Transport = int(b[0]&15) * 4
		if h.Transport < 20 || h.Length < h.Transport || h.Length > len(b) {
			return IPPacket{}, false
		}
		h.Source = netip.AddrFrom4([4]byte(b[12:16]))
		h.Destination = netip.AddrFrom4([4]byte(b[16:20]))
		h.Protocol, h.TrafficClass = b[9], b[1]
		fragment := binary.BigEndian.Uint16(b[6:8])
		h.LaterFragment = fragment&0x1fff != 0
		h.Fragmented = fragment&0x3fff != 0
	case 6:
		if len(b) < 40 {
			return IPPacket{}, false
		}
		h.Length = 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if h.Length > len(b) {
			return IPPacket{}, false
		}
		h.Source = netip.AddrFrom16([16]byte(b[8:24]))
		h.Destination = netip.AddrFrom16([16]byte(b[24:40]))
		if h.Source.Is4In6() || h.Destination.Is4In6() {
			return IPPacket{}, false
		}
		h.Protocol, h.TrafficClass, h.Transport = b[6], b[0]<<4|b[1]>>4, 40
		for n := 0; ; n++ {
			offset := h.Transport
			var size int
			switch h.Protocol {
			case 0, 43, 60:
				if n >= 8 || offset+2 > h.Length || (h.Protocol == 0 && offset != 40) {
					return IPPacket{}, false
				}
				size = (int(b[offset+1]) + 1) * 8
				if offset+size > h.Length || (h.Protocol == 43 && b[offset+3] != 0) {
					return IPPacket{}, false
				}
			case 44:
				if n >= 8 || h.Fragmented || offset+8 > h.Length || b[offset+1] != 0 {
					return IPPacket{}, false
				}
				bits := binary.BigEndian.Uint16(b[offset+2 : offset+4])
				if bits&6 != 0 {
					return IPPacket{}, false
				}
				h.Fragmented, h.LaterFragment = true, bits>>3 != 0
				size = 8
			default:
				return h, true
			}
			h.Protocol, h.Transport = b[offset], offset+size
			if h.LaterFragment {
				return h, true
			}
		}
	default:
		return IPPacket{}, false
	}
	return h, true
}
