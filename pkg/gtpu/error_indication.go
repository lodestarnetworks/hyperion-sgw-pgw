package gtpu

import (
	"encoding/binary"
	"net/netip"
)

// ErrorIndication identifies the remote endpoint that rejected a G-PDU. The
// UDP Port extension, when present, identifies the source port of that G-PDU.
type ErrorIndication struct {
	TEID    uint32
	Address netip.Addr
	UDPPort uint16
}

func (e ErrorIndication) Marshal() ([]byte, error) {
	addr := e.Address.Unmap()
	if e.TEID == 0 || !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() || addr.Zone() != "" {
		return nil, ErrInvalidHeader
	}
	payload := []byte{16, 0, 0, 0, 0, 133, 0, byte(addr.BitLen() / 8)}
	binary.BigEndian.PutUint32(payload[1:], e.TEID)
	payload = append(payload, addr.AsSlice()...)
	h := Header{MessageType: MessageErrorIndication, Sequence: true}
	if e.UDPPort != 0 {
		h.ExtensionHeaders = []ExtensionHeader{{Type: 0x40, Content: binary.BigEndian.AppendUint16(nil, e.UDPPort)}}
	}
	return Marshal(h, payload)
}

func ParseErrorIndication(h Header, payload []byte) (ErrorIndication, error) {
	if h.MessageType != MessageErrorIndication || h.TEID != 0 || !h.Sequence || len(payload) < 8 || payload[0] != 16 || payload[5] != 133 {
		return ErrorIndication{}, ErrInvalidHeader
	}
	e := ErrorIndication{TEID: binary.BigEndian.Uint32(payload[1:5])}
	n := int(binary.BigEndian.Uint16(payload[6:8]))
	if e.TEID == 0 || (n != 4 && n != 16) || len(payload) < 8+n {
		return ErrorIndication{}, ErrInvalidLength
	}
	e.Address, _ = netip.AddrFromSlice(payload[8 : 8+n])
	if e.Address.IsUnspecified() || e.Address.IsMulticast() || e.Address.Is4In6() {
		return ErrorIndication{}, ErrInvalidHeader
	}
	for _, ext := range h.ExtensionHeaders {
		if ext.Type == 0x40 {
			if len(ext.Content) != 2 || e.UDPPort != 0 || binary.BigEndian.Uint16(ext.Content) == 0 {
				return ErrorIndication{}, ErrInvalidExtension
			}
			e.UDPPort = binary.BigEndian.Uint16(ext.Content)
		} else if ext.Type&0x80 != 0 {
			return ErrorIndication{}, ErrInvalidExtension
		}
	}
	for extra := payload[8+n:]; len(extra) > 0; {
		// Skip optional TLVs, never another mandatory tunnel identifier.
		if len(extra) < 3 || extra[0] < 128 || extra[0] == 133 {
			return ErrorIndication{}, ErrInvalidHeader
		}
		length := int(binary.BigEndian.Uint16(extra[1:3]))
		if len(extra) < 3+length {
			return ErrorIndication{}, ErrInvalidLength
		}
		extra = extra[3+length:]
	}
	return e, nil
}
