package gtpu

import "encoding/binary"

// ParseForRelay validates one complete datagram for the intermediate SGW-U.
// For a G-PDU it removes hop-local extensions in place (TS 29.281 clause
// 5.2.1, Figure 5.2.1-2). The returned FrameLength delimits the relay frame.
func ParseForRelay(packet []byte) (Header, []byte, error) {
	h, payload, err := ParseForForwarding(packet)
	if err != nil {
		return h, nil, err
	}
	if h.FrameLength != len(packet) {
		return h, nil, ErrInvalidLength
	}
	if !h.Extension || h.MessageType != MessageGPDU {
		return h, payload, nil
	}

	// The full chain has been validated; read each successor before moving
	// its predecessor. Ordinary G-PDUs and chains with no hop-local headers
	// require no copies.
	read, write := 12, 12
	nextField := 11
	for kind := packet[11]; kind != 0; {
		size := int(packet[read]) * 4
		next := packet[read+size-1]
		if kind>>6 != 1 {
			if write != read {
				copy(packet[write:write+size], packet[read:read+size])
			}
			packet[nextField] = kind
			write += size
			nextField = write - 1
		}
		read += size
		kind = next
	}
	if read == write {
		return h, payload, nil
	}

	packet[nextField] = 0
	if write == 12 {
		h.Extension = false
		packet[0] &^= 0x04
		if !h.Sequence && !h.NPDU {
			write = 8
		}
	}
	copy(packet[write:], payload)
	h.FrameLength = write + len(payload)
	h.Length = uint16(h.FrameLength - 8)
	binary.BigEndian.PutUint16(packet[2:4], h.Length)
	return h, packet[write:h.FrameLength], nil
}
