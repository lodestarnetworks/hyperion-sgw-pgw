package gtpu

import "encoding/binary"

// ValidEchoResponse checks TS 29.281 clause 7.2.2. The legacy Restart Counter
// is mandatory but its actual value carries no restart semantics. Unknown
// length-delimited optional IEs can be skipped without treating them as a restart.
func ValidEchoResponse(h Header, payload []byte) bool {
	return h.MessageType == MessageEchoResponse && validEcho(h, payload, true)
}

// ValidEchoRequest checks the path header and optional IEs in TS 29.281
// clauses 5.1 and 7.2.1 before an endpoint answers with an Echo Response.
func ValidEchoRequest(h Header, payload []byte) bool {
	return h.MessageType == MessageEchoRequest && validEcho(h, payload, false)
}

func validEcho(h Header, payload []byte, response bool) bool {
	if !h.Sequence || h.TEID != 0 || h.NPDU {
		return false
	}
	for _, ext := range h.ExtensionHeaders {
		if ext.Type&0x80 != 0 {
			return false
		}
	}
	// TS 29.281 §9.1 references TS 29.060 §§11.1.9-13. Echo
	// does not use the contents of optional IEs for liveness. Skip
	// well-framed extras and repetitions, but never read past the PDU.
	recovery := false
	var previous byte
	for len(payload) != 0 {
		kind := payload[0]
		if kind < previous {
			return false
		}
		previous = kind
		var size int
		switch {
		case kind < 128:
			length := echoTVLengths[kind]
			if length == 0 {
				// No length exists for an unknown TV. Ignore the remainder.
				return !response || recovery
			}
			size = 1 + int(length)
		case kind == 141:
			// TS 29.281 §8.5 uses a one-octet length for this list.
			if len(payload) < 2 {
				return false
			}
			size = 2 + int(payload[1])
		default:
			if len(payload) < 3 {
				return false
			}
			size = 3 + int(binary.BigEndian.Uint16(payload[1:3]))
		}
		if size > len(payload) {
			return false
		}
		if kind == 14 {
			recovery = true
		}
		payload = payload[size:]
	}
	return !response || recovery
}

// Value lengths for the fixed TV IEs defined by TS 29.060 table 37.
// A zero length denotes an unassigned type.
var echoTVLengths = [128]uint8{
	1: 1, 2: 8, 3: 6, 4: 4, 5: 4, 8: 1, 9: 28,
	11: 1, 12: 3, 13: 1, 14: 1, 15: 1, 16: 4, 17: 4, 18: 5,
	19: 1, 20: 1, 21: 1, 22: 9, 23: 1, 24: 1, 25: 2, 26: 2,
	27: 2, 28: 2, 29: 1, 127: 4,
}
