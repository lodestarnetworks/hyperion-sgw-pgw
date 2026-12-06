package dataplane

import (
	"encoding/binary"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// Only explicitly qualified tunnel paths use RFC 6040 normal encapsulation.
// Control messages have no encapsulated IP header.
func outgoingECN(wire []byte) uint8 {
	h, inner, err := gtpu.ParseForForwarding(wire)
	if err != nil || h.MessageType != gtpu.MessageGPDU || len(inner) < 2 {
		return 0
	}
	switch inner[0] >> 4 {
	case 4:
		return inner[1] & 3
	case 6:
		return (inner[1] >> 4) & 3
	default:
		return 0
	}
}

// RFC 6040 section 4.2: CE dominates ECT(1), which dominates ECT(0).
// The caller has already validated the complete inner IP header.
func decapsulateECN(p []byte, inner, outer uint8) (changed, forward bool) {
	inner &= 3
	outer &= 3
	if inner == 0 {
		return false, outer != 3
	}
	if inner == 3 || outer != 3 && !(inner == 2 && outer == 1) {
		return false, true
	}
	if p[0]>>4 == 6 {
		p[1] = p[1]&0xcf | outer<<4
		return true, true
	}
	// RFC 1624 incremental update preserves the checksum of the original
	// IPv4 header (including options) without touching the transport payload.
	oldWord := binary.BigEndian.Uint16(p[:2])
	p[1] = p[1]&0xfc | outer
	sum := uint32(^binary.BigEndian.Uint16(p[10:12])) + uint32(^oldWord) + uint32(binary.BigEndian.Uint16(p[:2]))
	for sum>>16 != 0 {
		sum = (sum & 65535) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(p[10:12], ^uint16(sum))
	return true, true
}

// Figure 4 flags five combinations for operational attention. A bounded counter
// records them without emitting a log line for every affected datagram.
func (f *Forwarder) applyECN(p []byte, inner, outer uint8) (changed, forward bool) {
	inner &= 3
	outer &= 3
	if (inner == 0 && outer != 0) || (inner == 1 && outer == 2) || (inner == 3 && outer == 1) {
		f.metrics.ecnDecapUnexpected.Add(1)
	}
	changed, forward = decapsulateECN(p, inner, outer)
	if !forward {
		f.drop(&f.metrics.ecnDecapDrops)
	}
	return changed, forward
}
