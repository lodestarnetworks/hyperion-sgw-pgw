package transport

import (
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A diagnostic never dispatches the erroneous request to the session owner.
func (e *Endpoint) replyHeaderError(peer netip.AddrPort, frame []byte) {
	if len(frame) < 8 || frame[0]&0x10 != 0 {
		return
	}
	var reply gtpv2.Message
	switch v := frame[0] >> 5; {
	case v > gtpv2.Version:
		seq, ok := futureVersionSequence(frame)
		if !ok || !e.allowDiagnosticReply(peer.Addr(), time.Now()) {
			return
		}
		reply.Header = gtpv2.Header{MessageType: gtpv2.MessageVersionNotSupported, SequenceNumber: seq}
	case v == gtpv2.Version:
		// 7.7.3 excludes Echo, piggybacked frames, responses and truncated headers.
		// The declared payload is never parsed or used to discover a peer identity.
		if e.config.DiagnosticTEID == nil || len(frame) < 12 || frame[0]&0x08 == 0 || int(binary.BigEndian.Uint16(frame[2:4]))+4 == len(frame) {
			return
		}
		typ, ok := ExpectedResponseType(frame[1])
		if !ok || frame[1] == gtpv2.MessageEchoRequest || !e.allowDiagnosticReply(peer.Addr(), time.Now()) {
			return
		}
		seq := uint32(frame[8])<<16 | uint32(frame[9])<<8 | uint32(frame[10])
		teid := e.config.DiagnosticTEID(peer, binary.BigEndian.Uint32(frame[4:8]))
		reply = invalidLengthResponse(typ, seq, teid)
	default:
		return
	}
	wire, err := reply.MarshalBinary()
	if err != nil {
		return
	}
	if _, err = e.writeWire(wire, peer); err == nil {
		e.sent.Add(1)
	}
}

func invalidLengthResponse(typ uint8, seq, remoteTEID uint32) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{MessageType: typ, HasTEID: true, SequenceNumber: seq, TEID: remoteTEID}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseInvalidLength, 0)}}
}

// Only preconfigured addresses have slots. A monotonic clock bounds each
// source independently even when the system's wall time changes.
func (e *Endpoint) allowDiagnosticReply(peer netip.Addr, now time.Time) bool {
	e.diagnosticMu.Lock()
	defer e.diagnosticMu.Unlock()
	next, known := e.diagnosticPeers[peer]
	if !known || now.Before(next) {
		return false
	}
	e.diagnosticPeers[peer] = now.Add(time.Second)
	return true
}

func futureVersionSequence(frame []byte) (uint32, bool) {
	if len(frame) < 8 || frame[0]>>5 <= gtpv2.Version || frame[0]&0x10 != 0 || frame[1] == gtpv2.MessageVersionNotSupported {
		return 0, false
	}
	if int(binary.BigEndian.Uint16(frame[2:4]))+4 != len(frame) {
		return 0, false
	}
	pos := 4
	if frame[0]&0x08 != 0 {
		pos = 8
	}
	if len(frame) < pos+4 {
		return 0, false
	}
	return uint32(frame[pos])<<16 | uint32(frame[pos+1])<<8 | uint32(frame[pos+2]), true
}

func transactionResponse(response gtpv2.Message) (gtpv2.Message, error) {
	if response.Header.MessageType == gtpv2.MessageVersionNotSupported {
		return gtpv2.Message{}, gtpv2.ErrUnsupportedVersion
	}
	return response, nil
}
