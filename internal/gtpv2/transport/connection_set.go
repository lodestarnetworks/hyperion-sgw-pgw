package transport

import (
	"encoding/binary"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// DeclineConnectionSet implements the non-storing receiver in TS 29.274
// §§7.9.1–7.9.4. An acceptance would promise immediate selective deletion
// or a recorded ownership change. Neither receiver maintains that state.
func DeclineConnectionSet(req gtpv2.Message, replyTEID uint32, recovery uint8) *gtpv2.Message {
	isDelete := req.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest
	responseType := gtpv2.MessageUpdatePDNConnectionSetResponse
	if isDelete {
		responseType = gtpv2.MessageDeletePDNConnectionSetResponse
		replyTEID = 0
	}
	cause, issue := connectionSetCause(req, isDelete, replyTEID)
	out := &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: responseType, TEID: replyTEID},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(cause, 0), gtpv2.NewRecoveryIE(recovery)},
	}
	out.IdentifyOffendingIE(issue)
	return out
}

func connectionSetCause(req gtpv2.Message, isDelete bool, replyTEID uint32) (uint8, error) {
	if !req.Header.HasTEID || (isDelete && req.Header.TEID != 0) {
		return gtpv2.CauseInvalidMessageFormat, nil
	}
	var seen uint8
	for _, ie := range req.IEs {
		if ie.Type != gtpv2.IEFQCSID || ie.Instance > 4 || (!isDelete && ie.Instance > 1) {
			continue
		}
		bit := uint8(1) << ie.Instance
		if (isDelete && seen != 0 && seen != bit) || (!isDelete && seen&bit != 0) {
			return gtpv2.CauseInvalidMessageFormat, nil
		}
		if !validConnectionSet(ie.Value, isDelete) {
			return gtpv2.CauseMandatoryIEIncorrect, ie.ValueError(gtpv2.ErrMalformedIE)
		}
		seen |= bit
	}
	// A move to an MME without partial-failure support carries the SGW
	// FQ-CSID by itself (TS 23.007 §16.2).
	if !isDelete && seen&2 == 0 {
		return gtpv2.CauseConditionalIEMissing, gtpv2.MissingRequiredIE(req.IEs, gtpv2.IEReference{Type: gtpv2.IEFQCSID, Instance: 1})
	}
	if seen == 0 {
		return gtpv2.CauseConditionalIEMissing, nil
	}
	// TS 29.274 §5.5.2: Update is per PDN. A well-formed request for
	// an unknown local tunnel (or one owned by another SGW) has no context.
	if !isDelete && replyTEID == 0 {
		return gtpv2.CauseContextNotFound, nil
	}
	return gtpv2.CauseRequestRejected, nil
}

// TS 29.274 §8.62. A single identifier is used outside the Delete procedure.
// Node-ID type 2 is an operator identifier encoded in four octets.
func validConnectionSet(value []byte, deletion bool) bool {
	if len(value) == 0 {
		return false
	}
	nodeType, count := value[0]>>4, int(value[0]&15)
	if nodeType > 2 || count == 0 || (!deletion && count != 1) {
		return false
	}
	nodeSize := 4
	if nodeType == 1 {
		nodeSize = 16
	}
	if len(value) < 1+nodeSize+2*count {
		return false
	}
	if nodeType == 2 {
		return binary.BigEndian.Uint32(value[1:5])>>12 <= 999999
	}
	address, ok := netip.AddrFromSlice(value[1 : 1+nodeSize])
	return ok && address.IsGlobalUnicast() && !address.Is4In6()
}
