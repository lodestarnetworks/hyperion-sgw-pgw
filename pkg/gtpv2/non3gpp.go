package gtpv2

import "fmt"

// GTP-based non-3GPP access (TS 23.402): untrusted WLAN through an ePDG on
// S2b, trusted WLAN through a TWAN on S2a. Both reuse the S5/S8 messages with
// their own F-TEID interface types and bearer-context instances.

// F-TEID interface types of the S2a and S2b reference points (TS 29.274
// table 8.22-1).
const (
	InterfaceS2bePDGGTPC  uint8 = 30
	InterfaceS2bUePDGGTPU uint8 = 31
	InterfaceS2bPGWGTPC   uint8 = 32
	InterfaceS2bUPGWGTPU  uint8 = 33
	InterfaceS2aTWANGTPU  uint8 = 34
	InterfaceS2aTWANGTPC  uint8 = 35
	InterfaceS2aPGWGTPC   uint8 = 36
	InterfaceS2aPGWGTPU   uint8 = 37
)

// RAT Type values (TS 29.274 table 8.17-1) that decide the access type.
const (
	RATTypeWLAN    uint8 = 3
	RATTypeEUTRAN  uint8 = 6
	RATTypeVirtual uint8 = 7
)

// IEAPCO is Additional Protocol Configuration Options (TS 29.274 clause
// 8.68). On S2a and S2b it carries what the UE asked for in IKEv2 or WLCP
// (TS 24.302), such as P-CSCF and DNS server addresses. Its value is coded as
// the PCO value of TS 24.008 clause 10.5.6.3.
const IEAPCO uint8 = 163

// Cause values for PDN connections that change access (TS 29.274 table
// 8.4-1).
const (
	// CauseRATChangedToNon3GPP is "RAT changed from 3GPP to Non-3GPP": a
	// Delete Bearer Request releasing the 3GPP leg after a handover to WLAN.
	CauseRATChangedToNon3GPP uint8 = 4
	// CauseAccessChangedTo3GPP is "Access changed from Non-3GPP to 3GPP":
	// a Delete Bearer Request releasing the WLAN leg after a handover to
	// E-UTRAN.
	CauseAccessChangedTo3GPP uint8 = 10
)

// indicationHandover is the Handover Indication flag, octet 5 bit 6 of the
// Indication IE (TS 29.274 clause 8.12). In Create Session it asks the PGW to
// keep the UE's address because the PDN connection moves from the other
// access (TS 23.401 clause 5.3.2.1, TS 23.402 clauses 8.2 and 8.6).
const indicationHandover = 0x20

// HandoverIndicated reports the HI flag of a message's Indication IE.
func HandoverIndicated(m Message) bool {
	ie, ok := m.Find(IEIndication, 0)
	return ok && len(ie.Value) >= 1 && ie.Value[0]&indicationHandover != 0
}

// NewHandoverIndicationIE returns an Indication IE with only HI set.
func NewHandoverIndicationIE() IE {
	return IE{Type: IEIndication, Value: []byte{indicationHandover, 0, 0}}
}

// NewAPCOIE encodes network-to-UE APCO.
func NewAPCOIE(instance uint8, pco PCO) (IE, error) {
	ie, err := encodePCO(instance, pco, false)
	if err != nil {
		return IE{}, err
	}
	ie.Type = IEAPCO
	return ie, nil
}

// RATType decodes the RAT Type IE (TS 29.274 clause 8.17).
func (ie IE) RATType() (uint8, error) {
	if ie.Type != IERATType || len(ie.Value) < 1 {
		return 0, fmt.Errorf("%w: invalid RAT Type IE", ErrMalformedIE)
	}
	return ie.Value[0], nil
}
