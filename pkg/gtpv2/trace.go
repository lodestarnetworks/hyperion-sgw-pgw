package gtpv2

import (
	"encoding/hex"
	"fmt"
	"net/netip"
)

// Subscriber and equipment trace (TS 32.422, TS 29.274 clauses 8.31 and 8.32).
const (
	MessageTraceSessionActivation   uint8 = 71
	MessageTraceSessionDeactivation uint8 = 72

	IETraceInformation uint8 = 96
	IETraceReference   uint8 = 115
)

// TraceInformation is the value of a Trace Information IE (TS 29.274 clause
// 8.31). The bit maps are those of TS 32.422 clauses 5.1 to 5.5.
type TraceInformation struct {
	// Reference is the trace reference: MCC/MNC and Trace ID, six octets.
	Reference        [6]byte
	TriggeringEvents [9]byte
	NETypes          [2]byte
	Depth            uint8
	Interfaces       [12]byte
	Collector        netip.Addr
}

const traceFixedLength = 3 + 3 + 9 + 2 + 1 + 12

// TraceInformation decodes a Trace Information IE.
func (ie IE) TraceInformation() (TraceInformation, error) {
	var out TraceInformation
	if ie.Type != IETraceInformation || len(ie.Value) != traceFixedLength+4 && len(ie.Value) != traceFixedLength+16 {
		return out, fmt.Errorf("%w: invalid Trace Information IE", ErrMalformedIE)
	}
	v := ie.Value
	copy(out.Reference[:], v[0:6])
	copy(out.TriggeringEvents[:], v[6:15])
	copy(out.NETypes[:], v[15:17])
	out.Depth = v[17]
	copy(out.Interfaces[:], v[18:30])
	collector, ok := netip.AddrFromSlice(v[30:])
	if !ok || !collector.IsValid() || collector.IsUnspecified() {
		return out, fmt.Errorf("%w: invalid trace collection entity address", ErrMalformedIE)
	}
	out.Collector = collector.Unmap()
	if _, err := decodePLMN(out.Reference[:3]); err != nil {
		return out, fmt.Errorf("%w: invalid trace reference PLMN", ErrMalformedIE)
	}
	return out, nil
}

// TraceReference decodes a Trace Reference IE (TS 29.274 clause 8.32).
func (ie IE) TraceReference() ([6]byte, error) {
	var out [6]byte
	if ie.Type != IETraceReference || len(ie.Value) != 6 {
		return out, fmt.Errorf("%w: invalid Trace Reference IE", ErrMalformedIE)
	}
	copy(out[:], ie.Value)
	if _, err := decodePLMN(out[:3]); err != nil {
		return out, fmt.Errorf("%w: invalid trace reference PLMN", ErrMalformedIE)
	}
	return out, nil
}

// NewTraceReferenceIE encodes a Trace Reference IE.
func NewTraceReferenceIE(reference [6]byte) IE {
	return IE{Type: IETraceReference, Value: append([]byte(nil), reference[:]...)}
}

// TraceReferenceString names a trace reference without any subscriber identity.
func TraceReferenceString(reference [6]byte) string { return hex.EncodeToString(reference[:]) }

// Network element types and interfaces of TS 32.422 clauses 5.4 and 5.5,
// as octet and bit within the List of NE Types and List of Interfaces.
const (
	traceNESGW = 0*8 + 7 // octet 1, bit 8
	traceNEPGW = 1*8 + 0 // octet 2, bit 1

	traceInterfacesSGW = 9  // List of Interfaces octet 10: S4, S5, S8, S11, Gxc
	traceInterfacesPGW = 10 // octet 11: S2a, S2b, S2c, S5, S6b, Gx, S8, SGi
)

// TracesSGW and TracesPGW report whether the trace covers that node type.
func (t TraceInformation) TracesSGW() bool { return t.NETypes[traceNESGW/8]&(1<<(traceNESGW%8)) != 0 }
func (t TraceInformation) TracesPGW() bool { return t.NETypes[traceNEPGW/8]&(1<<(traceNEPGW%8)) != 0 }

// SGWTracesS11 and SGWTracesS5 read the SGW interface octet.
func (t TraceInformation) SGWTracesS11() bool { return t.Interfaces[traceInterfacesSGW]&(1<<3) != 0 }
func (t TraceInformation) SGWTracesS5() bool  { return t.Interfaces[traceInterfacesSGW]&(1<<1) != 0 }

// PGWTracesS5 reads the PDN GW interface octet.
func (t TraceInformation) PGWTracesS5() bool { return t.Interfaces[traceInterfacesPGW]&(1<<3) != 0 }
