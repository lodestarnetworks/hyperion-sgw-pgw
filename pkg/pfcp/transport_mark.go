package pfcp

import "fmt"

// QCIDSCP is the operator's EPS bearer QCI to DSCP policy. An empty table
// leaves the transport alone. An enabled table uses CS0 for unlisted QCIs.
type QCIDSCP map[uint8]uint8

func (m QCIDSCP) Validate() error {
	for qci, dscp := range m {
		if qci == 0 || qci == 255 || dscp > 63 {
			return fmt.Errorf("qci_dscp: QCI %d and DSCP %d must be in 1..254 and 0..63", qci, dscp)
		}
	}
	return nil
}

// TransportMark encodes a configured DSCP as codepoint + 1; zero means absent.
// This makes CS0 distinct from an instruction to retain the current DS field.
type TransportMark uint8

func (m QCIDSCP) For(qci uint8) TransportMark {
	if len(m) == 0 {
		return 0
	}
	return TransportMark(m[qci] + 1)
}

func (v TransportMark) Apply(tos uint8) uint8 {
	if v == 0 {
		return tos
	}
	return (uint8(v)-1)<<2 | tos&3
}

func (v TransportMark) AppendTo(ies []IE) []IE {
	if v == 0 {
		return ies
	}
	return append(ies, IE{Type: IETransportLevelMarking, Value: []byte{v.Apply(0), 0xfc}})
}

// TransportLevelMarking decodes TS 29.244 §8.2.12. The two ECN bits in
// the value have no effect under the mandatory DSCP mask.
func (ie IE) TransportLevelMarking() (TransportMark, error) {
	if ie.Type != IETransportLevelMarking || len(ie.Value) < 2 || ie.Value[1] != 0xfc {
		return 0, fmt.Errorf("%w: invalid Transport Level Marking", ErrMalformedIE)
	}
	return TransportMark(1 + (ie.Value[0] >> 2)), nil
}
