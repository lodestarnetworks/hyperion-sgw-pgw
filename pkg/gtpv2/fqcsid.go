package gtpv2

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
)

// FQCSID is a Fully Qualified PDN Connection Set Identifier (TS 29.274 clause
// 8.62, TS 23.007 clause 16): the node that owns a set of PDN connections and
// the identifiers of the sets.
type FQCSID struct {
	// NodeType is 0 for an IPv4 node address, 1 for IPv6 and 2 for a
	// MCC/MNC-based identifier.
	NodeType uint8
	Node     []byte
	CSIDs    []uint16
}

// FQ-CSID instances, TS 29.274 tables 7.2.1-1, 7.2.2-1 and 7.9.1-1.
const (
	FQCSIDMMEInstance uint8 = 0 // MME-FQ-CSID in Create Session, Modify Bearer, Delete PDN Connection Set
	FQCSIDPGWResponse uint8 = 0 // PGW-FQ-CSID in Create Session and Update PDN Connection Set responses
	FQCSIDSGWInstance uint8 = 1 // SGW-FQ-CSID
	FQCSIDPGWInstance uint8 = 2 // PGW-FQ-CSID in Delete PDN Connection Set
)

// FQCSIDForAddress names CSIDs owned by the node at addr.
func FQCSIDForAddress(addr netip.Addr, csids ...uint16) FQCSID {
	addr = addr.Unmap()
	f := FQCSID{Node: addr.AsSlice(), CSIDs: slices.Clone(csids)}
	if addr.Is6() {
		f.NodeType = 1
	}
	return f
}

// FQCSID decodes an FQ-CSID IE.
func (ie IE) FQCSID() (FQCSID, error) {
	var out FQCSID
	if ie.Type != IEFQCSID || len(ie.Value) == 0 {
		return out, fmt.Errorf("%w: invalid FQ-CSID IE", ErrMalformedIE)
	}
	out.NodeType = ie.Value[0] >> 4
	count := int(ie.Value[0] & 0x0f)
	size := 4
	switch out.NodeType {
	case 0, 2:
	case 1:
		size = 16
	default:
		return out, fmt.Errorf("%w: unknown FQ-CSID node type", ErrMalformedIE)
	}
	if count == 0 || len(ie.Value) != 1+size+2*count {
		return out, fmt.Errorf("%w: FQ-CSID length", ErrMalformedIE)
	}
	out.Node = slices.Clone(ie.Value[1 : 1+size])
	for i := 0; i < count; i++ {
		out.CSIDs = append(out.CSIDs, binary.BigEndian.Uint16(ie.Value[1+size+2*i:]))
	}
	return out, nil
}

// NewFQCSIDIE encodes f with the given instance.
func NewFQCSIDIE(instance uint8, f FQCSID) (IE, error) {
	size := 4
	if f.NodeType == 1 {
		size = 16
	}
	if f.NodeType > 2 || len(f.Node) != size || len(f.CSIDs) == 0 || len(f.CSIDs) > 15 {
		return IE{}, fmt.Errorf("%w: invalid FQ-CSID", ErrMalformedIE)
	}
	value := make([]byte, 0, 1+size+2*len(f.CSIDs))
	value = append(value, f.NodeType<<4|uint8(len(f.CSIDs)))
	value = append(value, f.Node...)
	for _, csid := range f.CSIDs {
		value = binary.BigEndian.AppendUint16(value, csid)
	}
	return IE{Type: IEFQCSID, Instance: instance, Value: value}, nil
}

// Shares reports whether two FQ-CSIDs name the same node and at least one
// common connection set.
func (f FQCSID) Shares(other FQCSID) bool {
	if f.NodeType != other.NodeType || !bytes.Equal(f.Node, other.Node) {
		return false
	}
	for _, csid := range f.CSIDs {
		if slices.Contains(other.CSIDs, csid) {
			return true
		}
	}
	return false
}
