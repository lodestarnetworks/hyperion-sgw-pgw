package gtpv2

import (
	"encoding/binary"
	"fmt"
	"sync/atomic"
)

// ARPEncoding selects how the pre-emption capability (PCI) and vulnerability
// (PVI) flags of the ARP (TS 29.274 clause 8.86) and Bearer QoS (clause 8.15)
// IEs are put on the wire.
type ARPEncoding uint32

const (
	// ARPEncodingLegacy writes 1 for "may pre-empt" and "may be pre-empted".
	// That is the inverse of TS 29.274 but it matches the VectorCore MME, so it
	// stays the default until both ends change in the same release.
	ARPEncodingLegacy ARPEncoding = iota
	// ARPEncoding3GPP follows TS 29.274, which takes the values from TS 29.212
	// clauses 5.3.46 and 5.3.47: 0 means enabled and 1 means disabled.
	ARPEncoding3GPP
)

const (
	arpPCIBit uint8 = 0x40
	arpPVIBit uint8 = 0x01
)

var arpEncoding atomic.Uint32

// ParseARPEncoding accepts the configuration values "legacy" (or empty) and
// "3gpp".
func ParseARPEncoding(value string) (ARPEncoding, error) {
	// An unset value means the TS 29.274 clause 8.15 convention, which every
	// live config already names; "legacy" stays available for an
	// MME that inverts the PCI and PVI bits.
	switch value {
	case "", "3gpp":
		return ARPEncoding3GPP, nil
	case "legacy":
		return ARPEncodingLegacy, nil
	}
	return ARPEncodingLegacy, fmt.Errorf("gtpv2: unknown ARP pre-emption encoding %q (want legacy or 3gpp)", value)
}

func (e ARPEncoding) String() string {
	if e == ARPEncoding3GPP {
		return "3gpp"
	}
	return "legacy"
}

// SetARPEncoding selects the process-wide encoding. Call it once at start-up,
// before any GTPv2 message is built or parsed.
func SetARPEncoding(encoding ARPEncoding) {
	arpEncoding.Store(uint32(encoding))
}

// CurrentARPEncoding returns the process-wide encoding.
func CurrentARPEncoding() ARPEncoding {
	return ARPEncoding(arpEncoding.Load())
}

// PreemptionBits returns the PCI (0x40) and PVI (0x01) bits of an ARP octet.
func PreemptionBits(capable, vulnerable bool) uint8 {
	standard := CurrentARPEncoding() == ARPEncoding3GPP
	var bits uint8
	if capable != standard {
		bits |= arpPCIBit
	}
	if vulnerable != standard {
		bits |= arpPVIBit
	}
	return bits
}

func preemptionFlags(octet uint8) (capable, vulnerable bool) {
	standard := CurrentARPEncoding() == ARPEncoding3GPP
	return (octet&arpPCIBit != 0) != standard, (octet&arpPVIBit != 0) != standard
}

// InvertARPPreemption translates a privately owned message between the legacy
// and 3GPP wire conventions in either direction. Preserve extension bytes,
// spare bits, TLIV headers and every unrelated IE exactly as received.
func (m Message) InvertARPPreemption() error {
	for _, ie := range m.IEs {
		if err := invertARPValue(ie.Type, ie.Value, 0); err != nil {
			return err
		}
	}
	return nil
}

func invertARPValue(typ uint8, value []byte, depth int) error {
	switch typ {
	case IEARP, IEBearerQoS:
		if len(value) < 1 || (typ == IEBearerQoS && len(value) < 22) {
			return fmt.Errorf("%w: missing ARP or Bearer QoS content", ErrMalformedIE)
		}
		value[0] ^= arpPCIBit | arpPVIBit
	case IEBearerContext:
		if depth >= maxGroupedDepth {
			return ErrGroupedDepth
		}
		for count := 0; len(value) != 0; count++ {
			if count >= maxIEsPerScope {
				return ErrTooManyIEs
			}
			if len(value) < 4 || value[0] == 0 {
				return ErrMalformedIE
			}
			length := int(binary.BigEndian.Uint16(value[1:3]))
			if length > len(value)-4 {
				return ErrMalformedIE
			}
			if err := invertARPValue(value[0], value[4:4+length], depth+1); err != nil {
				return err
			}
			value = value[4+length:]
		}
	}
	return nil
}
