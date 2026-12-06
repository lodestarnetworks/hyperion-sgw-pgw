package gtpv2

import "encoding/binary"

// InitialEUTRANLocation encodes the TAI and/or ECGI from ordinary ULI instance 0
// into a TS 29.061 16.4.7.2 geographic value. Other location formats and
// extensions are outside this profile. The result is separate from the S5 IE.
func (ie IE) InitialEUTRANLocation() []byte {
	if ie.Type != IEULI || ie.Instance != 0 || len(ie.Value) == 0 {
		return nil
	}
	// TS 29.274 8.21, 8.21.4 and 8.21.5. Validate the whole layout before
	// selecting a component, so its PLMN can never be read at a guessed offset.
	var tai, ecgi []byte
	switch flags := ie.Value[0]; {
	case flags == 0x08 && len(ie.Value) == 6:
		tai = ie.Value[1:]
	case flags == 0x10 && len(ie.Value) == 8:
		ecgi = ie.Value[1:]
	case flags == 0x18 && len(ie.Value) == 13:
		tai, ecgi = ie.Value[1:6], ie.Value[6:]
	default:
		return nil
	}
	if tai != nil {
		tac := binary.BigEndian.Uint16(tai[3:])
		if _, err := decodePLMN(tai[:3]); err != nil || tac == 0 || tac == 0xfffe {
			tai = nil // Reserved TACs, TS 23.003 19.4.2.3.
		}
	}
	if ecgi != nil {
		eci := binary.BigEndian.Uint32(ecgi[3:]) & 0x0fffffff
		if _, err := decodePLMN(ecgi[:3]); err != nil || eci == 0 {
			ecgi = nil // Zero also denotes unavailable ECI on Gx (TS 29.212 5.3.7).
		}
	}
	var kind byte
	switch {
	case tai != nil && ecgi != nil:
		kind = 130
	case tai != nil:
		kind = 128
	case ecgi != nil:
		kind = 129
	default:
		return nil
	}
	out := make([]byte, 1, 1+len(tai)+len(ecgi))
	out[0] = kind
	out = append(out, tai...)
	if ecgi != nil {
		out = append(out, ecgi...)
		out[1+len(tai)+3] &= 0x0f // Re-encode the 28-bit ECI with zero spare bits.
	}
	return out
}
