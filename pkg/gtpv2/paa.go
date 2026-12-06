package gtpv2

import (
	"fmt"
	"net/netip"
)

// NewPAAIE creates an assigned PDN address. For IPv6, Prefix.Addr carries
// the UE interface identifier in the low 64 bits (TS 29.274 sections 7.2.2, 8.14).
// Keep those bits on S5/S11 even though forwarding uses the masked prefix.
func NewPAAIE(ipv4 netip.Addr, ipv6 netip.Prefix) (IE, error) {
	if err := validateAssigned(ipv4, ipv6, true); err != nil {
		return IE{}, err
	}
	var value []byte
	if ipv6.IsValid() {
		v6 := ipv6.Addr()
		raw := v6.As16()
		value = append([]byte{PDNTypeIPv6, 64}, raw[:]...)
		if ipv4.IsValid() {
			value[0] = PDNTypeIPv4v6
		}
	} else {
		value = []byte{PDNTypeIPv4}
	}
	if ipv4.IsValid() {
		raw := ipv4.As4()
		value = append(value, raw[:]...)
	}
	return IE{Type: IEPAA, Value: value}, nil
}

// ParsePAA decodes an address assigned by the PGW. A dynamic address request
// can contain zero placeholders and must be interpreted in request context.
func ParsePAA(ie IE) (netip.Addr, netip.Prefix, error) {
	return parseAssignedPAA(ie, true)
}

// ParsePeerPAA accepts a peer gateway that sends only the assigned prefix.
// The SGW transports its original IE unchanged to the serving MME.
func ParsePeerPAA(ie IE) (netip.Addr, netip.Prefix, error) {
	return parseAssignedPAA(ie, false)
}

func parseAssignedPAA(ie IE, requireIID bool) (netip.Addr, netip.Prefix, error) {
	var v4 netip.Addr
	var v6 netip.Prefix
	if ie.Type != IEPAA || len(ie.Value) == 0 {
		return v4, v6, fmt.Errorf("%w: missing PAA", ErrMalformedIE)
	}
	payload := ie.Value[1:]
	pdnType := ie.Value[0] & 0x07 // bits 8-4 are spare
	switch pdnType {
	case PDNTypeIPv4:
		if len(payload) != 4 {
			return v4, v6, fmt.Errorf("%w: invalid IPv4 PAA length", ErrMalformedIE)
		}
	case PDNTypeIPv6, PDNTypeIPv4v6:
		need := 17
		if pdnType == PDNTypeIPv4v6 {
			need += 4
		}
		if len(payload) != need || payload[0] != 64 {
			return v4, v6, fmt.Errorf("%w: invalid IPv6 PAA", ErrMalformedIE)
		}
		v6 = netip.PrefixFrom(netip.AddrFrom16([16]byte(payload[1:17])), 64)
		payload = payload[17:]
	default:
		return v4, v6, fmt.Errorf("%w: invalid PAA type", ErrMalformedIE)
	}
	if len(payload) == 4 {
		v4 = netip.AddrFrom4([4]byte(payload))
	}
	if err := validateAssigned(v4, v6, requireIID); err != nil {
		return netip.Addr{}, netip.Prefix{}, err
	}
	return v4, v6, nil
}

func validateAssigned(v4 netip.Addr, v6 netip.Prefix, requireIID bool) error {
	if !v4.IsValid() && !v6.IsValid() {
		return fmt.Errorf("%w: missing assigned PDN address", ErrMalformedIE)
	}
	if v4.IsValid() && (!v4.Is4() || v4.IsMulticast() || v4.IsUnspecified()) {
		return fmt.Errorf("%w: unusable IPv4 PAA", ErrMalformedIE)
	}
	if v6.IsValid() {
		ip := v6.Addr()
		if v6.Bits() != 64 || !ip.Is6() || ip.Is4In6() || ip.Zone() != "" || !v6.Masked().Addr().IsGlobalUnicast() || (requireIID && v6 == v6.Masked()) {
			return fmt.Errorf("%w: invalid assigned IPv6 PAA", ErrMalformedIE)
		}
	}
	return nil
}
