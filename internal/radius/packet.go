// Package radius encodes RADIUS accounting (RFC 2866) with the 3GPP
// vendor-specific attributes of TS 29.061 clause 16, and sends it to one or
// more servers with retransmission and failover.
package radius

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Codes (RFC 2866 section 4).
const (
	CodeAccountingRequest  uint8 = 4
	CodeAccountingResponse uint8 = 5
)

// Attribute types (RFC 2865 section 5, RFC 2866 section 5, RFC 2869, RFC 3162).
const (
	AttrUserName           uint8 = 1
	AttrNASIPAddress       uint8 = 4
	AttrServiceType        uint8 = 6
	AttrFramedProtocol     uint8 = 7
	AttrFramedIPAddress    uint8 = 8
	AttrVendorSpecific     uint8 = 26
	AttrCalledStationID    uint8 = 30
	AttrCallingStationID   uint8 = 31
	AttrNASIdentifier      uint8 = 32
	AttrAcctStatusType     uint8 = 40
	AttrAcctDelayTime      uint8 = 41
	AttrAcctInputOctets    uint8 = 42
	AttrAcctOutputOctets   uint8 = 43
	AttrAcctSessionID      uint8 = 44
	AttrAcctAuthentic      uint8 = 45
	AttrAcctSessionTime    uint8 = 46
	AttrAcctInputPackets   uint8 = 47
	AttrAcctOutputPackets  uint8 = 48
	AttrAcctTerminateCause uint8 = 49
	AttrAcctInputGigawords uint8 = 52
	AttrAcctOutputGiga     uint8 = 53
	AttrEventTimestamp     uint8 = 55
	AttrNASPortType        uint8 = 61
	AttrFramedIPv6Prefix   uint8 = 97
)

// Acct-Status-Type values (RFC 2866 section 5.1).
const (
	StatusStart   uint32 = 1
	StatusStop    uint32 = 2
	StatusInterim uint32 = 3
)

// Acct-Terminate-Cause values (RFC 2866 section 5.10) used by the PGW.
const (
	TerminateUserRequest  uint32 = 1
	TerminateLostService  uint32 = 3
	TerminateAdminReset   uint32 = 6
	TerminateNASError     uint32 = 9
	TerminateNASRequest   uint32 = 10
	TerminateNASReboot    uint32 = 11
	TerminateServiceUnav  uint32 = 15
	TerminateSessionLimit uint32 = 8
)

// Vendor3GPP is the 3GPP SMI Private Enterprise Code (TS 29.061 16.4.7.2).
const Vendor3GPP uint32 = 10415

// 3GPP vendor-specific attribute types (TS 29.061 table 16.4.7.2-1).
const (
	VSAIMSI               uint8 = 1
	VSAChargingID         uint8 = 2
	VSAPDPType            uint8 = 3
	VSASGSNAddress        uint8 = 6
	VSAGGSNAddress        uint8 = 7
	VSASelectionMode      uint8 = 12
	VSASGSNIPv6Address    uint8 = 15
	VSAGGSNIPv6Address    uint8 = 16
	VSASGSNMCCMNC         uint8 = 18
	VSAIMEISV             uint8 = 20
	VSARATType            uint8 = 21
	VSAUserLocationInfo   uint8 = 22
	VSAMSTimeZone         uint8 = 23
	VSANegotiatedQoS      uint8 = 5
	VSAChargingCharacters uint8 = 13
)

// Attribute is one RADIUS attribute. A vendor-specific attribute carries its
// vendor and the vendor's type; Value is always the bare value.
type Attribute struct {
	Type       uint8
	Vendor     uint32
	VendorType uint8
	Value      []byte
}

// Packet is a RADIUS packet (RFC 2865 section 3).
type Packet struct {
	Code          uint8
	Identifier    uint8
	Authenticator [16]byte
	Attributes    []Attribute
}

const (
	headerLength = 20
	maxLength    = 4096
)

// String returns a text attribute.
func String(typ uint8, value string) Attribute { return Attribute{Type: typ, Value: []byte(value)} }

// Integer returns a 32-bit integer attribute.
func Integer(typ uint8, value uint32) Attribute {
	return Attribute{Type: typ, Value: binary.BigEndian.AppendUint32(nil, value)}
}

// Address returns an IPv4 address attribute.
func Address(typ uint8, value netip.Addr) Attribute {
	raw := value.Unmap().As4()
	return Attribute{Type: typ, Value: raw[:]}
}

// IPv6Prefix returns a Framed-IPv6-Prefix (RFC 3162 section 2.3).
func IPv6Prefix(prefix netip.Prefix) Attribute {
	bits := prefix.Bits()
	raw := prefix.Masked().Addr().As16()
	return Attribute{Type: AttrFramedIPv6Prefix, Value: append([]byte{0, byte(bits)}, raw[:(bits+7)/8]...)}
}

// VSA returns a 3GPP vendor-specific attribute.
func VSA(vendorType uint8, value []byte) Attribute {
	return Attribute{Type: AttrVendorSpecific, Vendor: Vendor3GPP, VendorType: vendorType, Value: value}
}

func (a Attribute) encodedLength() int {
	if a.Type == AttrVendorSpecific {
		return 2 + 4 + 2 + len(a.Value)
	}
	return 2 + len(a.Value)
}

func appendAttributes(out []byte, attributes []Attribute) ([]byte, error) {
	for _, a := range attributes {
		if a.Type == AttrVendorSpecific {
			if len(a.Value) > 255-8 {
				return nil, fmt.Errorf("radius: vendor attribute %d too long", a.VendorType)
			}
			out = append(out, AttrVendorSpecific, byte(8+len(a.Value)))
			out = binary.BigEndian.AppendUint32(out, a.Vendor)
			out = append(out, a.VendorType, byte(2+len(a.Value)))
			out = append(out, a.Value...)
			continue
		}
		if len(a.Value) > 253 || a.Type == 0 {
			return nil, fmt.Errorf("radius: attribute %d invalid or too long", a.Type)
		}
		out = append(out, a.Type, byte(2+len(a.Value)))
		out = append(out, a.Value...)
	}
	return out, nil
}

func (p Packet) encode() ([]byte, error) {
	length := headerLength
	for _, a := range p.Attributes {
		length += a.encodedLength()
	}
	if length > maxLength {
		return nil, errors.New("radius: packet too long")
	}
	out := make([]byte, headerLength, length)
	out[0], out[1] = p.Code, p.Identifier
	binary.BigEndian.PutUint16(out[2:4], uint16(length))
	copy(out[4:20], p.Authenticator[:])
	return appendAttributes(out, p.Attributes)
}

// EncodeRequest builds an Accounting-Request with its Request Authenticator
// (RFC 2866 section 3): MD5 over the packet with a zero authenticator,
// followed by the shared secret.
func EncodeRequest(p Packet, secret []byte) ([]byte, error) {
	p.Authenticator = [16]byte{}
	raw, err := p.encode()
	if err != nil {
		return nil, err
	}
	sum := md5.Sum(append(append([]byte(nil), raw...), secret...))
	copy(raw[4:20], sum[:])
	return raw, nil
}

// EncodeResponse builds an Accounting-Response whose Response Authenticator
// covers the request's authenticator and the secret (RFC 2866 section 3).
func EncodeResponse(p Packet, requestAuthenticator [16]byte, secret []byte) ([]byte, error) {
	p.Authenticator = requestAuthenticator
	raw, err := p.encode()
	if err != nil {
		return nil, err
	}
	sum := md5.Sum(append(append([]byte(nil), raw...), secret...))
	copy(raw[4:20], sum[:])
	return raw, nil
}

// Decode parses a packet without checking its authenticator.
func Decode(raw []byte) (Packet, error) {
	if len(raw) < headerLength {
		return Packet{}, errors.New("radius: short packet")
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < headerLength || length > len(raw) || length > maxLength {
		return Packet{}, errors.New("radius: invalid length")
	}
	raw = raw[:length]
	p := Packet{Code: raw[0], Identifier: raw[1]}
	copy(p.Authenticator[:], raw[4:20])
	for rest := raw[headerLength:]; len(rest) != 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return Packet{}, errors.New("radius: malformed attribute")
		}
		typ, value := rest[0], rest[2:rest[1]]
		rest = rest[rest[1]:]
		if typ != AttrVendorSpecific {
			p.Attributes = append(p.Attributes, Attribute{Type: typ, Value: append([]byte(nil), value...)})
			continue
		}
		if len(value) < 6 {
			return Packet{}, errors.New("radius: malformed vendor attribute")
		}
		vendor := binary.BigEndian.Uint32(value[:4])
		for sub := value[4:]; len(sub) != 0; {
			if len(sub) < 2 || sub[1] < 2 || int(sub[1]) > len(sub) {
				return Packet{}, errors.New("radius: malformed vendor sub-attribute")
			}
			p.Attributes = append(p.Attributes, Attribute{Type: AttrVendorSpecific, Vendor: vendor, VendorType: sub[0], Value: append([]byte(nil), sub[2:sub[1]]...)})
			sub = sub[sub[1]:]
		}
	}
	return p, nil
}

// VerifyRequest checks an Accounting-Request's authenticator.
func VerifyRequest(raw, secret []byte) bool {
	if len(raw) < headerLength {
		return false
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < headerLength || length > len(raw) {
		return false
	}
	check := append([]byte(nil), raw[:length]...)
	clear(check[4:20])
	sum := md5.Sum(append(check, secret...))
	return hmac.Equal(sum[:], raw[4:20])
}

// VerifyResponse checks an Accounting-Response against its request.
func VerifyResponse(raw []byte, requestAuthenticator [16]byte, secret []byte) bool {
	if len(raw) < headerLength {
		return false
	}
	length := int(binary.BigEndian.Uint16(raw[2:4]))
	if length < headerLength || length > len(raw) || length > maxLength {
		return false
	}
	// RFC 2865 section 5: every attribute is at least two octets and fits
	// in the packet; octets past Length are padding and ignored.
	for rest := raw[headerLength:length]; len(rest) != 0; {
		if len(rest) < 2 || rest[1] < 2 || int(rest[1]) > len(rest) {
			return false
		}
		rest = rest[rest[1]:]
	}
	check := append([]byte(nil), raw[:length]...)
	copy(check[4:20], requestAuthenticator[:])
	sum := md5.Sum(append(check, secret...))
	return hmac.Equal(sum[:], raw[4:20])
}

// Find returns the first attribute of a type (and 3GPP vendor type).
func (p Packet) Find(typ uint8, vendorType uint8) (Attribute, bool) {
	for _, a := range p.Attributes {
		if a.Type == typ && (typ != AttrVendorSpecific || a.Vendor == Vendor3GPP && a.VendorType == vendorType) {
			return a, true
		}
	}
	return Attribute{}, false
}

// Uint32 reads a 32-bit integer attribute.
func (a Attribute) Uint32() (uint32, bool) {
	if len(a.Value) != 4 {
		return 0, false
	}
	return binary.BigEndian.Uint32(a.Value), true
}

// Equal compares attribute values.
func (a Attribute) Equal(value []byte) bool { return bytes.Equal(a.Value, value) }
