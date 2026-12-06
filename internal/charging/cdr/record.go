// Package cdr writes offline charging records for the EPC gateways: the
// PGW-CDR and SGW-CDR of TS 32.251 clause 5.1.2.2, encoded as TS 32.298
// GPRSRecord values in ASN.1 BER, in CDR files of the TS 32.297 format.
package cdr

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/ber"
)

// Kind selects the record (TS 32.298 RecordType).
type Kind uint8

const (
	SGWRecord Kind = 84
	PGWRecord Kind = 85
)

// GPRSRecord choice tags (TS 32.298 clause 5.2.2.1, GPRSChargingDataTypes).
const (
	choiceSGWRecord uint32 = 78
	choicePGWRecord uint32 = 79
)

// ChangeCondition is a container's reason (TS 32.298 ChangeCondition).
type ChangeCondition uint8

const (
	ChangeQoS           ChangeCondition = 0
	ChangeTariffTime    ChangeCondition = 1
	ChangeRecordClosure ChangeCondition = 2
	ChangeUserLocation  ChangeCondition = 12
)

// CauseForRecClosing values (TS 32.298 CauseForRecClosing).
const (
	CauseNormalRelease   = 0
	CauseAbnormalRelease = 4
	CauseVolumeLimit     = 16
	CauseTimeLimit       = 17
	CauseServingChange   = 18
	CauseMaxChangeCond   = 19
	CauseManagement      = 20
	CauseRATChange       = 22
)

// QoS is the EPC QoS of a container (TS 32.298 EPCQoSInformation).
type QoS struct {
	QCI, ARP                             uint8
	MBRUplink, MBRDownlink               uint64
	GBRUplink, GBRDownlink               uint64
	APNAMBRUplinkBPS, APNAMBRDownlinkBPS uint64
}

// Container is one ChangeOfCharCondition: the volume between two change
// points (TS 32.251 clause 5.1.2.2.1, "list of traffic data volumes").
type Container struct {
	Uplink, Downlink uint64
	Condition        ChangeCondition
	ChangeTime       time.Time
	QoS              *QoS
	UserLocation     []byte
	RAT              uint8
}

// Record is one PGW-CDR or SGW-CDR. Identity fields are filled only when the
// operator enabled them; SubscriberKey is the pseudonym otherwise carried.
type Record struct {
	Kind Kind
	// IMSI, MSISDN and IMEISV are digit strings.
	IMSI, MSISDN, IMEISV string
	// SubscriberKey goes into servedMNNAI as END_USER_PRIVATE (PGW-CDR).
	SubscriberKey string
	// GatewayAddress is the P-GW (PGW-CDR) or S-GW (SGW-CDR) address.
	GatewayAddress netip.Addr
	ChargingID     uint32
	// ServingNodes are the SGW (PGW-CDR) or MME (SGW-CDR) addresses.
	ServingNodes []netip.Addr
	APN          string
	// PDNType is TS 29.274 clause 8.34: 1 IPv4, 2 IPv6, 3 IPv4v6.
	PDNType                 uint8
	ServedIPv4              netip.Addr
	ServedIPv6              netip.Prefix
	DynamicAddress          bool
	Containers              []Container
	OpeningTime             time.Time
	Duration                time.Duration
	CauseForClosing         int
	RecordSequence          uint32 // partial records: 1, 2, ...; zero for a single record
	NodeID                  string
	LocalSequence           uint32
	ChargingCharacteristics [2]byte
	// SelectionMode: 0 serving node supplied, 3 home default (TS 32.298).
	SelectionMode     uint8
	RAT               uint8
	TimeZone          []byte
	UserLocation      []byte
	PGWAddressUsed    netip.Addr // SGW-CDR
	PDNChargingID     uint32
	StartTime         time.Time
	StopTime          time.Time
	ServingNodeIsMME  bool // ServingNodeType: mME (5) or gTPSGW (2)
	ServingPLMN       []byte
	GatewayPLMN       []byte
	ExternalReference string
}

// TimeStamp is TS 32.298 TimeStamp: YYMMDDhhmmssShhmm, BCD with an ASCII
// sign, in nine octets.
func TimeStamp(t time.Time) []byte {
	_, offset := t.Zone()
	sign := byte('+')
	if offset < 0 {
		sign, offset = '-', -offset
	}
	bcd := func(v int) byte { return byte(v/10)<<4 | byte(v%10) }
	return []byte{bcd(t.Year() % 100), bcd(int(t.Month())), bcd(t.Day()), bcd(t.Hour()), bcd(t.Minute()), bcd(t.Second()),
		sign, bcd(offset / 3600), bcd(offset % 3600 / 60)}
}

// ParseTimeStamp reads a TimeStamp.
func ParseTimeStamp(raw []byte) (time.Time, error) {
	if len(raw) != 9 || raw[6] != '+' && raw[6] != '-' {
		return time.Time{}, errors.New("cdr: invalid TimeStamp")
	}
	digit := func(b byte) (int, error) {
		high, low := int(b>>4), int(b&0x0f)
		if high > 9 || low > 9 {
			return 0, errors.New("cdr: invalid BCD")
		}
		return high*10 + low, nil
	}
	var fields [8]int
	for index, b := range append(raw[:6:6], raw[7:]...) {
		value, err := digit(b)
		if err != nil {
			return time.Time{}, err
		}
		fields[index] = value
	}
	offset := fields[6]*3600 + fields[7]*60
	if raw[6] == '-' {
		offset = -offset
	}
	return time.Date(2000+fields[0], time.Month(fields[1]), fields[2], fields[3], fields[4], fields[5], 0, time.FixedZone("", offset)), nil
}

// TBCD encodes digits two per octet, low nibble first, filled with F (TS
// 29.002 TBCD-STRING).
func TBCD(digits string) ([]byte, error) {
	out := make([]byte, 0, (len(digits)+1)/2)
	for index := 0; index < len(digits); index += 2 {
		low := digits[index]
		high := byte('F')
		if index+1 < len(digits) {
			high = digits[index+1]
		}
		if low < '0' || low > '9' || high != 'F' && (high < '0' || high > '9') {
			return nil, errors.New("cdr: TBCD needs decimal digits")
		}
		nibble := func(c byte) byte {
			if c == 'F' {
				return 0x0f
			}
			return c - '0'
		}
		out = append(out, nibble(high)<<4|nibble(low))
	}
	return out, nil
}

// ParseTBCD reads a TBCD-STRING.
func ParseTBCD(raw []byte) string {
	var b strings.Builder
	for _, octet := range raw {
		for _, nibble := range []byte{octet & 0x0f, octet >> 4} {
			if nibble <= 9 {
				b.WriteByte('0' + nibble)
			}
		}
	}
	return b.String()
}

// gsnAddress is GSNAddress ::= IPAddress, a CHOICE: iPBinV4Address [0] or
// iPBinV6Address [1].
func gsnAddress(a netip.Addr) ber.Value {
	if a.Unmap().Is4() {
		raw := a.Unmap().As4()
		return ber.Context(0, raw[:])
	}
	raw := a.As16()
	return ber.Context(1, raw[:])
}

func parseGSNAddress(v ber.Value) (netip.Addr, error) {
	if v.Class != ber.ContextSpecific || v.Constructed {
		return netip.Addr{}, errors.New("cdr: invalid GSN address")
	}
	address, ok := netip.AddrFromSlice(v.Content)
	if !ok || v.Tag == 0 && len(v.Content) != 4 || v.Tag == 1 && len(v.Content) != 16 {
		return netip.Addr{}, errors.New("cdr: invalid GSN address")
	}
	return address, nil
}

func unsigned(tag uint32, value uint64) ber.Value { return ber.Context(tag, ber.Unsigned(value)) }

// msisdn is ISDN-AddressString: nature of address international, E.164.
func msisdn(digits string) ([]byte, error) {
	tbcd, err := TBCD(digits)
	if err != nil {
		return nil, err
	}
	return append([]byte{0x91}, tbcd...), nil
}

// pdpType is PDPType (TS 32.298): IETF organisation F1, then 21 IPv4, 57
// IPv6 or 8D IPv4v6 (TS 29.060 clause 7.7.27).
func pdpType(pdnType uint8) []byte {
	switch pdnType {
	case 2:
		return []byte{0xf1, 0x57}
	case 3:
		return []byte{0xf1, 0x8d}
	default:
		return []byte{0xf1, 0x21}
	}
}

func pdpAddress(tag uint32, address netip.Addr) ber.Value {
	// PDPAddress ::= CHOICE { iPAddress [0] IPAddress, ... }: explicit.
	return ber.ContextConstructed(tag, ber.ContextConstructed(0, gsnAddress(address)))
}

func (q QoS) encode(tag uint32) ber.Value {
	children := []ber.Value{unsigned(1, uint64(q.QCI))}
	add := func(child uint32, value uint64) {
		if value != 0 {
			children = append(children, unsigned(child, value))
		}
	}
	add(2, q.MBRUplink)
	add(3, q.MBRDownlink)
	add(4, q.GBRUplink)
	add(5, q.GBRDownlink)
	add(6, uint64(q.ARP))
	add(7, q.APNAMBRUplinkBPS)
	add(8, q.APNAMBRDownlinkBPS)
	return ber.ContextConstructed(tag, children...)
}

func (c Container) encode() ber.Value {
	children := []ber.Value{
		unsigned(3, c.Uplink), unsigned(4, c.Downlink),
		ber.Context(5, ber.Integer(int64(c.Condition))),
		ber.Context(6, TimeStamp(c.ChangeTime)),
	}
	if len(c.UserLocation) != 0 {
		children = append(children, ber.Context(8, c.UserLocation))
	}
	if c.QoS != nil {
		children = append(children, c.QoS.encode(9))
	}
	if c.RAT != 0 {
		children = append(children, unsigned(14, uint64(c.RAT)))
	}
	return ber.Constructed(ber.Universal, ber.TagSequence, children...)
}

// Encode returns the GPRSRecord choice for the record (TS 32.298 clause
// 5.2.2.1): pGWRecord [79] or sGWRecord [78], each a SET of IMPLICIT
// context-tagged fields.
func (r Record) Encode() ([]byte, error) {
	if r.Kind != PGWRecord && r.Kind != SGWRecord {
		return nil, errors.New("cdr: unknown record type")
	}
	if !r.GatewayAddress.IsValid() || r.OpeningTime.IsZero() {
		return nil, errors.New("cdr: record needs a gateway address and an opening time")
	}
	fields := []ber.Value{ber.Context(0, ber.Integer(int64(r.Kind)))}
	if r.IMSI != "" {
		imsi, err := TBCD(r.IMSI)
		if err != nil {
			return nil, err
		}
		fields = append(fields, ber.Context(3, imsi))
	}
	fields = append(fields, ber.ContextConstructed(4, gsnAddress(r.GatewayAddress)), unsigned(5, uint64(r.ChargingID)))
	nodes := make([]ber.Value, 0, len(r.ServingNodes))
	for _, node := range r.ServingNodes {
		nodes = append(nodes, gsnAddress(node))
	}
	fields = append(fields, ber.ContextConstructed(6, nodes...))
	if r.APN != "" {
		fields = append(fields, ber.Context(7, []byte(r.APN)))
	}
	if r.PDNType != 0 {
		fields = append(fields, ber.Context(8, pdpType(r.PDNType)))
	}
	switch {
	case r.ServedIPv4.IsValid():
		fields = append(fields, pdpAddress(9, r.ServedIPv4))
	case r.ServedIPv6.IsValid():
		fields = append(fields, pdpAddress(9, r.ServedIPv6.Addr()))
	}
	if r.Kind == PGWRecord && r.DynamicAddress {
		fields = append(fields, ber.Context(11, ber.Boolean(true)))
	}
	containers := make([]ber.Value, 0, len(r.Containers))
	for _, c := range r.Containers {
		containers = append(containers, c.encode())
	}
	fields = append(fields, ber.ContextConstructed(12, containers...),
		ber.Context(13, TimeStamp(r.OpeningTime)),
		unsigned(14, uint64(max(r.Duration/time.Second, 0))),
		ber.Context(15, ber.Integer(int64(r.CauseForClosing))))
	if r.RecordSequence != 0 {
		fields = append(fields, unsigned(17, uint64(r.RecordSequence)))
	}
	if r.NodeID != "" {
		fields = append(fields, ber.Context(18, []byte(r.NodeID)))
	}
	fields = append(fields, unsigned(20, uint64(r.LocalSequence)))
	if r.MSISDN != "" {
		number, err := msisdn(r.MSISDN)
		if err != nil {
			return nil, err
		}
		fields = append(fields, ber.Context(22, number))
	}
	fields = append(fields, ber.Context(23, r.ChargingCharacteristics[:]), ber.Context(24, ber.Integer(int64(r.SelectionMode))))
	if len(r.ServingPLMN) == 3 {
		fields = append(fields, ber.Context(27, r.ServingPLMN))
	}
	if r.IMEISV != "" {
		imei, err := TBCD(r.IMEISV)
		if err != nil {
			return nil, err
		}
		fields = append(fields, ber.Context(29, imei))
	}
	if r.RAT != 0 {
		fields = append(fields, unsigned(30, uint64(r.RAT)))
	}
	if len(r.TimeZone) == 2 {
		fields = append(fields, ber.Context(31, r.TimeZone))
	}
	if len(r.UserLocation) != 0 {
		fields = append(fields, ber.Context(32, r.UserLocation))
	}
	servingType := int64(2) // gTPSGW
	if r.ServingNodeIsMME {
		servingType = 5 // mME
	}
	fields = append(fields, ber.ContextConstructed(35, ber.Primitive(ber.Universal, ber.TagEnumerated, ber.Integer(servingType))))
	switch r.Kind {
	case PGWRecord:
		if r.SubscriberKey != "" {
			// servedMNNAI [36] SubscriptionID: endUserPrivate (4).
			fields = append(fields, ber.ContextConstructed(36, ber.Context(0, ber.Integer(4)), ber.Context(1, []byte(r.SubscriberKey))))
		}
		if len(r.GatewayPLMN) == 3 {
			fields = append(fields, ber.Context(37, r.GatewayPLMN))
		}
	case SGWRecord:
		if r.PGWAddressUsed.IsValid() {
			fields = append(fields, ber.ContextConstructed(36, gsnAddress(r.PGWAddressUsed)))
		}
		if len(r.GatewayPLMN) == 3 {
			fields = append(fields, ber.Context(37, r.GatewayPLMN))
		}
	}
	if !r.StartTime.IsZero() {
		fields = append(fields, ber.Context(38, TimeStamp(r.StartTime)))
	}
	if !r.StopTime.IsZero() {
		fields = append(fields, ber.Context(39, TimeStamp(r.StopTime)))
	}
	pdnTag := uint32(41)
	if r.Kind == SGWRecord {
		pdnTag = 40
	}
	if r.PDNChargingID != 0 {
		fields = append(fields, unsigned(pdnTag, uint64(r.PDNChargingID)))
	}
	if r.Kind == PGWRecord && r.ServedIPv4.IsValid() && r.ServedIPv6.IsValid() {
		// servedPDPPDNAddressExt [45]: the IPv6 half of an IPv4v6 PDN.
		fields = append(fields, pdpAddress(45, r.ServedIPv6.Addr()))
	}
	choice := choicePGWRecord
	if r.Kind == SGWRecord {
		choice = choiceSGWRecord
	}
	return ber.Marshal(ber.ContextConstructed(choice, fields...))
}

// Decode reads a record Encode produced, for round-trip checks and readers.
func Decode(raw []byte) (Record, error) {
	value, rest, err := ber.Unmarshal(raw)
	if err != nil {
		return Record{}, err
	}
	if len(rest) != 0 || value.Class != ber.ContextSpecific || !value.Constructed || value.Tag != choicePGWRecord && value.Tag != choiceSGWRecord {
		return Record{}, errors.New("cdr: not a PGW or SGW record")
	}
	var r Record
	field := func(tag uint32) (ber.Value, bool) { return value.Child(ber.ContextSpecific, tag) }
	number := func(tag uint32) uint64 {
		if v, ok := field(tag); ok {
			n, _ := ber.ParseUnsigned(v.Content)
			return n
		}
		return 0
	}
	kind := number(0)
	r.Kind = Kind(kind)
	if r.Kind == PGWRecord && value.Tag != choicePGWRecord || r.Kind == SGWRecord && value.Tag != choiceSGWRecord {
		return Record{}, fmt.Errorf("cdr: record type %d under choice %d", kind, value.Tag)
	}
	if v, ok := field(3); ok {
		r.IMSI = ParseTBCD(v.Content)
	}
	if v, ok := field(4); ok && len(v.Children) == 1 {
		if r.GatewayAddress, err = parseGSNAddress(v.Children[0]); err != nil {
			return Record{}, err
		}
	}
	r.ChargingID = uint32(number(5))
	if v, ok := field(6); ok {
		for _, child := range v.Children {
			address, err := parseGSNAddress(child)
			if err != nil {
				return Record{}, err
			}
			r.ServingNodes = append(r.ServingNodes, address)
		}
	}
	if v, ok := field(7); ok {
		r.APN = string(v.Content)
	}
	if v, ok := field(8); ok && len(v.Content) == 2 {
		r.PDNType = map[byte]uint8{0x21: 1, 0x57: 2, 0x8d: 3}[v.Content[1]]
	}
	if v, ok := field(9); ok && len(v.Children) == 1 && len(v.Children[0].Children) == 1 {
		address, err := parseGSNAddress(v.Children[0].Children[0])
		if err != nil {
			return Record{}, err
		}
		if address.Is4() {
			r.ServedIPv4 = address
		} else {
			r.ServedIPv6 = netip.PrefixFrom(address, 64)
		}
	}
	if v, ok := field(45); ok && len(v.Children) == 1 && len(v.Children[0].Children) == 1 {
		address, err := parseGSNAddress(v.Children[0].Children[0])
		if err != nil {
			return Record{}, err
		}
		r.ServedIPv6 = netip.PrefixFrom(address, 64)
	}
	if v, ok := field(11); ok {
		r.DynamicAddress = len(v.Content) == 1 && v.Content[0] != 0
	}
	if v, ok := field(12); ok {
		for _, sequence := range v.Children {
			c, err := decodeContainer(sequence)
			if err != nil {
				return Record{}, err
			}
			r.Containers = append(r.Containers, c)
		}
	}
	if v, ok := field(13); ok {
		if r.OpeningTime, err = ParseTimeStamp(v.Content); err != nil {
			return Record{}, err
		}
	}
	r.Duration = time.Duration(number(14)) * time.Second
	if v, ok := field(15); ok {
		cause, _ := ber.ParseInteger(v.Content)
		r.CauseForClosing = int(cause)
	}
	r.RecordSequence = uint32(number(17))
	if v, ok := field(18); ok {
		r.NodeID = string(v.Content)
	}
	r.LocalSequence = uint32(number(20))
	if v, ok := field(22); ok && len(v.Content) > 1 {
		r.MSISDN = ParseTBCD(v.Content[1:])
	}
	if v, ok := field(23); ok && len(v.Content) == 2 {
		copy(r.ChargingCharacteristics[:], v.Content)
	}
	r.SelectionMode = uint8(number(24))
	if v, ok := field(27); ok {
		r.ServingPLMN = v.Content
	}
	if v, ok := field(29); ok {
		r.IMEISV = ParseTBCD(v.Content)
	}
	r.RAT = uint8(number(30))
	if v, ok := field(31); ok {
		r.TimeZone = v.Content
	}
	if v, ok := field(32); ok {
		r.UserLocation = v.Content
	}
	if v, ok := field(35); ok && len(v.Children) == 1 {
		kind, _ := ber.ParseInteger(v.Children[0].Content)
		r.ServingNodeIsMME = kind == 5
	}
	if v, ok := field(36); ok {
		if r.Kind == PGWRecord {
			if data, ok := v.Child(ber.ContextSpecific, 1); ok {
				r.SubscriberKey = string(data.Content)
			}
		} else if len(v.Children) == 1 {
			if r.PGWAddressUsed, err = parseGSNAddress(v.Children[0]); err != nil {
				return Record{}, err
			}
		}
	}
	if v, ok := field(37); ok {
		r.GatewayPLMN = v.Content
	}
	for tag, target := range map[uint32]*time.Time{38: &r.StartTime, 39: &r.StopTime} {
		if v, ok := field(tag); ok {
			if *target, err = ParseTimeStamp(v.Content); err != nil {
				return Record{}, err
			}
		}
	}
	if r.Kind == PGWRecord {
		r.PDNChargingID = uint32(number(41))
	} else {
		r.PDNChargingID = uint32(number(40))
	}
	return r, nil
}

func decodeContainer(v ber.Value) (Container, error) {
	if v.Class != ber.Universal || v.Tag != ber.TagSequence {
		return Container{}, errors.New("cdr: invalid ChangeOfCharCondition")
	}
	var c Container
	get := func(tag uint32) (ber.Value, bool) { return v.Child(ber.ContextSpecific, tag) }
	number := func(tag uint32) uint64 {
		if field, ok := get(tag); ok {
			n, _ := ber.ParseUnsigned(field.Content)
			return n
		}
		return 0
	}
	c.Uplink, c.Downlink = number(3), number(4)
	c.Condition = ChangeCondition(number(5))
	field, ok := get(6)
	if !ok {
		return Container{}, errors.New("cdr: container without changeTime")
	}
	var err error
	if c.ChangeTime, err = ParseTimeStamp(field.Content); err != nil {
		return Container{}, err
	}
	if field, ok := get(8); ok {
		c.UserLocation = field.Content
	}
	if field, ok := get(9); ok {
		q := &QoS{}
		read := func(tag uint32) uint64 {
			if child, ok := field.Child(ber.ContextSpecific, tag); ok {
				n, _ := ber.ParseUnsigned(child.Content)
				return n
			}
			return 0
		}
		q.QCI, q.MBRUplink, q.MBRDownlink = uint8(read(1)), read(2), read(3)
		q.GBRUplink, q.GBRDownlink, q.ARP = read(4), read(5), uint8(read(6))
		q.APNAMBRUplinkBPS, q.APNAMBRDownlinkBPS = read(7), read(8)
		c.QoS = q
	}
	c.RAT = uint8(number(14))
	return c, nil
}
