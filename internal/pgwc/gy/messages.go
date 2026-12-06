// Package gy is the PGW-C's online charging client: Diameter Credit-Control
// (RFC 4006, application 4) towards an OCS as profiled for the PS domain by
// TS 32.299 (Gy) and TS 32.251 clause 5.2.
//
// One credit-control session belongs to one PDN connection. Each configured
// rating group gets its own Multiple-Services-Credit-Control, and its quota
// is enforced in the PGW-U through a PFCP URR (TS 29.244 clause 5.2.2).
package gy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/diameter"
)

// ApplicationID is Diameter Credit-Control (RFC 4006 section 1.3).
const ApplicationID uint32 = 4

// DefaultServiceContext identifies PS charging (TS 32.299 clause 7.1.12,
// TS 32.251 clause 7.1.2).
const DefaultServiceContext = "32251@3gpp.org"

const vendor = diameter.Vendor3GPP

// RFC 4006 section 8.3.
const (
	requestInitial     uint32 = 1
	requestUpdate      uint32 = 2
	requestTermination uint32 = 3
)

// RFC 4006 section 8.47 and TS 32.299 clause 7.2.204 (END_USER_PRIVATE).
const (
	subscriptionE164    = 0
	subscriptionIMSI    = 1
	subscriptionPrivate = 4
)

// ReportingReason (TS 32.299 clause 7.2.175).
type ReportingReason uint32

const (
	ReasonThreshold            ReportingReason = 0
	ReasonQuotaHoldingTime     ReportingReason = 1
	ReasonFinal                ReportingReason = 2
	ReasonQuotaExhausted       ReportingReason = 3
	ReasonValidityTime         ReportingReason = 4
	ReasonOtherQuotaType       ReportingReason = 5
	ReasonRatingConditionChage ReportingReason = 6
	ReasonForcedReauthorise    ReportingReason = 7
	ReasonPoolExhausted        ReportingReason = 8
)

// FailureHandling is Credit-Control-Failure-Handling (RFC 4006 section 8.14).
type FailureHandling uint8

const (
	FailureTerminate         FailureHandling = 0
	FailureContinue          FailureHandling = 1
	FailureRetryAndTerminate FailureHandling = 2
)

// FinalAction is Final-Unit-Action (RFC 4006 section 8.35).
type FinalAction uint8

const (
	FinalTerminate FinalAction = 0
	FinalRedirect  FinalAction = 1
	FinalRestrict  FinalAction = 2
)

// RFC 4006 section 9.1 and the AVPs this client reads and writes. Codes come
// from go-diameter where it names them.
const (
	avpCCInputOctets      = avp.CCInputOctets
	avpCCOutputOctets     = avp.CCOutputOctets
	avpCCTotalOctets      = avp.CCTotalOctets
	avpCCTime             = avp.CCTime
	avpMSCC               = avp.MultipleServicesCreditControl
	avpGSU                = avp.GrantedServiceUnit
	avpRSU                = avp.RequestedServiceUnit
	avpUSU                = avp.UsedServiceUnit
	avpRatingGroup        = avp.RatingGroup
	avpServiceIdentifier  = avp.ServiceIdentifier
	avpValidityTime       = avp.ValidityTime
	avpFUI                = avp.FinalUnitIndication
	avpFinalUnitAction    = avp.FinalUnitAction
	avpRestrictionFilter  = avp.RestrictionFilterRule
	avpFilterID           = avp.FilterID
	avpRedirectServer     = avp.RedirectServer
	avpRedirectAddrType   = avp.RedirectAddressType
	avpRedirectAddress    = avp.RedirectServerAddress
	avpCCFH               = avp.CreditControlFailureHandling
	avpVolumeThreshold    = 869 // Volume-Quota-Threshold, 3GPP
	avpTimeThreshold      = 868 // Time-Quota-Threshold, 3GPP
	avpReportingReason    = 872 // 3GPP
	avpServiceInformation = 873 // 3GPP
	avpPSInformation      = 874 // 3GPP
	avpChargingID         = 2   // 3GPP-Charging-Id
	avpPDPType            = 3   // 3GPP-PDP-Type
	avpSGSNMCCMNC         = 18  // 3GPP-SGSN-MCC-MNC
	avpRATType            = 21  // 3GPP-RAT-Type
	avpUserLocation       = 22  // 3GPP-User-Location-Info
	avpMSTimeZone         = 23  // 3GPP-MS-TimeZone
	avpGGSNAddress        = 847
	avpPDPAddress         = 1227
	avpSGSNAddress        = 1228
	avpPDNChargingID      = 2050
	avpNSAPI              = 10 // 3GPP-NSAPI
)

// Units are an amount of service: octets and seconds (RFC 4006 section 8.17
// Granted-Service-Unit, 8.19 Used-Service-Unit). Input is uplink (from the
// UE), output is downlink (towards the UE).
type Units struct {
	HasTotal, HasInput, HasOutput, HasTime bool
	Total, Input, Output                   uint64
	Time                                   uint32
}

// Empty reports whether no unit type is present.
func (u Units) Empty() bool { return !u.HasTotal && !u.HasInput && !u.HasOutput && !u.HasTime }

// Usage is what the PGW-U measured for one rating group and the client has
// not yet reported.
type Usage struct {
	Input, Output uint64
	Seconds       uint32
}

func (u Usage) add(other Usage) Usage {
	return Usage{Input: u.Input + other.Input, Output: u.Output + other.Output, Seconds: u.Seconds + other.Seconds}
}

func (u Usage) zero() bool { return u == Usage{} }

// FinalUnit is a Final-Unit-Indication (RFC 4006 section 5.6): the grant is
// the last one; when it is used up the action applies.
type FinalUnit struct {
	Action FinalAction
	// RestrictionFilters are IPFilterRule strings (RFC 6733 4.3) that stay
	// allowed under RESTRICT_ACCESS; FilterIDs name local filter lists.
	RestrictionFilters, FilterIDs []string
	// RedirectAddress is the top-up server for REDIRECT.
	RedirectAddressType uint8
	RedirectAddress     string
}

// Grant is one rating group's answer (TS 32.299 clause 6.3.4).
type Grant struct {
	RatingGroup       uint32
	ServiceIdentifier uint32
	// ResultCode is the MSCC Result-Code, or the command's when absent.
	ResultCode uint32
	Units      Units
	// VolumeThreshold and TimeThreshold are the remaining amounts at which
	// to ask for more (TS 32.299 clauses 7.2.248 and 7.2.235); zero is none.
	VolumeThreshold uint64
	TimeThreshold   uint32
	// ValidityTime ends the grant (RFC 4006 section 8.33); zero is none.
	ValidityTime time.Duration
	Final        *FinalUnit
}

// Answer is a parsed Credit-Control-Answer.
type Answer struct {
	ResultCode, ResultVendor uint32
	FailureHandling          *FailureHandling
	Grants                   []Grant
}

// Access is the PDN context the CCR-I carries in PS-Information (TS 32.299
// clause 7.2.158). It never holds subscriber identities.
type Access struct {
	ChargingID       uint32
	APN              string
	EBI              uint8
	PDNType          uint8 // TS 29.274 clause 8.34: 1 IPv4, 2 IPv6, 3 IPv4v6
	IPv4             netip.Addr
	IPv6             netip.Prefix
	SGWAddress       netip.Addr
	PGWAddress       netip.Addr
	RAT              uint8 // TS 29.274 table 8.17-1
	ServingPLMN      string
	TimeZone         []byte
	UserLocationInfo []byte
}

// Subscriber is what the operator allowed the CCR-I to identify.
type Subscriber struct {
	IMSI, MSISDN, IMEISV string
	// Pseudonym is the salted SubscriberKey, sent as END_USER_PRIVATE when
	// no raw identity is enabled.
	Pseudonym string
}

// RatingGroupRequest asks for units in one rating group.
type RatingGroupRequest struct {
	RatingGroup       uint32
	ServiceIdentifier uint32
	Requested         Units
	Used              *Usage
	Reason            ReportingReason
	// Release reports usage without asking for more (FINAL and QHT).
	Release bool
}

type origin struct {
	host, realm, peerHost, peerRealm, context string
}

func (o origin) request(sessionID string, kind, number uint32) *diam.Message {
	m := diam.NewRequest(diam.CreditControl, ApplicationID, nil)
	m.Header.CommandFlags |= diam.ProxiableFlag
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(sessionID))
	m.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(o.host))
	m.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(o.realm))
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(o.peerRealm))
	if o.peerHost != "" {
		m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(o.peerHost))
	}
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(ApplicationID))
	m.NewAVP(avp.ServiceContextID, avp.Mbit, 0, datatype.UTF8String(o.context))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(kind))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(number))
	m.NewAVP(avp.EventTimestamp, avp.Mbit, 0, datatype.Time(time.Now()))
	return m
}

func vendorAVP(code uint32, value datatype.Type) *diam.AVP {
	return diam.NewAVP(code, avp.Vbit|avp.Mbit, vendor, value)
}

func unitsAVP(code uint32, u Units) *diam.AVP {
	children := make([]*diam.AVP, 0, 4)
	if u.HasTime {
		children = append(children, diam.NewAVP(avpCCTime, avp.Mbit, 0, datatype.Unsigned32(u.Time)))
	}
	if u.HasTotal {
		children = append(children, diam.NewAVP(avpCCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(u.Total)))
	}
	if u.HasInput {
		children = append(children, diam.NewAVP(avpCCInputOctets, avp.Mbit, 0, datatype.Unsigned64(u.Input)))
	}
	if u.HasOutput {
		children = append(children, diam.NewAVP(avpCCOutputOctets, avp.Mbit, 0, datatype.Unsigned64(u.Output)))
	}
	return diam.NewAVP(code, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

// usedAVP is a Used-Service-Unit with its Reporting-Reason (TS 32.299
// clause 7.2.214: the reason inside the USU applies to those units).
func usedAVP(used Usage, reason ReportingReason) *diam.AVP {
	children := []*diam.AVP{
		diam.NewAVP(avpCCTime, avp.Mbit, 0, datatype.Unsigned32(used.Seconds)),
		diam.NewAVP(avpCCTotalOctets, avp.Mbit, 0, datatype.Unsigned64(used.Input+used.Output)),
		diam.NewAVP(avpCCInputOctets, avp.Mbit, 0, datatype.Unsigned64(used.Input)),
		diam.NewAVP(avpCCOutputOctets, avp.Mbit, 0, datatype.Unsigned64(used.Output)),
		vendorAVP(avpReportingReason, datatype.Enumerated(reason)),
	}
	return diam.NewAVP(avpUSU, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

func msccAVP(r RatingGroupRequest) *diam.AVP {
	children := make([]*diam.AVP, 0, 4)
	if !r.Release {
		children = append(children, unitsAVP(avpRSU, r.Requested))
	}
	if r.Used != nil {
		children = append(children, usedAVP(*r.Used, r.Reason))
	}
	if r.ServiceIdentifier != 0 {
		children = append(children, diam.NewAVP(avpServiceIdentifier, avp.Mbit, 0, datatype.Unsigned32(r.ServiceIdentifier)))
	}
	children = append(children, diam.NewAVP(avpRatingGroup, avp.Mbit, 0, datatype.Unsigned32(r.RatingGroup)))
	return diam.NewAVP(avpMSCC, avp.Mbit, 0, &diam.GroupedAVP{AVP: children})
}

// initialRequest is the CCR-I (TS 32.299 clause 6.4.2, table 6.4.2).
func (o origin) initialRequest(sessionID string, subscriber Subscriber, access Access, groups []RatingGroupRequest) *diam.Message {
	m := o.request(sessionID, requestInitial, 0)
	addSubscription := func(kind int, value string) {
		m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(kind)),
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String(value)),
		}})
	}
	if subscriber.IMSI != "" {
		addSubscription(subscriptionIMSI, subscriber.IMSI)
	}
	if subscriber.MSISDN != "" {
		addSubscription(subscriptionE164, subscriber.MSISDN)
	}
	if subscriber.IMSI == "" && subscriber.MSISDN == "" && subscriber.Pseudonym != "" {
		addSubscription(subscriptionPrivate, subscriber.Pseudonym)
	}
	m.NewAVP(avp.MultipleServicesIndicator, avp.Mbit, 0, datatype.Enumerated(1))
	for _, group := range groups {
		m.AddAVP(msccAVP(group))
	}
	// RFC 4006 section 8.49: IMEISV as decimal digits in an OctetString.
	if subscriber.IMEISV != "" {
		m.NewAVP(avp.UserEquipmentInfo, 0, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.UserEquipmentInfoType, 0, 0, datatype.Enumerated(0)),
			diam.NewAVP(avp.UserEquipmentInfoValue, 0, 0, datatype.OctetString(subscriber.IMEISV)),
		}})
	}
	m.AddAVP(serviceInformation(access))
	return m
}

// serviceInformation is Service-Information with PS-Information (TS 32.299
// clauses 7.2.192 and 7.2.158). The PDN context lets the OCS correlate with
// the CDRs of the same charging identifier.
func serviceInformation(a Access) *diam.AVP {
	var charging [4]byte
	binary.BigEndian.PutUint32(charging[:], a.ChargingID)
	ps := []*diam.AVP{
		vendorAVP(avpChargingID, datatype.OctetString(charging[:])),
		vendorAVP(avpPDNChargingID, datatype.Unsigned32(a.ChargingID)),
	}
	// TS 29.061 clause 16.4.7.2: 0 IPv4, 2 IPv6, 3 IPv4v6.
	switch a.PDNType {
	case 1:
		ps = append(ps, vendorAVP(avpPDPType, datatype.Enumerated(0)))
	case 2:
		ps = append(ps, vendorAVP(avpPDPType, datatype.Enumerated(2)))
	case 3:
		ps = append(ps, vendorAVP(avpPDPType, datatype.Enumerated(3)))
	}
	if a.IPv4.IsValid() {
		ps = append(ps, vendorAVP(avpPDPAddress, datatype.Address(a.IPv4.AsSlice())))
	}
	if a.IPv6.IsValid() {
		ps = append(ps, vendorAVP(avpPDPAddress, datatype.Address(a.IPv6.Addr().AsSlice())))
	}
	if a.SGWAddress.IsValid() {
		ps = append(ps, vendorAVP(avpSGSNAddress, datatype.Address(a.SGWAddress.AsSlice())))
	}
	if a.PGWAddress.IsValid() {
		ps = append(ps, vendorAVP(avpGGSNAddress, datatype.Address(a.PGWAddress.AsSlice())))
	}
	if a.EBI != 0 {
		ps = append(ps, vendorAVP(avpNSAPI, datatype.OctetString([]byte{a.EBI})))
	}
	if a.ServingPLMN != "" {
		ps = append(ps, vendorAVP(avpSGSNMCCMNC, datatype.UTF8String(a.ServingPLMN)))
	}
	if a.RAT != 0 {
		ps = append(ps, vendorAVP(avpRATType, datatype.OctetString([]byte{a.RAT})))
	}
	if len(a.TimeZone) == 2 {
		ps = append(ps, vendorAVP(avpMSTimeZone, datatype.OctetString(a.TimeZone)))
	}
	if len(a.UserLocationInfo) != 0 {
		ps = append(ps, vendorAVP(avpUserLocation, datatype.OctetString(a.UserLocationInfo)))
	}
	ps = append(ps, diam.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(a.APN)))
	return vendorAVP(avpServiceInformation, &diam.GroupedAVP{AVP: []*diam.AVP{vendorAVP(avpPSInformation, &diam.GroupedAVP{AVP: ps})}})
}

// updateRequest is a CCR-U (TS 32.299 clause 6.4.2).
func (o origin) updateRequest(sessionID string, number uint32, groups []RatingGroupRequest) *diam.Message {
	m := o.request(sessionID, requestUpdate, number)
	for _, group := range groups {
		m.AddAVP(msccAVP(group))
	}
	return m
}

// terminationRequest is a CCR-T with the final usage (RFC 4006 section
// 5.2.3, Termination-Cause section 8.15 of RFC 6733).
func (o origin) terminationRequest(sessionID string, number uint32, cause uint32, groups []RatingGroupRequest) *diam.Message {
	m := o.request(sessionID, requestTermination, number)
	m.NewAVP(avp.TerminationCause, avp.Mbit, 0, datatype.Enumerated(cause))
	for _, group := range groups {
		group.Release = true
		m.AddAVP(msccAVP(group))
	}
	return m
}

func units(group []*diam.AVP) Units {
	var u Units
	if value, ok := diameter.Unsigned64(group, avpCCTotalOctets, 0); ok {
		u.HasTotal, u.Total = true, value
	}
	if value, ok := diameter.Unsigned64(group, avpCCInputOctets, 0); ok {
		u.HasInput, u.Input = true, value
	}
	if value, ok := diameter.Unsigned64(group, avpCCOutputOctets, 0); ok {
		u.HasOutput, u.Output = true, value
	}
	if value := diameter.Unsigned(group, avpCCTime, 0); value >= 0 {
		u.HasTime, u.Time = true, uint32(value)
	}
	return u
}

func strings(v []*diam.AVP, code uint32) []string {
	var out []string
	for _, a := range diameter.All(v, code, 0) {
		if a.Data != nil {
			out = append(out, string(a.Data.Serialize()))
		}
	}
	return out
}

// parseAnswer checks a CCA's correlation and reads its grants.
func parseAnswer(m *diam.Message, sessionID string, kind, number uint32) (Answer, error) {
	if m.Header.CommandCode != diam.CreditControl || m.Header.CommandFlags&diam.RequestFlag != 0 ||
		string(diameter.SingleValue(m.AVP, avp.SessionID, 0)) != sessionID ||
		diameter.Unsigned(m.AVP, avp.CCRequestType, 0) != int64(kind) || diameter.Unsigned(m.AVP, avp.CCRequestNumber, 0) != int64(number) {
		return Answer{}, errors.New("gy: unexpected credit-control answer")
	}
	code, issuer, err := diameter.Result(m)
	if err != nil {
		return Answer{}, err
	}
	out := Answer{ResultCode: uint32(code), ResultVendor: uint32(issuer)}
	if value := diameter.Unsigned(m.AVP, avpCCFH, 0); value >= 0 {
		if value > int64(FailureRetryAndTerminate) {
			return Answer{}, fmt.Errorf("gy: invalid Credit-Control-Failure-Handling %d", value)
		}
		handling := FailureHandling(value)
		out.FailureHandling = &handling
	}
	for _, mscc := range diameter.All(m.AVP, avpMSCC, 0) {
		group, ok := mscc.Data.(*diam.GroupedAVP)
		if !ok {
			return Answer{}, errors.New("gy: malformed Multiple-Services-Credit-Control")
		}
		rg := diameter.Unsigned(group.AVP, avpRatingGroup, 0)
		if rg < 0 {
			return Answer{}, errors.New("gy: Multiple-Services-Credit-Control without Rating-Group")
		}
		grant := Grant{RatingGroup: uint32(rg), ResultCode: out.ResultCode}
		if value := diameter.Unsigned(group.AVP, avpServiceIdentifier, 0); value >= 0 {
			grant.ServiceIdentifier = uint32(value)
		}
		if value := diameter.Unsigned(group.AVP, avp.ResultCode, 0); value >= 0 {
			grant.ResultCode = uint32(value)
		}
		if gsu := diameter.Grouped(group.AVP, avpGSU, 0); gsu != nil || diameter.SingleAVP(group.AVP, avpGSU, 0) != nil {
			grant.Units = units(gsu)
		}
		if value := diameter.Unsigned(group.AVP, avpVolumeThreshold, vendor); value >= 0 {
			grant.VolumeThreshold = uint64(value)
		}
		if value := diameter.Unsigned(group.AVP, avpTimeThreshold, vendor); value >= 0 {
			grant.TimeThreshold = uint32(value)
		}
		if value := diameter.Unsigned(group.AVP, avpValidityTime, 0); value > 0 {
			grant.ValidityTime = time.Duration(value) * time.Second
		}
		if fui := diameter.Grouped(group.AVP, avpFUI, 0); fui != nil {
			action := diameter.Unsigned(fui, avpFinalUnitAction, 0)
			if action < 0 || action > int64(FinalRestrict) {
				return Answer{}, errors.New("gy: invalid Final-Unit-Action")
			}
			final := &FinalUnit{Action: FinalAction(action), RestrictionFilters: strings(fui, avpRestrictionFilter), FilterIDs: strings(fui, avpFilterID)}
			if server := diameter.Grouped(fui, avpRedirectServer, 0); server != nil {
				if kind := diameter.Unsigned(server, avpRedirectAddrType, 0); kind >= 0 {
					final.RedirectAddressType = uint8(kind)
				}
				final.RedirectAddress = string(diameter.SingleValue(server, avpRedirectAddress, 0))
			}
			grant.Final = final
		}
		out.Grants = append(out.Grants, grant)
	}
	return out, nil
}
