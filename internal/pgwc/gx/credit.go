package gx

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"math"
	"net/netip"
)

func singleAVP(v []*diam.AVP, code, vendorID uint32) *diam.AVP {
	var found *diam.AVP
	for _, a := range v {
		if a.Code == code && a.VendorID == vendorID {
			if found != nil {
				return nil
			}
			found = a
		}
	}
	return found
}
func singleValue(v []*diam.AVP, code, vendorID uint32) []byte {
	if a := singleAVP(v, code, vendorID); a != nil && a.Data != nil {
		return a.Data.Serialize()
	}
	return nil
}
func uintValue(v []*diam.AVP, code, vendorID uint32) int64 {
	b := singleValue(v, code, vendorID)
	if len(b) != 4 {
		return -1
	}
	return int64(binary.BigEndian.Uint32(b))
}
func children(v []*diam.AVP, code uint32) []*diam.AVP {
	if a := singleAVP(v, code, vendor); a != nil {
		if g, ok := a.Data.(*diam.GroupedAVP); ok {
			return g.AVP
		}
	}
	return nil
}

// RFC 8506 sections 8.2 and 8.3. Retransmissions retain their request number.
const (
	creditInitial   = 1
	creditUpdate    = 2
	creditTerminate = 3
)

func creditRequest(c config.GxPeer, id, apnName string, typ, number uint32) *diam.Message {
	m := diam.NewRequest(diam.CreditControl, application, nil)
	m.Header.CommandFlags |= diam.ProxiableFlag
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	addOrigin(m, c)
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(c.PeerRealm))
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(c.PeerHost))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
	m.NewAVP(avp.CalledStationID, avp.Mbit, 0, datatype.UTF8String(apnName))
	m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(typ))
	m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(number))
	if typ == creditTerminate {
		m.NewAVP(avp.TerminationCause, avp.Mbit, 0, datatype.Enumerated(1))
	}
	return m
}

func initialCredit(c config.GxPeer, id string, initial gateway.PolicyRequest) *diam.Message {
	m := creditRequest(c, id, initial.APN, creditInitial, 0)
	addSubscription := func(kind int, value string) {
		m.NewAVP(avp.SubscriptionID, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.SubscriptionIDType, avp.Mbit, 0, datatype.Enumerated(kind)),
			diam.NewAVP(avp.SubscriptionIDData, avp.Mbit, 0, datatype.UTF8String(value)),
		}})
	}
	addSubscription(1, initial.IMSI)
	if c.SendEquipmentAndNumber && initial.Access.MSISDN != "" {
		addSubscription(0, initial.Access.MSISDN)
	}
	// TS 29.212 table 5.4.0.1 and RFC 8506 8.49–51: decimal UTF-8 within
	// an OctetString. A 15-digit IMEI cannot supply the software version.
	if c.SendEquipmentAndNumber && initial.Access.IMEISV != "" {
		m.NewAVP(avp.UserEquipmentInfo, 0, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.UserEquipmentInfoType, 0, 0, datatype.Enumerated(0)),
			diam.NewAVP(avp.UserEquipmentInfoValue, 0, 0, datatype.OctetString(initial.Access.IMEISV)),
		}})
	}
	if initial.IPv4.IsValid() {
		m.NewAVP(avp.FramedIPAddress, avp.Mbit, 0, datatype.OctetString(initial.IPv4.AsSlice()))
	}
	if initial.IPv6.IsValid() {
		raw := initial.IPv6.Addr().As16()
		m.NewAVP(avp.FramedIPv6Prefix, avp.Mbit, 0, datatype.OctetString(append([]byte{0, 64}, raw[:8]...)))
	}
	// 3GPP TS 29.212 sections 5.3.16 and 5.3.48: identify the
	// subscribed default bearer and the aggregate rates retained by the PGW.
	vendorAVP := func(code uint32, value datatype.Type) *diam.AVP {
		return diam.NewAVP(code, avp.Mbit|avp.Vbit, vendor, value)
	}
	q := initial.QoS
	arp := vendorAVP(avp.AllocationRetentionPriority, &diam.GroupedAVP{AVP: []*diam.AVP{
		vendorAVP(avp.PriorityLevel, datatype.Unsigned32(q.ARP)),
		vendorAVP(avp.PreemptionCapability, datatype.Enumerated(boolEnum(q.PreemptionCapable))),
		vendorAVP(avp.PreemptionVulnerability, datatype.Enumerated(boolEnum(q.PreemptionVulnerable))),
	}})
	m.NewAVP(1049, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{
		vendorAVP(avp.QoSClassIdentifier, datatype.Enumerated(q.QCI)), arp,
	}})
	var rates []*diam.AVP
	rates = appendRate(rates, 1041, 2849, initial.APNAMBRUplinkBPS)
	rates = appendRate(rates, 1040, 2848, initial.APNAMBRDownlinkBPS)
	if len(rates) > 0 {
		m.NewAVP(avp.QoSInformation, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: rates})
	}
	// TS 29.212 clauses 4.5.1 and 5.3.22. A CCR-I carries the default
	// bearer's charging identifier before any PCC rule names are assigned.
	if c.ChargingAddress != "" && initial.ChargingID != 0 {
		var value [4]byte
		binary.BigEndian.PutUint32(value[:], initial.ChargingID)
		m.NewAVP(avp.AccessNetworkChargingAddress, avp.Vbit|avp.Mbit, vendor, datatype.Address(netip.MustParseAddr(c.ChargingAddress).AsSlice()))
		id := diam.NewAVP(avp.AccessNetworkChargingIdentifierValue, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(value[:]))
		m.NewAVP(avp.AccessNetworkChargingIdentifierGx, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{id}})
	}
	if location := initial.Access.InitialEUTRANLocation(); c.SendInitialEUTRANLocation && len(location) != 0 {
		m.NewAVP(avp.TGPPUserLocationInfo, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(location))
	}
	addAccessAVPs(m, initial.Access)
	m.NewAVP(1024, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(1))
	if c.SupportedFeatures {
		m.AddAVP(supportedFeatures())
	}
	return m
}

// Feature-List-ID 1 bits this PCEF supports (TS 29.212 table 5.4.1.1): base
// Rel-8 Gx. It sends Rel-8 AVPs such as Default-EPS-Bearer-QoS, APN-AMBR,
// AN-GW-Address and Event-Trigger reports, and enforces Charging-Rule-Report.
const (
	gxFeatureListID   = 1
	gxFeatureRel8     = 1 << 0
	gxFeaturesClaimed = gxFeatureRel8
)

// supportedFeatures is the CCR-I Supported-Features group (TS 29.212 clause
// 5.4.1, TS 29.229 clauses 6.3.29-6.3.31). The M bit is cleared: this PCEF
// interoperates with a Rel-7 PCRF, which then answers without the AVP.
func supportedFeatures() *diam.AVP {
	return diam.NewAVP(avp.SupportedFeatures, avp.Vbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(vendor)),
		diam.NewAVP(avp.FeatureListID, avp.Vbit, vendor, datatype.Unsigned32(gxFeatureListID)),
		diam.NewAVP(avp.FeatureList, avp.Vbit, vendor, datatype.Unsigned32(gxFeaturesClaimed)),
	}})
}

// TS 29.212 4.5.1, 5.3.27, 5.3.31, 5.3.49 and table 5.4.0.1.
// The SGW control F-TEID may advertise both address families on S5.
func addAccessAVPs(m *diam.Message, a gateway.PolicyAccess) {
	ipCAN := 5 // 3GPP-EPS served through the SGW.
	if a.RAT == 3 || a.RAT == 7 {
		ipCAN = 6
	} // WLAN or virtual access, Annex C.
	m.NewAVP(avp.IPCANType, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(ipCAN))
	if rat, ok := gxRAT(a.RAT); ok {
		m.NewAVP(avp.RATType, avp.Vbit, vendor, datatype.Enumerated(rat))
	}
	for _, ip := range []netip.Addr{a.SGWIPv4, a.SGWIPv6} {
		if ip.IsValid() && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Is4In6() {
			m.NewAVP(avp.ANGWAddress, avp.Vbit, vendor, datatype.Address(ip.AsSlice()))
		}
	}
	if a.ServingPLMN != "" {
		m.NewAVP(avp.TGPPSGSNMCCMNC, avp.Vbit|avp.Mbit, vendor, datatype.UTF8String(a.ServingPLMN))
	}
	if len(a.TimeZone) == 2 {
		m.NewAVP(avp.TGPPMSTimeZone, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(a.TimeZone))
	}
}

// TS 29.274 table 8.17-1 and TS 29.212 5.3.31 / Annex C.
// Reserved and unavailable RATs do not identify a radio technology.
func gxRAT(value uint8) (uint32, bool) {
	values := [...]uint32{0, 1000, 1001, 0, 1002, 1003, 1004, 1, 1005, 1007, 1006,
		1011, 1012, 1013, 1014, 1021, 1022, 1023, 1024, 1031, 1032, 1033, 1034}
	if value == 0 || int(value) >= len(values) {
		return 0, false
	}
	return values[value], true
}

// TS 29.212 sections 5.3.134/135. The legacy field is in bit/s and the
// extended field in kbit/s. S5 carries the retained rates in whole kbit/s.
func appendRate(out []*diam.AVP, base, extended uint32, bps uint64) []*diam.AVP {
	if bps == 0 {
		return out
	}
	out = append(out, diam.NewAVP(base, avp.Vbit|avp.Mbit, vendor, datatype.Unsigned32(min(bps, math.MaxUint32))))
	if bps > math.MaxUint32 {
		out = append(out, diam.NewAVP(extended, avp.Vbit, vendor, datatype.Unsigned32(bps/1000)))
	}
	return out
}

func hasPolicyField(fields []*diam.AVP, code uint32) bool {
	for _, field := range fields {
		if field.VendorID == vendor && field.Code == code {
			return true
		}
	}
	return false
}

func authorizedRate(group []*diam.AVP, base, extended uint32) (uint64, bool) {
	rate := uintValue(group, base, vendor)
	if !hasPolicyField(group, extended) {
		return uint64(rate), rate > 0 && rate%1000 == 0
	}
	extra := uintValue(group, extended, vendor)
	return uint64(extra) * 1000, rate == math.MaxUint32 && extra > math.MaxUint32/1000
}

func creditAnswerMatches(m *diam.Message, id string, typ, num uint32) bool {
	return string(singleValue(m.AVP, avp.SessionID, 0)) == id && uintValue(m.AVP, avp.CCRequestType, 0) == int64(typ) && uintValue(m.AVP, avp.CCRequestNumber, 0) == int64(num)
}

func checkCCA(m *diam.Message, id string, typ, num uint32) error {
	if !creditAnswerMatches(m, id, typ, num) {
		return errors.New("gx: unexpected credit-control answer")
	}
	rc, issuer, err := creditResult(m)
	if err != nil {
		return err
	}
	// TS 29.212 section 7.4: BEARER_NOT_AUTHORIZED denotes a policy
	// decision. Missing or contradictory result AVPs are protocol faults.
	if typ == creditInitial && ((issuer == 0 && rc == diam.AuthorizationRejected) || (issuer == int64(vendor) && rc == 5143)) {
		return fmt.Errorf("%w (result %d)", gateway.ErrPolicyDenied, rc)
	}
	if issuer != 0 || (rc != diam.Success && !(typ == creditTerminate && rc == diam.UnknownSessionID)) {
		return fmt.Errorf("gx: PCRF result %d from vendor %d", rc, issuer)
	}
	return nil
}

// RFC 6733 section 7.1: exactly one base or experimental result is required.
func creditResult(m *diam.Message) (int64, int64, error) {
	count := 0
	for _, a := range m.AVP {
		if a.VendorID == 0 && (a.Code == avp.ResultCode || a.Code == avp.ExperimentalResult) {
			count++
		}
	}
	if count == 1 {
		if rc := uintValue(m.AVP, avp.ResultCode, 0); rc >= 0 {
			return rc, 0, nil
		}
		if a := singleAVP(m.AVP, avp.ExperimentalResult, 0); a != nil {
			if g, ok := a.Data.(*diam.GroupedAVP); ok {
				issuer := uintValue(g.AVP, avp.VendorID, 0)
				rc := uintValue(g.AVP, avp.ExperimentalResultCode, 0)
				if issuer > 0 && rc >= 0 {
					return rc, issuer, nil
				}
			}
		}
	}
	return 0, 0, errors.New("gx: invalid credit result")
}

// TS 29.212 §§5.3.32, 5.3.46 and 5.3.47: priority is mandatory. The
// independent defaults apply only to an absent flag, never an invalid value.
func parsePolicyQoS(fields []*diam.AVP) (gateway.PolicyQoS, bool) {
	arp := children(fields, avp.AllocationRetentionPriority)
	qci := uintValue(fields, avp.QoSClassIdentifier, vendor)
	priority := uintValue(arp, avp.PriorityLevel, vendor)
	preemption := func(code uint32, omitted bool) (enabled, valid bool) {
		for _, field := range arp {
			if field != nil && field.Code == code && field.VendorID == vendor {
				// uintValue requires exactly one four-octet value.
				value := uintValue(arp, code, vendor)
				return value == 0, value == 0 || value == 1
			}
		}
		return omitted, true
	}
	capable, validCapability := preemption(avp.PreemptionCapability, false)
	vulnerable, validVulnerability := preemption(avp.PreemptionVulnerability, true)
	if qci < 1 || qci > 255 || priority < 1 || priority > 15 || !validCapability || !validVulnerability {
		return gateway.PolicyQoS{}, false
	}
	return gateway.PolicyQoS{QCI: uint8(qci), ARP: uint8(priority), PreemptionCapable: capable, PreemptionVulnerable: vulnerable}, true
}

func grantFor(m *diam.Message, id string, r gateway.PolicyRequest, cfg config.GxPeer) (gateway.PolicyGrant, error) {
	var empty gateway.PolicyGrant
	if err := checkCCA(m, id, creditInitial, 0); err != nil {
		return empty, err
	}
	mapped, managed := cfg.PredefinedDefaultRules[r.APN]
	// TS 29.212 5.3.7: location, RAT and time-zone triggers are honoured
	// when enabled; any other trigger keeps the strict default-bearer grant
	// refusing it as before.
	triggerBits, _, triggersKnown := locationTriggers(m.AVP)
	enabled := enabledTriggers(cfg)
	triggersHonoured := enabled != 0 && triggersKnown && triggerBits&^enabled == 0
	locationBits := triggerBits & enabled & locationMask
	// TS 29.212 4.5.5.7–10: the PCRF can leave either subscribed grant
	// unchanged. Explicit but unusable groups must never select this path.
	mayRetain := cfg.RetainSubscribedQoS && !managed
	retainDefault := mayRetain && !hasPolicyField(m.AVP, 1049)
	retainAMBR := mayRetain && !hasPolicyField(m.AVP, avp.QoSInformation)
	// TS 29.212 4.5.5.9 and 5.3.48: the default EPS bearer is non-GBR.
	qos := children(m.AVP, 1049)
	arp := children(qos, avp.AllocationRetentionPriority)
	allowed, ok := parsePolicyQoS(qos)
	if retainDefault {
		allowed = r.QoS
		ok = allowed.QCI >= 5 && allowed.QCI <= 9 && allowed.ARP >= 1 && allowed.ARP <= 15
	}
	if !ok {
		return empty, errors.New("gx: invalid authorized default QoS")
	}
	var change *gateway.PolicyQoS
	defaultRuleID := ""
	if managed {
		installed := children(m.AVP, avp.ChargingRuleInstall)
		if len(installed) != 1 || !allPolicyFields(installed, avp.ChargingRuleName) || string(singleValue(installed, avp.ChargingRuleName, vendor)) != mapped.Name || allowed.QCI != mapped.QCI || allowed.ARP != mapped.ARP {
			return empty, errors.New("gx: initial grant does not match the APN predefined default rule")
		}
		defaultRuleID = ruleID(id, []byte(mapped.Name))
	}
	if allowed != r.QoS {
		if !cfg.AuthorizeDefaultQoS || allowed.QCI < 5 || allowed.QCI > 9 || r.QoS.QCI < 5 || r.QoS.QCI > 9 {
			return empty, errors.New("gx: default bearer differs from supported subscribed QoS")
		}
		change = &allowed
	}
	strictEnvelope := managed || retainDefault || retainAMBR
	if strictEnvelope || change != nil {
		if !allPolicyFields(qos, avp.QoSClassIdentifier, avp.AllocationRetentionPriority) || !allPolicyFields(arp, avp.PriorityLevel, avp.PreemptionCapability, avp.PreemptionVulnerability) {
			return empty, errors.New("gx: unsupported authorized default QoS field")
		}
		for _, a := range m.AVP {
			if !strictEnvelope && a.Flags&avp.Mbit == 0 {
				continue
			}
			// Optional Supported-Features advertises peer capabilities. CCR-I
			// requested no optional feature set, so their intersection is empty.
			if a.Code == avp.SupportedFeatures && a.VendorID == vendor && a.Flags&avp.Mbit == 0 && a.Data != nil {
				grouped, err := diam.DecodeGroupedFromBytes(a.Data.Serialize(), application, dict.Default)
				if err == nil && len(grouped.AVP) == 3 && uintValue(grouped.AVP, avp.VendorID, 0) == int64(vendor) && uintValue(grouped.AVP, avp.FeatureListID, vendor) > 0 && uintValue(grouped.AVP, avp.FeatureList, vendor) >= 0 {
					continue
				}
			}
			if a.VendorID == vendor && (a.Code == 1049 || a.Code == avp.QoSInformation || (managed && a.Code == avp.ChargingRuleInstall)) {
				continue
			}
			if a.VendorID == vendor && !managed && cfg.ReportInitialRuleFailures && (a.Code == avp.ChargingRuleInstall || a.Code == avp.ChargingRuleRemove) {
				continue
			}
			if a.VendorID == vendor && a.Code == avp.EventTrigger && triggersHonoured {
				continue
			}
			if a.VendorID == 0 {
				switch a.Code {
				case avp.SessionID, avp.AuthApplicationID, avp.CCRequestType, avp.CCRequestNumber, avp.ResultCode, avp.OriginHost, avp.OriginRealm, avp.OriginStateID, avp.ProxyInfo, avp.RouteRecord, avp.FramedIPAddress, avp.FramedIPv6Prefix:
					continue
				}
			}
			return empty, errors.New("gx: unsupported mandatory policy in default bearer grant")
		}
		if !allPolicyFields(children(m.AVP, avp.QoSInformation), 1040, 1041, 2848, 2849) {
			return empty, errors.New("gx: unsupported QoS information in default bearer grant")
		}
	}
	for _, a := range m.AVP {
		switch {
		case a.VendorID == 0 && a.Code == avp.FramedIPAddress:
			if !bytes.Equal(singleValue(m.AVP, avp.FramedIPAddress, 0), r.IPv4.AsSlice()) {
				return empty, errors.New("gx: static address differs from lease")
			}
		case a.VendorID == 0 && a.Code == avp.FramedIPv6Prefix:
			if !r.IPv6.IsValid() {
				return empty, errors.New("gx: unexpected IPv6 assignment")
			}
			raw := r.IPv6.Addr().As16()
			value := singleValue(m.AVP, avp.FramedIPv6Prefix, 0)
			if len(value) < 10 || len(value) > 18 || !bytes.Equal(value[:2], []byte{0, 64}) || !bytes.Equal(value[2:], raw[:len(value)-2]) {
				return empty, errors.New("gx: assigned prefix differs from lease")
			}
		case a.VendorID == vendor && a.Code == sessionReleaseCause:
			return empty, errors.New("gx: release instruction is not an initial authorization")
		case a.VendorID == vendor && !managed && cfg.ReportInitialRuleFailures && (a.Code == avp.ChargingRuleRemove || a.Code == avp.ChargingRuleInstall):
			// Reported after the CCA-I (initial_rules.go), TS 29.212 clause 4.5.12.
		case a.VendorID == vendor && (a.Code == avp.ChargingRuleRemove || (a.Code == avp.ChargingRuleInstall && !managed)):
			return empty, errors.New("gx: initial charging rule requires dedicated policy activation")
		}
	}
	ambr := children(m.AVP, 1016)
	ul, okUL := authorizedRate(ambr, 1041, 2849)
	dl, okDL := authorizedRate(ambr, 1040, 2848)
	if retainAMBR {
		ul, dl = r.APNAMBRUplinkBPS, r.APNAMBRDownlinkBPS
		// S5 and PFCP must be able to carry and enforce both limits.
		usable := func(rate uint64) bool { return rate > 0 && rate%1000 == 0 && rate <= uint64(math.MaxUint32)*1000 }
		okUL, okDL = usable(ul), usable(dl)
	}
	if !okUL || !okDL {
		return empty, errors.New("gx: PCRF did not supply usable APN-AMBR")
	}
	return gateway.PolicyGrant{DefaultRuleID: defaultRuleID, SessionID: id, DefaultQoS: change, UplinkBPS: ul, DownlinkBPS: dl, LocationReporting: changeReportingAction(locationBits)}, nil
}
func boolEnum(enabled bool) int64 {
	if enabled {
		return 0
	}
	return 1
}
