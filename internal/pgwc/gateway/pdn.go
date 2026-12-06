package gateway

import (
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

const (
	indicationIE                 uint8 = 77
	causeNetworkPreferredPDN     uint8 = 18
	causeSingleAddressBearer     uint8 = 19
	causePreferredPDNUnsupported uint8 = 83
)

// Select the address families for the PDN before reserving either lease. An
// older IPv4 SGW may omit both PDN type and PAA. A dual request without DAF
// must use a single family (TS 23.401 section 5.3.2.1).
func selectPDN(request gtpv2.Message, profile APNProfile) (selected, cause uint8, err error) {
	var requested uint8
	types := gtpv2.FindAllIEs(request.IEs, gtpv2.IEPDNType, 0)
	addresses := gtpv2.FindAllIEs(request.IEs, gtpv2.IEPAA, 0)
	indicators := gtpv2.FindAllIEs(request.IEs, indicationIE, 0)
	if len(types) > 1 || len(addresses) > 1 || len(indicators) > 1 {
		return 0, gtpv2.CauseMandatoryIEIncorrect, errors.New("duplicate PDN selection information element")
	}
	if len(types) == 1 {
		requested, err = types[0].PDNType()
		if err != nil {
			return 0, gtpv2.CauseMandatoryIEIncorrect, err
		}
	}
	if len(addresses) == 1 {
		p := addresses[0].Value
		if len(p) == 0 {
			return 0, gtpv2.CauseMandatoryIEIncorrect, errors.New("empty requested PAA")
		}
		if requested == 0 {
			requested = p[0] & 0x07
		}
		lengths := [4]int{0, 5, 18, 22}
		if requested < 1 || requested > 3 || p[0]&0x07 != requested || len(p) != lengths[requested] {
			return 0, gtpv2.CauseMandatoryIEIncorrect, errors.New("PAA shape or family disagrees with requested PDN")
		}
		// Static subscriptions need a reservation against the subscriber's assigned
		// pool; a dynamic PDN must never silently substitute another address.
		// Only the address octets say "static": for IPv6 the octet after the PDN
		// type is the prefix length, which MMEs commonly send as 64 on a dynamic
		// request (TS 29.274 clause 8.14).
		address := p[1:]
		if requested != gtpv2.PDNTypeIPv4 {
			address = p[2:]
		}
		for _, b := range address {
			if b != 0 {
				return 0, gtpv2.CauseServiceNotSupported, errors.New("static PAA reservations are not configured")
			}
		}
	}
	if requested == 0 {
		requested = gtpv2.PDNTypeIPv4
	}
	if len(indicators) == 1 && len(indicators[0].Value) == 0 {
		return 0, gtpv2.CauseMandatoryIEIncorrect, errors.New("empty Indication IE")
	}
	var available uint8
	if profile.Pool != nil {
		available |= gtpv2.PDNTypeIPv4
	}
	if profile.PrefixPool != nil {
		available |= gtpv2.PDNTypeIPv6
	}
	selected = requested & available
	if selected == 0 {
		return 0, causePreferredPDNUnsupported, errors.New("requested PDN type is unavailable for APN")
	}
	if selected != requested {
		return selected, causeNetworkPreferredPDN, nil
	}
	if requested == gtpv2.PDNTypeIPv4v6 && (len(indicators) == 0 || indicators[0].Value[0]&0x80 == 0) {
		return gtpv2.PDNTypeIPv4, causeSingleAddressBearer, nil
	}
	return selected, gtpv2.CauseRequestAccepted, nil
}
