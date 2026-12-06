package gateway

import (
	"context"
	"errors"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// PolicyRequest exists only for the duration of CCR-I. Only the negotiated
// Diameter session identifier is kept in the gateway WAL.
type PolicyRequest struct {
	ChargingID                           uint32
	IMSI, APN                            string
	Access                               PolicyAccess
	APNAMBRUplinkBPS, APNAMBRDownlinkBPS uint64
	IPv4                                 netip.Addr
	IPv6                                 netip.Prefix
	QoS                                  PolicyQoS
}

// PolicyAccess is transient S5 context for the initial Gx authorization.
type PolicyAccess struct {
	SGWIPv4, SGWIPv6            netip.Addr
	RAT                         uint8
	MSISDN, IMEISV, ServingPLMN string
	TimeZone                    []byte
	initialEUTRANLocation       []byte
}

// InitialEUTRANLocation returns the optional TS 29.061 geographic value for CCR-I.
func (a PolicyAccess) InitialEUTRANLocation() []byte { return a.initialEUTRANLocation }

func policyAccess(ies []gtpv2.IE, sgw gtpv2.FTEID, sendLocation bool) PolicyAccess {
	access := PolicyAccess{SGWIPv4: sgw.IPv4, SGWIPv6: sgw.IPv6}
	// Ignore ambiguous duplicates and read the original S5 IE values without cloning.
	single := func(kind uint8) *gtpv2.IE {
		var match *gtpv2.IE
		for i := range ies {
			if ies[i].Type == kind && ies[i].Instance == 0 {
				if match != nil {
					return nil
				}
				match = &ies[i]
			}
		}
		return match
	}
	if rat := single(gtpv2.IERATType); rat != nil && len(rat.Value) >= 1 {
		access.RAT = rat.Value[0]
		if sendLocation && access.RAT == 6 { // E-UTRAN, TS 29.274 table 8.17-1.
			if location := single(gtpv2.IEULI); location != nil {
				access.initialEUTRANLocation = location.InitialEUTRANLocation()
			}
		}
	}
	if network := single(gtpv2.IEServingNetwork); network != nil {
		access.ServingPLMN, _ = network.ServingPLMN()
	}
	if number := single(gtpv2.IEMSISDN); number != nil {
		access.MSISDN, _ = number.MSISDN()
	}
	if mei := single(gtpv2.IEMEI); mei != nil {
		access.IMEISV, _ = mei.IMEISV()
	}
	// TS 29.274 8.44. Known fields precede any extension octets.
	if zone := single(gtpv2.IEUETimeZone); zone != nil && len(zone.Value) >= 2 {
		offset, dst := zone.Value[0], zone.Value[1]&3
		if offset>>4 <= 9 && dst != 3 {
			access.TimeZone = []byte{offset, dst}
		}
	}
	return access
}

type PolicyQoS struct {
	QCI, ARP                                uint8
	PreemptionCapable, PreemptionVulnerable bool
}
type PolicyGrant struct {
	DefaultRuleID          string
	DefaultQoS             *PolicyQoS
	SessionID              string
	UplinkBPS, DownlinkBPS uint64
	// LocationReporting is the Change Reporting Action (TS 29.274 clause 8.35)
	// for the MME when the PCRF subscribed to location changes; zero otherwise.
	LocationReporting uint8
}

// LocationReporter is implemented by a policy peer that reports UE location
// changes to the PCRF (TS 23.401 clause 5.9.2). location is a TS 29.061
// geographic value; reporting never waits for the PCRF.
type LocationReporter interface {
	ReportLocation(sessionID string, location []byte) error
}
type PolicyPeer interface {
	Authorize(context.Context, PolicyRequest) (PolicyGrant, error)
	Release(string)
}

// ErrPolicyDenied is a correlated, explicit refusal from the serving PCRF.
var ErrPolicyDenied = errors.New("gx: PCRF denied authorization")

// ErrPolicyUnavailable means the policy decision could not be obtained now:
// the PCRF is unreachable, busy or did not answer in time, or the local Gx
// session capacity is exhausted. A later attempt may succeed.
var ErrPolicyUnavailable = errors.New("gx: policy decision temporarily unavailable")

// ErrPolicyUnknownSubscriber is a PCRF answer DIAMETER_USER_UNKNOWN (5030,
// TS 29.212 clause 5.5.3): the PCRF holds no subscription for the user.
var ErrPolicyUnknownSubscriber = errors.New("gx: subscriber unknown to the PCRF")
