package session

import (
	"fmt"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Access names the reference point that carries a PDN connection's access
// leg (TS 23.402 clause 4.2): S5/S8 from an SGW for E-UTRAN, S2b from an ePDG
// for untrusted WLAN, S2a from a TWAN for trusted WLAN. The empty value is
// S5/S8, so 3GPP-only journals keep their earlier format.
type Access string

const (
	AccessS5  Access = ""
	AccessS2b Access = "s2b"
	AccessS2a Access = "s2a"
)

// NonThreeGPP reports whether the access is WLAN (S2a or S2b).
func (a Access) NonThreeGPP() bool { return a == AccessS2b || a == AccessS2a }

// Valid reports whether the access is one this PGW knows.
func (a Access) Valid() bool { return a == AccessS5 || a.NonThreeGPP() }

// String names the reference point for logs, events and metric labels.
func (a Access) String() string {
	switch a {
	case AccessS2b:
		return "S2b"
	case AccessS2a:
		return "S2a"
	default:
		return "S5"
	}
}

// AccessLeg is the access leg a handover left: its peer's GTP-C endpoint and
// the EBI of the default bearer the peer knows the PDN connection by.
type AccessLeg struct {
	Access  Access `json:",omitempty"`
	Control FTEID
	EBI     uint8
}

// maxAAASessionID bounds the Diameter Session-Id kept per PDN (RFC 6733
// clause 8.8 sets no limit; real values are well under this).
const maxAAASessionID = 255

func validateAccess(candidate Session) error {
	if !candidate.Access.Valid() {
		return fmt.Errorf("%w: unknown access %q", ErrInvalidSession, candidate.Access)
	}
	// The S5-only procedures keep their state on S5 PDNs: MME and HSS
	// commands arrive through an SGW, and an SGW relocation moves an S5 leg.
	if candidate.Access.NonThreeGPP() && (candidate.SGWCommandSender != (gtpv2.FTEID{}) || candidate.Switch != nil ||
		candidate.BearerCommand != nil || candidate.RateCommand != nil || len(candidate.LastCommands) != 0 || len(candidate.RecentRateCommands) != 0) {
		return fmt.Errorf("%w: S5 command or relocation state on a %s PDN", ErrInvalidSession, candidate.Access)
	}
	if leg := candidate.PreviousAccess; leg != nil {
		if !leg.Access.Valid() || leg.Access == candidate.Access || leg.Control.TEID == 0 || !pfcp.EndpointAddress(leg.Control.IP) || leg.EBI < 5 || leg.EBI > 15 {
			return fmt.Errorf("%w: invalid previous access leg", ErrInvalidSession)
		}
	}
	if id := candidate.AAASessionID; len(id) > maxAAASessionID {
		return fmt.Errorf("%w: S6b session identifier too long", ErrInvalidSession)
	} else {
		for i := 0; i < len(id); i++ {
			if id[i] < 0x21 || id[i] > 0x7e {
				return fmt.Errorf("%w: S6b session identifier is not printable ASCII", ErrInvalidSession)
			}
		}
	}
	return nil
}

// aaaSessionKept keeps the S6b session of a PDN connection for its life,
// except that a handover may add a registration or end one on return to LTE
// (S6b for 3GPP access is optional, TS 29.273 clause 9.1.2).
func aaaSessionKept(previous, next Session, handover bool) bool {
	return next.AAASessionID == previous.AAASessionID || handover && next.Access != previous.Access &&
		(previous.AAASessionID == "" || next.AAASessionID == "" && next.Access == AccessS5)
}

// accessChangeAllowed keeps the access and the default EBI fixed except in a
// handover, which must change the access. The EBI belongs to the access peer
// (an MME, ePDG or TWAN assigns it), so it may change with the access.
func accessChangeAllowed(previous, next Session, handover bool) bool {
	if handover {
		return next.Access != previous.Access
	}
	return next.Access == previous.Access && next.EBI == previous.EBI
}
