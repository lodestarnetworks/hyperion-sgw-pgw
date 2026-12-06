package session

import (
	"fmt"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// SubscribedRateCommand retains the exact optional type-64 transaction.
// Sequence numbers have meaning only within a peer tuple and a PDN lifetime.
// CreatedAt fences reuse of the same sequence after the duplicate interval.
type SubscribedRateCommand struct {
	Peer                     netip.AddrPort
	HasPriority              bool  `json:",omitempty"`
	Priority                 uint8 `json:",omitempty"`
	Sequence                 uint32
	CreatedAt                time.Time
	Until                    time.Time
	RequestedUL, RequestedDL uint64
	RetainedUL, RetainedDL   uint64
	GrantedUL, GrantedDL     uint64
	Phase                    string
	// Failure is nonzero only for an explicit pre-trigger 65.
	Failure uint8 `json:",omitempty"`
}

// PolicyKey identifies the same PDN lifetime and command in both durable peers.
func (c SubscribedRateCommand) PolicyKey(pdn uint64) string {
	return fmt.Sprintf("g5-%x-%x-%x", pdn, c.Sequence, c.CreatedAt.UnixNano())
}

const (
	RateDecline       = "decline"
	RateDropPlane     = "release-access-confirmed"
	RateAuthorize     = "authorize"
	RateOffer         = "offer"
	RateEnforce       = "enforce"
	RateComplete      = "complete"
	RateRelease       = "release"
	RateReportFailure = "withdrawn-report-pending"
	RateFinished      = "finished"
)

func validateRateCommands(s Session) error {
	if s.RateCommand == nil && len(s.RecentRateCommands) == 0 {
		return nil
	}
	if len(s.RecentRateCommands) > MaxCommandReceipts {
		return fmt.Errorf("%w: too many subscribed rate receipts", ErrInvalidSession)
	}
	seen := make(map[struct {
		peer netip.AddrPort
		seq  uint32
	}]bool)
	check := func(c SubscribedRateCommand, active bool) bool {
		key := struct {
			peer netip.AddrPort
			seq  uint32
		}{c.Peer, c.Sequence}
		if c.Priority > 15 || !c.HasPriority && c.Priority != 0 || seen[key] || !pfcp.EndpointAddress(c.Peer.Addr()) || c.Peer.Port() == 0 || c.Sequence < 0x800000 || c.Sequence > 0xffffff ||
			c.CreatedAt.IsZero() || !c.Until.After(c.CreatedAt) || !validSubscribedRates(c.RequestedUL, c.RequestedDL) || !validSubscribedRates(c.RetainedUL, c.RetainedDL) {
			return false
		}
		seen[key] = true
		if !active {
			return c.Phase == RateFinished && (c.Failure >= 64 || c.Failure == 0 && validSubscribedRates(c.GrantedUL, c.GrantedDL))
		}
		if c.Peer.Addr() != s.SGWControl.IP || !ValidCommandSender(s.SGWCommandSender, s.SGWControl) || s.Switch != nil || s.BearerCommand != nil || (c.Failure != 0) != (c.Phase == RateDecline) {
			return false
		}
		if c.Phase == RateComplete {
			if s.APNAMBRUplinkBPS != c.GrantedUL || s.APNAMBRDownlinkBPS != c.GrantedDL {
				return false
			}
		} else if s.APNAMBRUplinkBPS != c.RetainedUL || s.APNAMBRDownlinkBPS != c.RetainedDL {
			return false
		}
		switch c.Phase {
		case RateDecline:
			return c.Failure >= 64 && (c.GrantedUL == 0 && c.GrantedDL == 0 || validSubscribedRates(c.GrantedUL, c.GrantedDL))
		case RateAuthorize:
			return c.GrantedUL == 0 && c.GrantedDL == 0
		case RateOffer, RateEnforce, RateComplete, RateRelease, RateReportFailure, RateDropPlane:
			return validSubscribedRates(c.GrantedUL, c.GrantedDL)
		default:
			return false
		}
	}
	for _, c := range s.RecentRateCommands {
		if !check(c, false) {
			return fmt.Errorf("%w: invalid subscribed rate receipt", ErrInvalidSession)
		}
	}
	if c := s.RateCommand; c != nil && !check(*c, true) {
		return fmt.Errorf("%w: invalid subscribed rate command", ErrInvalidSession)
	}
	return nil
}

func validSubscribedRates(up, down uint64) bool {
	if up == 0 || down == 0 {
		return false
	}
	ie, err := gtpv2.NewAMBRIE(0, up, down)
	if err != nil {
		return false
	}
	u, d, err := ie.AMBR()
	return err == nil && u == up && d == down
}

// SubscribedRatePending fences independent PCRF decisions while the command
// owns the aggregate, including between process restart and recovery dispatch.
func (s Session) SubscribedRatePending() bool { return s.RateCommand != nil }
