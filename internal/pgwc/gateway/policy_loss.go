package gateway

import (
	"context"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// BearerLoss identifies the original installed rule and the S5 command that
// owns its release. The Gx session is passed separately.
type BearerLoss struct {
	PDN      uint64
	EBI      uint8
	UserTEID uint32
	Peer     netip.AddrPort
	Sequence uint32
	Name     []byte
}
type LossDecision uint8

const (
	LossPending LossDecision = iota
	LossApproved
	LossRefused
)

type lossReporter interface {
	ReserveBearerLoss(string, func() error) (bool, error)
	ReportBearerLoss(context.Context, string, BearerLoss) LossDecision
}
type lossGate interface {
	CloseDedicatedGate(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error
}

// TS 23.401 5.4.4.2 and TS 29.212 4.5.6. Confirm the inactive rule on its
// actual QER before reporting its name. Preserve the TFT, identity and QoS.
func (g *Gateway) decideBearerLoss(ctx context.Context, s session.Session) LossDecision {
	c := *s.BearerCommand
	b := s.DedicatedBearers[c.EBI]
	gate, ok := g.plane(s).(lossGate)
	reporter, available := g.config.PolicyPeer.(lossReporter)
	if !ok || !available {
		return LossPending
	}
	u := userPlaneSession(s)
	op, cancel := g.operationContext(ctx)
	err := gate.CloseDedicatedGate(op, &u, pfcpRuleIDs(b.Rules))
	cancel()
	if err != nil {
		return LossPending
	}
	live, ok := g.store.Find(s.ID)
	if !ok || live.State != session.StateActive || live.BearerCommand == nil || *live.BearerCommand != c {
		return LossPending
	}
	op, cancel = context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	return reporter.ReportBearerLoss(op, s.GxSessionID, BearerLoss{PDN: s.ID, EBI: c.EBI, UserTEID: c.UserTEID, Peer: c.Peer, Sequence: c.Sequence, Name: b.GxRuleName})
}

// A slow PCRF must not delay confirmed Sxb withdrawals on other PDNs.
func (g *Gateway) runBearerLossReports(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		g.lossReports.Range(func(k, v any) bool {
			if ctx.Err() != nil {
				return false
			}
			id := k.(uint64)
			original := v.(session.BearerCommand)
			release := g.bearerProcedures.Lock(id)
			defer release()
			row, ok := g.store.Find(id)
			if !ok || row.State != session.StateActive || row.BearerCommand == nil || *row.BearerCommand != original {
				g.lossReports.CompareAndDelete(id, original)
				return true
			}
			free, ready := g.admitOwner(row)
			if ready {
				defer free()
				if g.decideBearerLoss(ctx, row) != LossPending {
					g.lossReports.CompareAndDelete(id, original)
				}
			}
			return true
		})
	}
}
