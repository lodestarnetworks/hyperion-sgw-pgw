package gateway

import (
	"context"
	"errors"
	"fmt"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// A pending transition has not received a conclusive Sxb acknowledgment.
// The durable Gx worker retries its original operation before reporting it.
var ErrDefaultGatePending = errors.New("default bearer gate update pending")

type defaultGatePlane interface {
	SetDefaultGate(context.Context, *pfcpclient.Session, bool, uint64, uint64) error
}

func (g *Gateway) SetOwnedDefaultRule(ctx context.Context, id uint64, owner string, open bool) error {
	unlock := g.locks.lock(id)
	defer unlock()
	s, ok := g.store.Find(id)
	if !ok || s.State != session.StateActive || g.releasingPolicy(s) || owner == "" || s.DefaultRule.Owner != owner {
		return ErrSessionNotFound
	}
	if s.Switch != nil || s.RateCommand != nil {
		return ErrDefaultGatePending
	}
	gate, ok := g.plane(s).(defaultGatePlane)
	if !ok {
		return errors.New("PGW-U has no default bearer gate control")
	}
	closed := !open
	if s.DefaultRule.Pending && s.DefaultRule.Closed != closed {
		return ErrDefaultGatePending
	}
	if !s.DefaultRule.Pending {
		if s.DefaultRule.Closed == closed {
			return nil
		}
		var err error
		s, err = g.store.Update(id, s.Revision, func(next *session.Session) error {
			next.DefaultRule.Closed = closed
			next.DefaultRule.Pending = true
			return nil
		})
		if err != nil {
			return err
		}
	}
	state := userPlaneSession(s)
	apply := func(open bool) error {
		op, cancel := g.operationContext(ctx)
		defer cancel()
		return gate.SetDefaultGate(op, &state, open, s.UplinkMBR, s.DownlinkMBR)
	}
	result := apply(open)
	if result != nil {
		var rejection *pfcpclient.RejectedError
		// A missing or ambiguous response can follow a successful installation.
		// Only report failure after an explicit rejection and a confirmed old gate.
		if !errors.As(result, &rejection) || apply(!open) != nil {
			return fmt.Errorf("%w: %v", ErrDefaultGatePending, result)
		}
		closed = !closed
	}
	if _, err := g.store.Update(id, s.Revision, func(next *session.Session) error {
		next.DefaultRule.Pending = false
		next.DefaultRule.Closed = closed
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %v", ErrDefaultGatePending, err)
	}
	return result
}
