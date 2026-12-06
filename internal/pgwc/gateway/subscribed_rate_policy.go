package gateway

import (
	"context"
	"errors"
)

// ErrSubscribedRateDenied means the serving PCRF explicitly rejected this
// correlated subscription change. Transport and malformed-answer failures
// remain uncertain until the same durable command is retried.
var ErrSubscribedRateDenied = errors.New("gx: subscribed APN rate change denied")

// SubscribedRatePolicy serializes a type 64 subscription change against Gx
// policy for one IP-CAN session. The caller persists commandID before the
// request and completes the command after access and enforcement converge.
type SubscribedRatePolicy interface {
	AuthorizeSubscribedAPNRate(ctx context.Context, sessionID, commandID string, requested, retained APNRate) (APNRate, error)
	CompleteSubscribedAPNRate(ctx context.Context, sessionID, commandID string, retained APNRate, applied bool) error
}

// SubscribedRateReservation serializes a new PGW command journal append
// against the same binding's inbound Gx policy jobs.
type SubscribedRateReservation interface {
	ReserveSubscribedAPNRate(sessionID string, persist func() error) (bool, error)
}
