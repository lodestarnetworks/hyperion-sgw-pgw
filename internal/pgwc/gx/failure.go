package gx

import (
	"errors"
	"fmt"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// Diameter results that classify a failed CCR-I (RFC 6733 clause 7.1,
// RFC 8506 clause 9.1, TS 29.212 clause 5.5, TS 29.273 clause 9.1.2).
const (
	resultUnableToDeliver   = 3002
	resultTooBusy           = 3004
	resultUserUnknown       = 5030
	resultTimedOutRequest   = 5454
	transientResultsFirst   = 4000
	permanentResultsFirst   = 5000
	permanentResultsPastEnd = 6000
)

// initialFailure classifies why initial authorization failed so the PGW-C can
// answer Create Session with the matching GTP cause (TS 29.274 clause 8.4):
//   - the PCRF is unreachable, did not answer in time or answered that it or a
//     relay is busy (DIAMETER_TOO_BUSY, DIAMETER_UNABLE_TO_DELIVER, transient
//     results, DIAMETER_ERROR_TIMED_OUT_REQUEST), or the local Gx session
//     capacity is exhausted: gateway.ErrPolicyUnavailable, cause #73;
//   - DIAMETER_USER_UNKNOWN: gateway.ErrPolicyUnknownSubscriber, cause #93;
//   - any other permanent PCRF result: gateway.ErrPolicyDenied, cause #94.
//
// A correlated success whose grant cannot be enforced, a malformed answer and
// local faults stay unclassified and keep #72 "System failure". Without
// gx.standard_failure_causes only the existing refusal mapping applies.
// reply is nil when no answer was received.
func (p *Peer) initialFailure(err error, reply *diam.Message) error {
	if !p.cfg.StandardFailureCauses || errors.Is(err, gateway.ErrPolicyDenied) {
		return err
	}
	if reply == nil {
		return fmt.Errorf("%w: %w", gateway.ErrPolicyUnavailable, err)
	}
	rc, issuer, resultErr := creditResult(reply)
	if resultErr != nil || rc == diam.Success {
		return err
	}
	var class error
	switch issuer {
	case 0:
		switch {
		case rc == resultUserUnknown:
			class = gateway.ErrPolicyUnknownSubscriber
		case rc == resultUnableToDeliver, rc == resultTooBusy, rc >= transientResultsFirst && rc < permanentResultsFirst:
			class = gateway.ErrPolicyUnavailable
		case rc >= permanentResultsFirst && rc < permanentResultsPastEnd:
			class = gateway.ErrPolicyDenied
		}
	case int64(vendor):
		switch {
		case rc == resultTimedOutRequest, rc >= transientResultsFirst && rc < permanentResultsFirst:
			class = gateway.ErrPolicyUnavailable
		case rc >= permanentResultsFirst && rc < permanentResultsPastEnd:
			class = gateway.ErrPolicyDenied
		}
	}
	if class == nil {
		return err
	}
	return fmt.Errorf("%w: %w", class, err)
}
