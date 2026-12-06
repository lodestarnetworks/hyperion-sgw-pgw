package transport

import (
	"context"
	"time"
)

// TS 24.301 §6.4.3.6 and table 11.2.3 give the MME five eight-second
// T3486 intervals after NAS dispatch. This MME may page for 45 seconds
// first. The remaining bounds are local S11/S5 dispatch and reply margins.
const (
	DefaultRateAccessWindow = 45*time.Second + 5*8*time.Second
	DefaultRateS11Window    = DefaultRateAccessWindow + 5*time.Second
	DefaultRateS5Window     = DefaultRateS11Window + 5*time.Second
)

// DefaultRateS11Context permits dispatch only when the remaining PDN
// admission and parent service budgets can cover paging and NAS.
func DefaultRateS11Context(parent context.Context, received time.Time) (context.Context, context.CancelFunc, bool) {
	ctx, cancel := context.WithDeadline(parent, received.Add(DefaultRateS11Window))
	deadline, _ := ctx.Deadline()
	if time.Until(deadline) < DefaultRateAccessWindow || ctx.Err() != nil {
		cancel()
		return nil, nil, false
	}
	return ctx, cancel, true
}
