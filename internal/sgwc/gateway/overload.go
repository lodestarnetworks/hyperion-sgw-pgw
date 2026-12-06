package gateway

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// GTP-C overload control, receiving side (TS 29.274 clause 12.3, TS 23.401
// clause 4.3.7.1a). An overloaded MME reports Overload Control Information in
// the messages it sends; while it is valid this SGW reduces the Downlink Data
// Notifications it sends that MME by the reported percentage. Paging for
// bearers with QCI 1 to 5 (conversational voice and video, and IMS
// signalling) is never held back, so incoming calls still page. A held-back
// notification discards the buffered downlink, as when the MME cannot page.
//
// This SGW does not report overload of its own: the IE instances per message
// and the feature negotiation are left for a later change.

type overloadState struct {
	sequence  uint32
	reduction uint8
	until     time.Time
}

type mmeOverload struct {
	mu    sync.Mutex
	byMME map[netip.Addr]overloadState
	draw  func() float64
}

// observe records the Overload Control Information an MME sent, ignoring a
// report older than the one held (TS 29.274 clause 12.3.5.1.2.3).
func (o *mmeOverload) observe(mme netip.Addr, m gtpv2.Message, now time.Time) {
	for _, ie := range m.IEs {
		if ie.Type != gtpv2.IEOverloadControlInformation {
			continue
		}
		oc, err := ie.OverloadControl()
		if err != nil {
			continue
		}
		o.mu.Lock()
		if o.byMME == nil {
			o.byMME = make(map[netip.Addr]overloadState)
		}
		if held, ok := o.byMME[mme]; !ok || oc.Sequence > held.sequence || now.After(held.until) {
			o.byMME[mme] = overloadState{sequence: oc.Sequence, reduction: oc.Reduction, until: now.Add(oc.Validity)}
		}
		o.mu.Unlock()
	}
}

// throttle reports whether a notification to mme is held back.
func (o *mmeOverload) throttle(mme netip.Addr, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	state, ok := o.byMME[mme]
	if !ok || state.reduction == 0 || now.After(state.until) {
		return false
	}
	draw := o.draw
	if draw == nil {
		draw = rand.Float64
	}
	return draw()*100 < float64(state.reduction)
}

func (o *mmeOverload) overloaded(now time.Time) uint64 {
	o.mu.Lock()
	defer o.mu.Unlock()
	var count uint64
	for _, state := range o.byMME {
		if state.reduction != 0 && now.Before(state.until) {
			count++
		}
	}
	return count
}

// holdBackDDN applies an MME's overload to one notification. The caller holds
// the session lock.
func (g *Gateway) holdBackDDN(ctx context.Context, current session.Session, bearer session.Bearer) (bool, error) {
	if !g.config.OverloadControl || bearer.QCI >= 1 && bearer.QCI <= 5 {
		return false, nil
	}
	if !g.overload.throttle(current.MMEControl.IP.Unmap(), time.Now()) {
		return false, nil
	}
	g.counters.overloadThrottled.Add(1)
	opCtx, cancel := g.operationContext(ctx)
	defer cancel()
	return true, g.up.DropBufferedPackets(opCtx, pfcpSession(current))
}
