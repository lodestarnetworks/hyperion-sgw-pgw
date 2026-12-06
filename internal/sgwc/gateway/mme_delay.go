package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// TS 23.401 5.3.4.2 permits sampling requests received within the preceding
// 30 seconds. A repeated grant refreshes evidence without restarting a UE's
// first-packet timer. TS 29.274 7.2.11.2 Note 4 gives the same scope to IE 92
// in DDN Ack and in Service Request Modify Bearer.
const mmeDelayLifetime = 30 * time.Second

type barDelayUpdater interface {
	SetNotificationDelay(context.Context, pfcpclient.Session, time.Duration) error
}

type mmeDelayGrant struct {
	observed time.Time
	ordered  time.Time
	delay    time.Duration
}
type programmedDelay struct {
	applied time.Duration
	unknown bool
	// After a definite retention/rule rejection, allow immediate notification
	// until a new grant arrives. Never claim a rejected delay was enforced.
	rejected mmeDelayGrant
}
type mmeDelayPolicy struct {
	updater  barDelayUpdater
	mu       sync.Mutex
	peers    map[netip.Addr]mmeDelayGrant
	sessions map[uint64]programmedDelay
	changed  chan struct{}
}

func newMMEDelayPolicy(updater barDelayUpdater) *mmeDelayPolicy {
	return &mmeDelayPolicy{updater: updater, peers: map[netip.Addr]mmeDelayGrant{}, sessions: map[uint64]programmedDelay{}, changed: make(chan struct{}, 1)}
}

func (p *mmeDelayPolicy) wake() {
	select {
	case p.changed <- struct{}{}:
	default:
	}
}

func (p *mmeDelayPolicy) learn(peer netip.Addr, msg gtpv2.Message, ordered time.Time) {
	ies := gtpv2.FindAllIEs(msg.IEs, gtpv2.IEDelayValue, 0)
	// TS 29.274 8.27: extendable IE, first octet in 50 ms units.
	if len(ies) == 1 && len(ies[0].Value) >= 1 {
		observed := ordered
		if msg.Header.MessageType == gtpv2.MessageDownlinkDataNotificationAck {
			observed = time.Now()
		}
		p.record(peer, time.Duration(ies[0].Value[0])*50*time.Millisecond, ordered, observed)
	}
}

func (p *mmeDelayPolicy) set(peer netip.Addr, d time.Duration, observed time.Time) {
	p.record(peer, d, observed, observed)
}

func (p *mmeDelayPolicy) record(peer netip.Addr, d time.Duration, ordered, observed time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	old := p.peers[peer.Unmap()]
	if !ordered.After(old.ordered) {
		return
	}
	p.peers[peer.Unmap()] = mmeDelayGrant{observed: observed, ordered: ordered, delay: d}
	if d != old.delay || observed.Sub(old.observed) >= mmeDelayLifetime {
		p.wake()
	}
}

func (p *mmeDelayPolicy) unknown(id uint64) {
	p.mu.Lock()
	wasUnknown := p.sessions[id].unknown
	p.sessions[id] = programmedDelay{unknown: true}
	p.mu.Unlock()
	if !wasUnknown {
		p.wake()
	}
}

func (p *mmeDelayPolicy) afterReplay() {
	p.mu.Lock()
	for id := range p.sessions {
		p.sessions[id] = programmedDelay{unknown: true}
	}
	p.mu.Unlock()
	p.wake()
}

func (p *mmeDelayPolicy) forget(id uint64) { p.mu.Lock(); delete(p.sessions, id); p.mu.Unlock() }

func (p *mmeDelayPolicy) target(current session.Session) (mmeDelayGrant, programmedDelay) {
	p.mu.Lock()
	defer p.mu.Unlock()
	grant := p.peers[current.MMEControl.IP.Unmap()]
	if time.Since(grant.observed) >= mmeDelayLifetime {
		grant.delay = 0
	}
	return grant, p.sessions[current.ID]
}

func (p *mmeDelayPolicy) remember(id uint64, v programmedDelay) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v == (programmedDelay{}) {
		delete(p.sessions, id)
	} else {
		p.sessions[id] = v
	}
}

func (p *mmeDelayPolicy) work(now time.Time) (ids []uint64, next time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	next = 24 * time.Hour
	for _, g := range p.peers {
		if left := g.observed.Add(mmeDelayLifetime).Sub(now); g.delay > 0 && left > 0 && left < next {
			next = left
		}
	}
	for id, s := range p.sessions {
		ids = append(ids, id)
		if s.unknown && next > time.Second {
			next = time.Second
		}
	}
	return ids, next
}

// applyMMEDelay runs under the existing per-PDN keyed owner lock. It returns
// true only when a positive BAR was accepted and the UP will reoffer retained
// data. On an uncertain transaction, page immediately and retry synchronisation.
func (g *Gateway) applyMMEDelay(ctx context.Context, current session.Session) bool {
	p := g.mmeDelay
	grant, old := p.target(current)
	if !old.unknown && (grant.delay == old.applied || (old.rejected.delay > 0 && grant == old.rejected)) {
		return false
	}
	// A newer grant may have awakened the scan while this previously
	// untracked PDN was still waiting for its PFCP response.
	defer func() {
		if latest, _ := p.target(current); latest.delay != grant.delay {
			p.wake()
		}
	}()
	op, cancel := g.operationContext(ctx)
	err := p.updater.SetNotificationDelay(op, pfcpSession(current), grant.delay)
	cancel()
	if err == nil {
		p.remember(current.ID, programmedDelay{applied: grant.delay})
		return grant.delay > 0
	}
	if ctx.Err() != nil {
		return false
	}
	g.emit(Event{Severity: "warning", Procedure: "ddn", Peer: netip.AddrPortFrom(current.MMEControl.IP, gtpControlPort), Message: "SGW-U did not confirm MME notification delay; using immediate paging: " + err.Error()})
	var refusal *pfcpclient.RejectedError
	if grant.delay > 0 && errors.As(err, &refusal) && refusal.Cause == pfcp.CauseRuleCreationFailure && refusal.Details.OffendingIE == pfcp.IEDownlinkDataNotifyDelay {
		op, cancel = g.operationContext(ctx)
		err = p.updater.SetNotificationDelay(op, pfcpSession(current), 0)
		cancel()
		if err == nil {
			p.remember(current.ID, programmedDelay{rejected: grant})
			return false
		}
	}
	p.unknown(current.ID)
	return false
}

// Only PDNs that actually had a delay (or were restored) need an update on a
// changed grant. New PDNs learn the current grant at access release or on
// their first report. Work is bounded by the session store, not packet count.
func (g *Gateway) runMMEDelays(ctx context.Context) {
	p := g.mmeDelay
	for ctx.Err() == nil {
		ids, next := p.work(time.Now())
		deadline := time.Now().Add(next)
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			unlock := g.locks.lock(id)
			if current, ok := g.store.Find(id); ok {
				g.applyMMEDelay(ctx, current)
			} else {
				p.forget(id)
			}
			unlock()
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-p.changed:
			timer.Stop()
		case <-timer.C:
		}
	}
}
