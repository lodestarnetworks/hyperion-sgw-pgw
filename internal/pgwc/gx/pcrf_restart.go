package gx

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// PCRF restart. A PCRF keeps PCC contexts in volatile storage
// and loses every Gx session when it restarts; afterwards it answers a request
// for such a session with DIAMETER_UNKNOWN_SESSION_ID (TS 23.007 clause
// 24.1.0). TS 29.212 clause 4.5.21: the PCEF should not send IP-CAN session
// modification requests (CCR-U) to a PCRF known to have restarted since the
// session was established, and may tear the PDN connection down, by operator
// policy, with a PGW-initiated bearer deactivation of the default bearer and
// cause "Reactivation requested" (TS 23.007 clause 17.1A.2), so the UE
// reconnects and gets a new Gx session.
//
// A Gx session is lost when the PCRF answers one of its CCR-Us with
// DIAMETER_UNKNOWN_SESSION_ID, or, with gx.pcrf_restart_origin_state, when the
// PCRF's Origin-State-Id (RFC 6733 clause 8.16) is now higher than when the
// session was established. A lost session sends no further CCR-U: each
// pending report completes locally as if the PCRF had answered 5002. With
// gx.pcrf_restart: release its PDN connection is released at the configured
// rate; with keep it stays up on its installed policy until it ends.
const (
	pcrfRestartKeep           = "keep"
	pcrfRestartRelease        = "release"
	defaultRestartReleaseRate = 20
	maxRestartReleaseAttempts = 5
	restartReleaseParallelism = 16
)

type restartState struct {
	originState atomic.Uint32 // latest Origin-State-Id observed from the PCRF; 0 none yet
	checked     uint32        // value the last scan used, guarded by Peer.mu

	restarts, lostTotal, suppressed, releases, releaseFailures atomic.Uint64
	lostNow                                                    atomic.Int64

	queueMu sync.Mutex
	queue   []lostRelease
}

type lostRelease struct {
	id       string
	attempts int
	notUntil time.Time
}

// RestartCounters reports PCRF restart handling for metrics.
type RestartCounters struct {
	Restarts        uint64 // PCRF restarts detected from Origin-State-Id
	LostSessions    int64  // Gx sessions the PCRF no longer holds, still open here
	LostTotal       uint64 // Gx sessions found lost since start
	Suppressed      uint64 // CCR-Us not sent because the PCRF lost the session
	Releases        uint64 // PDN connections released for reactivation
	ReleaseFailures uint64 // releases given up after repeated failures
}

func (p *Peer) RestartCounters() RestartCounters {
	r := &p.restart
	return RestartCounters{Restarts: r.restarts.Load(), LostSessions: r.lostNow.Load(), LostTotal: r.lostTotal.Load(),
		Suppressed: r.suppressed.Load(), Releases: r.releases.Load(), ReleaseFailures: r.releaseFailures.Load()}
}

func (p *Peer) restartHandling() bool { return p.cfg.PCRFRestart != "" }

// stampOriginState is the Origin-State-Id recorded in a new binding: the
// PCRF's current value when Origin-State-Id detection is on, else 0, which
// keeps the journal record as before and is never treated as stale.
func (p *Peer) stampOriginState() uint32 {
	if !p.cfg.PCRFRestartOriginState {
		return 0
	}
	return p.restart.originState.Load()
}

// observeOriginState runs for each message from the configured PCRF on the
// Diameter connection's reader. It only records the value; Run scans.
func (p *Peer) observeOriginState(m *diam.Message) {
	if !p.cfg.PCRFRestartOriginState {
		return
	}
	value := uintValue(m.AVP, avp.OriginStateID, 0)
	if value <= 0 {
		return
	}
	if p.restart.originState.Swap(uint32(value)) != uint32(value) {
		p.signal()
	}
}

// restamp records the Origin-State-Id from the CCA-I that authorised binding
// id when it differs from the value stamped before the CCR-I was sent.
func (p *Peer) restamp(id string, reply *diam.Message) error {
	if !p.cfg.PCRFRestartOriginState {
		return nil
	}
	value := uintValue(reply.AVP, avp.OriginStateID, 0)
	if value <= 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.bindings[id]
	if !ok || b.OriginState == uint32(value) {
		return nil
	}
	b.OriginState = uint32(value)
	return p.write(b)
}

// checkOriginState marks every established binding whose recorded
// Origin-State-Id is lower than the PCRF's current one as lost.
func (p *Peer) checkOriginState() {
	current := p.restart.originState.Load()
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.cfg.PCRFRestartOriginState || current == 0 || current == p.restart.checked {
		return
	}
	found := p.restart.checked != 0 && current > p.restart.checked
	for id, b := range p.bindings {
		if b.OriginState != 0 && current > b.OriginState && p.markLostLocked(id) {
			found = true
		}
	}
	p.restart.checked = current
	if found {
		p.restart.restarts.Add(1)
	}
}

// markLostLocked records that the PCRF lost binding id. The caller holds p.mu.
// Bindings being authorised, closing or under a PCRF-requested release are
// left alone.
func (p *Peer) markLostLocked(id string) bool {
	b, ok := p.bindings[id]
	if !ok || p.lost[id] || p.closing[id] || p.authorizing[id] || b.Release != nil || b.Terminal != nil {
		return false
	}
	p.lost[id] = true
	p.restart.lostTotal.Add(1)
	p.restart.lostNow.Store(int64(len(p.lost)))
	if p.cfg.PCRFRestart == pcrfRestartRelease {
		p.restart.queueMu.Lock()
		p.restart.queue = append(p.restart.queue, lostRelease{id: id})
		p.restart.queueMu.Unlock()
	}
	return true
}

// forgetLostLocked drops a deleted binding from the lost set.
func (p *Peer) forgetLostLocked(id string) {
	if p.lost[id] {
		delete(p.lost, id)
		p.restart.lostNow.Store(int64(len(p.lost)))
	}
}

// gone reports a binding whose CCR-U may end with DIAMETER_UNKNOWN_SESSION_ID:
// it is closing, or the PCRF lost it. The caller holds p.mu.
func (p *Peer) gone(id string) bool { return p.closing[id] || p.lost[id] }

// update sends a CCR-U. For a session the PCRF lost it sends nothing and
// returns the answer the PCRF would give, DIAMETER_UNKNOWN_SESSION_ID, so the
// report's own completion path runs. A real 5002 for an open session marks it
// lost.
func (p *Peer) update(ctx context.Context, m *diam.Message) (*diam.Message, error) {
	id := string(singleValue(m.AVP, avp.SessionID, 0))
	if !p.restartHandling() {
		return p.exchange(ctx, m)
	}
	p.mu.Lock()
	lost := p.lost[id]
	p.mu.Unlock()
	if lost {
		p.restart.suppressed.Add(1)
		return p.unknownSession(m), nil
	}
	reply, err := p.exchange(ctx, m)
	if err != nil {
		return reply, err
	}
	rc, issuer, resultErr := creditResult(reply)
	number := uintValue(m.AVP, avp.CCRequestNumber, 0)
	if resultErr == nil && issuer == 0 && rc == diam.UnknownSessionID && number >= 0 && creditAnswerMatches(reply, id, creditUpdate, uint32(number)) {
		p.mu.Lock()
		marked := p.markLostLocked(id)
		p.mu.Unlock()
		if marked {
			p.signal()
		}
	}
	return reply, nil
}

// unknownSession is the DIAMETER_UNKNOWN_SESSION_ID answer a restarted PCRF
// gives to CCR-U m (TS 23.007 clause 24.1.0), built locally.
func (p *Peer) unknownSession(m *diam.Message) *diam.Message {
	a := m.Answer(diam.UnknownSessionID)
	a.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(singleValue(m.AVP, avp.SessionID, 0))))
	a.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.PeerHost))
	a.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(p.cfg.PeerRealm))
	a.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
	a.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(uintValue(m.AVP, avp.CCRequestType, 0)))
	a.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(uintValue(m.AVP, avp.CCRequestNumber, 0)))
	return a
}

// runRestartReleases releases the PDN connections of lost Gx sessions at
// gx.pcrf_restart_release_rate per second, at most restartReleaseParallelism
// at once. A release the SGW does not confirm is retried with backoff and
// given up after maxRestartReleaseAttempts; the session then stays as kept.
func (p *Peer) runRestartReleases(ctx context.Context) {
	rate := p.cfg.PCRFRestartReleaseRate
	if rate <= 0 {
		rate = defaultRestartReleaseRate
	}
	ticker := time.NewTicker(time.Second / time.Duration(rate))
	defer ticker.Stop()
	slots := make(chan struct{}, restartReleaseParallelism)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		item, ok := p.nextRestartRelease(time.Now())
		if !ok {
			continue
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			p.releaseLost(ctx, item)
		}()
	}
}

func (p *Peer) nextRestartRelease(now time.Time) (lostRelease, bool) {
	r := &p.restart
	r.queueMu.Lock()
	defer r.queueMu.Unlock()
	for i, item := range r.queue {
		if !item.notUntil.After(now) {
			r.queue = append(r.queue[:i:i], r.queue[i+1:]...)
			return item, true
		}
	}
	return lostRelease{}, false
}

func (p *Peer) releaseLost(ctx context.Context, item lostRelease) {
	p.mu.Lock()
	lost := p.lost[item.id] && !p.closing[item.id]
	p.mu.Unlock()
	live, serving := p.lookup(item.id)
	if !lost || !serving || live.GxSessionID != item.id {
		return
	}
	op, cancel := context.WithTimeout(ctx, 30*time.Second)
	err := p.releaseLostPDN(op, live.ID, item.id)
	cancel()
	if err == nil {
		p.restart.releases.Add(1)
		return
	}
	if ctx.Err() != nil {
		return
	}
	item.attempts++
	if item.attempts >= maxRestartReleaseAttempts && !errors.Is(err, gateway.ErrPolicyRestartBusy) {
		p.restart.releaseFailures.Add(1)
		return
	}
	item.notUntil = time.Now().Add(time.Duration(item.attempts) * 2 * time.Second)
	p.restart.queueMu.Lock()
	p.restart.queue = append(p.restart.queue, item)
	p.restart.queueMu.Unlock()
}
