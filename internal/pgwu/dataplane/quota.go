package dataplane

import (
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// A quota URR measures confirmed, forwarded payload and grants volume from
// the latest provisioning (TS 29.244 clause 5.2.2.2). All fields are protected
// by the owning policy shard. A packet reserves credit before I/O and settles
// it after I/O, so concurrent workers cannot spend the same credit.
type quotaState struct {
	quota                                      rules.QuotaURR
	revision                                   uint64
	runningSince                               time.Time
	grantElapsed, previousGrants               time.Duration
	bound, started                             bool
	spentUp, spentDown                         uint64
	pendingUp, pendingDown                     uint64
	upBytes, downBytes, upPackets, downPackets uint64
	first, last                                time.Time
	events                                     uint32
	held, recovered                            bool
}

// elapsed includes only time while at least one bearer can use this grant.
func (q *quotaState) elapsed(now time.Time) time.Duration {
	d := q.grantElapsed
	if !q.runningSince.IsZero() {
		d += max(now.Sub(q.runningSince), 0)
	}
	if q.quota.HasTimeQuota {
		d = min(d, time.Duration(q.quota.TimeQuota)*time.Second)
	}
	return d
}

func (q *quotaState) pause(now time.Time) {
	q.grantElapsed = q.elapsed(now)
	q.runningSince = time.Time{}
}

func (q *quotaState) evaluate(now time.Time) {
	c := q.quota
	spent := pgwSaturatingAdd(q.spentUp, q.spentDown)
	elapsed := q.elapsed(now)
	if c.VolumeThreshold != 0 && spent >= c.VolumeThreshold {
		q.events |= pfcp.UsageReportTriggerVolumeThreshold
	}
	if c.TimeThreshold != 0 && elapsed >= time.Duration(c.TimeThreshold)*time.Second {
		q.events |= pfcp.UsageReportTriggerTimeThreshold
	}
	if (c.HasVolumeQuota && spent >= c.VolumeQuota) || (c.HasUplinkQuota && q.spentUp >= c.UplinkQuota) || (c.HasDownlinkQuota && q.spentDown >= c.DownlinkQuota) {
		q.held = true
		q.events |= pfcp.UsageReportTriggerVolumeQuota
	}
	if c.HasTimeQuota && elapsed >= time.Duration(c.TimeQuota)*time.Second {
		q.held = true
		q.events |= pfcp.UsageReportTriggerTimeQuota
	}
	if q.held {
		q.pause(now)
	}
}

func (q *quotaState) fits(uplink bool, length uint64, includePending bool) bool {
	c := q.quota
	up, down := q.spentUp, q.spentDown
	if includePending {
		up = pgwSaturatingAdd(up, q.pendingUp)
		down = pgwSaturatingAdd(down, q.pendingDown)
	}
	if c.HasVolumeQuota && length > c.VolumeQuota-min(c.VolumeQuota, pgwSaturatingAdd(up, down)) {
		return false
	}
	if uplink {
		return !c.HasUplinkQuota || length <= c.UplinkQuota-min(c.UplinkQuota, up)
	}
	return !c.HasDownlinkQuota || length <= c.DownlinkQuota-min(c.DownlinkQuota, down)
}

func (p *policyEngine) reconcileQuotas(session rules.Session, now time.Time) {
	if !session.HasQuota() {
		return
	}
	shard := p.shard(session.UPSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if shard.quotas == nil {
		shard.quotas = make(map[usageKey]*quotaState)
	}
	for _, q := range session.QuotaURRs {
		key := usageKey{upSEID: session.UPSEID, urrID: q.URRID}
		state := shard.quotas[key]
		if state == nil {
			state = &quotaState{}
			shard.quotas[key] = state
			p.urrActiveMeters.Add(1)
		}
		bound := session.UsesQuota(q.URRID)
		if state.bound && !bound {
			state.evaluate(now)
			state.pause(now)
			state.started = false
		}
		if state.quota.Generation != q.Generation {
			state.previousGrants += state.elapsed(now)
			state.grantElapsed = 0
			state.spentUp, state.spentDown = 0, 0
			state.pendingUp, state.pendingDown = 0, 0
			state.runningSince = time.Time{}
			// Without ISTM the first packet starts time metering (TS
			// 29.244 clause 5.2.2.2); an already running meter restarts
			// its allowance at renewal.
			if state.started && bound {
				state.runningSince = now
			}
			state.events, state.held = 0, session.QuotaRecoveryHold
		}
		state.quota, state.revision, state.recovered, state.bound = q, session.Revision, session.QuotaRecoveryHold, bound
		state.evaluate(now)
	}
}

type quotaReservation struct {
	shard      *policyShard
	state      *quotaState
	generation uint64
	uplink     bool
	bytes      uint64
}

func (p *policyEngine) reserveQuota(rule rules.PacketRule, uplink bool, length int, now time.Time) (quotaReservation, bool) {
	if rule.QuotaURRID == 0 {
		return quotaReservation{}, true
	}
	shard := p.shard(rule.UPSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	q := shard.quotas[usageKey{upSEID: rule.UPSEID, urrID: rule.QuotaURRID}]
	if q == nil || !q.bound || q.revision != rule.Revision || length < 0 {
		return quotaReservation{}, false
	}
	if q.runningSince.IsZero() && !q.held {
		q.runningSince, q.started = now, true
	}
	q.evaluate(now)
	if q.held {
		return quotaReservation{}, false
	}
	size := uint64(length)
	if !q.fits(uplink, size, true) {
		// A failed in-flight write may free its reservation. Only report
		// exhaustion when confirmed usage makes this packet unaffordable.
		if !q.fits(uplink, size, false) {
			q.events |= pfcp.UsageReportTriggerVolumeQuota
			q.held = true
			q.pause(now)
		}
		return quotaReservation{}, false
	}
	if uplink {
		q.pendingUp += size
	} else {
		q.pendingDown += size
	}
	return quotaReservation{shard: shard, state: q, generation: q.quota.Generation, uplink: uplink, bytes: size}, true
}

func (r quotaReservation) finish(delivered bool, now time.Time) {
	if r.state == nil {
		return
	}
	r.shard.mu.Lock()
	defer r.shard.mu.Unlock()
	q := r.state
	if q.quota.Generation == r.generation {
		if r.uplink {
			q.pendingUp -= r.bytes
			if delivered {
				q.spentUp = pgwSaturatingAdd(q.spentUp, r.bytes)
			}
		} else {
			q.pendingDown -= r.bytes
			if delivered {
				q.spentDown = pgwSaturatingAdd(q.spentDown, r.bytes)
			}
		}
	}
	if !delivered {
		return
	}
	if q.first.IsZero() || now.Before(q.first) {
		q.first = now
	}
	if now.After(q.last) {
		q.last = now
	}
	if r.uplink {
		q.upPackets++
		q.upBytes = pgwSaturatingAdd(q.upBytes, r.bytes)
	} else {
		q.downPackets++
		q.downBytes = pgwSaturatingAdd(q.downBytes, r.bytes)
	}
	q.evaluate(now)
}

func (p *policyEngine) quotaSnapshot(upSEID uint64, now time.Time) []UsageMeasurement {
	var out []UsageMeasurement
	visit := func(shard *policyShard) {
		shard.mu.Lock()
		defer shard.mu.Unlock()
		for key, q := range shard.quotas {
			if q.recovered || upSEID != 0 && key.upSEID != upSEID {
				continue
			}
			q.evaluate(now)
			out = append(out, UsageMeasurement{
				UPSEID: key.upSEID, URRID: key.urrID, UplinkPackets: q.upPackets, DownlinkPackets: q.downPackets,
				UplinkBytes: q.upBytes, DownlinkBytes: q.downBytes, FirstPacket: q.first, LastPacket: q.last,
				QuotaGeneration: q.quota.Generation, QuotaEvents: q.events,
				QuotaMeasuredAt: now, QuotaDuration: q.previousGrants + q.elapsed(now),
			})
		}
	}
	if upSEID != 0 {
		visit(p.shard(upSEID))
	} else {
		for i := range p.shards {
			visit(&p.shards[i])
		}
	}
	return out
}
