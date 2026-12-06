package dataplane

import (
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

const pgwPolicyShardCount = 256

type policyDecision uint8

const (
	policyAllow policyDecision = iota
	policyGateClosed
	policyRateExceeded
)

type rateKey struct {
	upSEID uint64
	qerID  uint32
	uplink bool
}

type tokenBucket struct {
	fraction uint64 // Remaining nanobits of refill credit.
	rate     uint64
	capacity uint64
	tokens   uint64
	last     time.Time
}

type usageKey struct {
	upSEID uint64
	urrID  uint32
}

type usageState struct {
	revision        uint64
	qerID           uint32
	qci             uint8
	arp             uint8
	defaultBearer   bool
	measureVolume   bool
	threshold       uint64
	uplinkPackets   uint64
	downlinkPackets uint64
	uplinkBytes     uint64
	downlinkBytes   uint64
	thresholdEvents uint64
	nextThreshold   uint64
	firstPacket     time.Time
	lastPacket      time.Time
}

type usagePolicy struct {
	revision      uint64
	qerID         uint32
	urrID         uint32
	qci           uint8
	arp           uint8
	defaultBearer bool
	measureVolume bool
	threshold     uint64
}

type policyShard struct {
	mu     sync.Mutex
	rates  map[rateKey]tokenBucket
	usage  map[usageKey]usageState
	quotas map[usageKey]*quotaState
}

type policyEngine struct {
	burst  time.Duration
	shards [pgwPolicyShardCount]policyShard

	qerGateDrops       atomic.Uint64
	qerRateDrops       atomic.Uint64
	urrMeteredPackets  atomic.Uint64
	urrMeteredBytes    atomic.Uint64
	urrThresholdEvents atomic.Uint64
	urrActiveMeters    atomic.Uint64
}

type policyCounterSnapshot struct {
	QERGateDrops       uint64
	QERRateDrops       uint64
	URRMeteredPackets  uint64
	URRMeteredBytes    uint64
	URRThresholdEvents uint64
	URRActiveMeters    uint64
}

// UsageMeasurement is a cumulative snapshot for a bearer telemetry URR or
// an online charging URR. Only the latter carries a grant generation.
type UsageMeasurement struct {
	UPSEID          uint64
	QERID           uint32
	URRID           uint32
	QCI             uint8
	ARP             uint8
	DefaultBearer   bool
	UplinkPackets   uint64
	DownlinkPackets uint64
	UplinkBytes     uint64
	DownlinkBytes   uint64
	ThresholdEvents uint64
	FirstPacket     time.Time
	LastPacket      time.Time
	// QuotaEvents are the threshold and quota triggers an online-charging
	// URR reached in its QuotaGeneration (TS 29.244 clause 8.2.41).
	QuotaMeasuredAt time.Time
	QuotaDuration   time.Duration // cumulative eligible time, including earlier grants
	QuotaGeneration uint64
	QuotaEvents     uint32
}

func newPolicyEngine(burst time.Duration) *policyEngine {
	if burst <= 0 {
		burst = 100 * time.Millisecond
	}
	engine := &policyEngine{burst: burst}
	for index := range engine.shards {
		engine.shards[index].rates = make(map[rateKey]tokenBucket)
		engine.shards[index].usage = make(map[usageKey]usageState)
	}
	return engine
}

func (p *policyEngine) authorize(matched rules.PacketRule, uplink bool, payloadBytes int, now time.Time) policyDecision {
	if uplink && !matched.UplinkGateOpen || !uplink && !matched.DownlinkGateOpen {
		p.qerGateDrops.Add(1)
		return policyGateClosed
	}

	if payloadBytes <= 0 {
		return policyAllow
	}
	rates := [2]uint64{matched.MaxDownlinkBitsPerSecond, matched.APNAMBR.DownlinkBPS}
	if uplink {
		rates = [2]uint64{matched.MaxUplinkBitsPerSecond, matched.APNAMBR.UplinkBPS}
	}
	if rates == [2]uint64{} {
		return policyAllow
	}
	ids := [2]uint32{matched.QERID, matched.APNAMBR.QERID}
	bits := uint64(payloadBytes) * 8
	shard := p.shard(matched.UPSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	// Refill both meters before debiting either. A bearer rejection must
	// leave the shared tokens available to other bearers and vice versa.
	var keys [2]rateKey
	for i, rate := range rates {
		if rate == 0 {
			continue
		}
		keys[i] = rateKey{upSEID: matched.UPSEID, qerID: ids[i], uplink: uplink}
		capacity := max(pgwRateForDuration(rate, p.burst), bits)
		bucket, exists := shard.rates[keys[i]]
		if !exists {
			bucket = tokenBucket{rate: rate, capacity: capacity, tokens: capacity, last: now}
		} else {
			if bucket.rate == rate {
				// A larger packet may use idle time to earn additional
				// tokens. Its arrival alone must never grant a new burst.
				bucket.capacity = max(bucket.capacity, capacity)
				pgwRefill(&bucket, now)
			} else {
				pgwRefill(&bucket, now)
				bucket.rate, bucket.capacity = rate, capacity
				bucket.tokens = min(bucket.tokens, capacity)
			}
		}
		shard.rates[keys[i]] = bucket
		if bucket.tokens < bits {
			p.qerRateDrops.Add(1)
			return policyRateExceeded
		}
	}
	for i, rate := range rates {
		if rate == 0 {
			continue
		}
		bucket := shard.rates[keys[i]]
		bucket.tokens -= bits
		shard.rates[keys[i]] = bucket
	}
	return policyAllow
}

func (p *policyEngine) recordUsage(matched rules.PacketRule, uplink bool, payloadBytes int, now time.Time) {
	if matched.URRID == 0 || payloadBytes < 0 {
		return
	}
	key := usageKey{upSEID: matched.UPSEID, urrID: matched.URRID}
	shard := p.shard(matched.UPSEID)
	shard.mu.Lock()
	state, exists := shard.usage[key]
	// Reconciliation installs every valid meter before its packet generation is
	// activated. Rejecting absent or stale state prevents an in-flight packet
	// from recreating a bearer meter after update/delete.
	if !exists || state.revision != matched.Revision || state.qerID != matched.QERID {
		shard.mu.Unlock()
		return
	}
	if state.firstPacket.IsZero() {
		state.firstPacket = now
	}
	state.lastPacket = now
	bytes := uint64(payloadBytes)
	if uplink {
		state.uplinkPackets++
		if state.measureVolume {
			state.uplinkBytes = pgwSaturatingAdd(state.uplinkBytes, bytes)
		}
	} else {
		state.downlinkPackets++
		if state.measureVolume {
			state.downlinkBytes = pgwSaturatingAdd(state.downlinkBytes, bytes)
		}
	}
	p.urrMeteredPackets.Add(1)
	if state.measureVolume {
		p.urrMeteredBytes.Add(bytes)
		total := pgwSaturatingAdd(state.uplinkBytes, state.downlinkBytes)
		if state.threshold != 0 && state.nextThreshold != 0 && total >= state.nextThreshold {
			crossed := (total-state.nextThreshold)/state.threshold + 1
			state.thresholdEvents = pgwSaturatingAdd(state.thresholdEvents, crossed)
			p.urrThresholdEvents.Add(crossed)
			state.nextThreshold = pgwSaturatingAdd(state.nextThreshold, pgwSaturatingMultiply(crossed, state.threshold))
		}
	}
	shard.usage[key] = state
	shard.mu.Unlock()
}

func (p *policyEngine) reconcileSession(session rules.Session) {
	desired := make(map[usageKey]usagePolicy, 1+len(session.DedicatedBearers))
	add := func(urrID, qerID uint32, qci, arp uint8, defaultBearer, measureVolume bool, threshold uint64) {
		if urrID == 0 {
			return
		}
		key := usageKey{upSEID: session.UPSEID, urrID: urrID}
		desired[key] = usagePolicy{
			revision: session.Revision, qerID: qerID, urrID: urrID, qci: qci, arp: arp,
			defaultBearer: defaultBearer, measureVolume: measureVolume, threshold: threshold,
		}
	}
	add(session.URRID, session.QERID, 0, 0, true, session.MeasureVolume, session.UsageReportingThreshold)
	for _, bearer := range session.DedicatedBearers {
		add(bearer.URRID, bearer.QERID, bearer.QCI, bearer.ARP, false, bearer.MeasureVolume, bearer.UsageReportingThreshold)
	}

	shard := p.shard(session.UPSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	// Preserve tokens through FAR, TFT and unrelated bearer updates.
	rates := map[uint32][2]uint64{
		session.QERID: {session.MaxUplinkBitsPerSecond, session.MaxDownlinkBitsPerSecond},
	}
	if session.APNAMBR.QERID != 0 {
		rates[session.APNAMBR.QERID] = [2]uint64{session.APNAMBR.UplinkBPS, session.APNAMBR.DownlinkBPS}
	}
	for _, bearer := range session.DedicatedBearers {
		rates[bearer.QERID] = [2]uint64{bearer.MaxUplinkBitsPerSecond, bearer.MaxDownlinkBitsPerSecond}
	}
	for key := range shard.rates {
		if key.upSEID != session.UPSEID {
			continue
		}
		rate := rates[key.qerID]
		if (key.uplink && rate[0] == 0) || (!key.uplink && rate[1] == 0) {
			delete(shard.rates, key)
		}
	}
	for key := range shard.usage {
		if key.upSEID != session.UPSEID {
			continue
		}
		if _, exists := desired[key]; !exists {
			delete(shard.usage, key)
			p.urrActiveMeters.Add(^uint64(0))
		}
	}
	for key, policy := range desired {
		state, exists := shard.usage[key]
		if !exists {
			state.nextThreshold = policy.threshold
			p.urrActiveMeters.Add(1)
		} else if state.threshold != policy.threshold {
			total := pgwSaturatingAdd(state.uplinkBytes, state.downlinkBytes)
			state.nextThreshold = pgwNextThreshold(total, policy.threshold)
		}
		state.revision = policy.revision
		state.qerID = policy.qerID
		state.qci = policy.qci
		state.arp = policy.arp
		state.defaultBearer = policy.defaultBearer
		state.measureVolume = policy.measureVolume
		state.threshold = policy.threshold
		shard.usage[key] = state
	}
}

func (p *policyEngine) deleteSession(upSEID uint64) {
	shard := p.shard(upSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	for key := range shard.quotas {
		if key.upSEID == upSEID {
			delete(shard.quotas, key)
			p.urrActiveMeters.Add(^uint64(0))
		}
	}
	for key := range shard.rates {
		if key.upSEID == upSEID {
			delete(shard.rates, key)
		}
	}
	for key := range shard.usage {
		if key.upSEID == upSEID {
			delete(shard.usage, key)
			p.urrActiveMeters.Add(^uint64(0))
		}
	}
}

func (p *policyEngine) counters() policyCounterSnapshot {
	return policyCounterSnapshot{
		QERGateDrops: p.qerGateDrops.Load(), QERRateDrops: p.qerRateDrops.Load(),
		URRMeteredPackets: p.urrMeteredPackets.Load(), URRMeteredBytes: p.urrMeteredBytes.Load(),
		URRThresholdEvents: p.urrThresholdEvents.Load(), URRActiveMeters: p.urrActiveMeters.Load(),
	}
}

func (p *policyEngine) usageSnapshot() []UsageMeasurement {
	return p.usageSnapshotWith(nil)
}

// usageSnapshotWith adds a kernel accelerator's share to the portable meters.
// Only bearers with a portable meter are reported, because reconciliation
// owns meter lifetime. Bytes are added only where the URR measures volume, and
// the telemetry threshold events are recomputed from the combined volume.
func (p *policyEngine) usageSnapshotWith(kernel []FastPathUsage) []UsageMeasurement {
	extra := make(map[usageKey]FastPathUsage, len(kernel))
	for _, share := range kernel {
		extra[usageKey{upSEID: share.UPSEID, urrID: share.URRID}] = share
	}
	out := make([]UsageMeasurement, 0, int(p.urrActiveMeters.Load()))
	for index := range p.shards {
		shard := &p.shards[index]
		shard.mu.Lock()
		for key, state := range shard.usage {
			measurement := UsageMeasurement{
				UPSEID: key.upSEID, QERID: state.qerID, URRID: key.urrID, QCI: state.qci, ARP: state.arp,
				DefaultBearer: state.defaultBearer,
				UplinkPackets: state.uplinkPackets, DownlinkPackets: state.downlinkPackets,
				UplinkBytes: state.uplinkBytes, DownlinkBytes: state.downlinkBytes,
				ThresholdEvents: state.thresholdEvents, FirstPacket: state.firstPacket, LastPacket: state.lastPacket,
			}
			if share, ok := extra[key]; ok {
				mergeKernelUsage(&measurement, share, state)
			}
			out = append(out, measurement)
		}
		shard.mu.Unlock()
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UPSEID != out[j].UPSEID {
			return out[i].UPSEID < out[j].UPSEID
		}
		if out[i].QERID != out[j].QERID {
			return out[i].QERID < out[j].QERID
		}
		return out[i].URRID < out[j].URRID
	})
	return out
}

// sessionUsageWith measures the URRs of one session for an immediate PFCP
// usage report, reading only that session's shard.
func (p *policyEngine) sessionUsageWith(upSEID uint64, kernel []FastPathUsage) []UsageMeasurement {
	extra := make(map[uint32]FastPathUsage, len(kernel))
	for _, share := range kernel {
		if share.UPSEID == upSEID {
			extra[share.URRID] = share
		}
	}
	shard := p.shard(upSEID)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	var out []UsageMeasurement
	for key, state := range shard.usage {
		if key.upSEID != upSEID {
			continue
		}
		measurement := UsageMeasurement{
			UPSEID: key.upSEID, QERID: state.qerID, URRID: key.urrID, QCI: state.qci, ARP: state.arp,
			DefaultBearer: state.defaultBearer,
			UplinkPackets: state.uplinkPackets, DownlinkPackets: state.downlinkPackets,
			UplinkBytes: state.uplinkBytes, DownlinkBytes: state.downlinkBytes,
			ThresholdEvents: state.thresholdEvents, FirstPacket: state.firstPacket, LastPacket: state.lastPacket,
		}
		if share, ok := extra[key.urrID]; ok {
			mergeKernelUsage(&measurement, share, state)
		}
		out = append(out, measurement)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].URRID < out[j].URRID })
	return out
}

func mergeKernelUsage(measurement *UsageMeasurement, share FastPathUsage, state usageState) {
	measurement.UplinkPackets = pgwSaturatingAdd(measurement.UplinkPackets, share.UplinkPackets)
	measurement.DownlinkPackets = pgwSaturatingAdd(measurement.DownlinkPackets, share.DownlinkPackets)
	if state.measureVolume {
		measurement.UplinkBytes = pgwSaturatingAdd(measurement.UplinkBytes, share.UplinkBytes)
		measurement.DownlinkBytes = pgwSaturatingAdd(measurement.DownlinkBytes, share.DownlinkBytes)
		if state.threshold != 0 {
			total := pgwSaturatingAdd(measurement.UplinkBytes, measurement.DownlinkBytes)
			measurement.ThresholdEvents = max(measurement.ThresholdEvents, total/state.threshold)
		}
	}
	if !share.FirstPacket.IsZero() && (measurement.FirstPacket.IsZero() || share.FirstPacket.Before(measurement.FirstPacket)) {
		measurement.FirstPacket = share.FirstPacket
	}
	if share.LastPacket.After(measurement.LastPacket) {
		measurement.LastPacket = share.LastPacket
	}
}

func (p *policyEngine) shard(upSEID uint64) *policyShard {
	return &p.shards[byte(upSEID^(upSEID>>16)^(upSEID>>32)^(upSEID>>48))]
}

func pgwRefill(bucket *tokenBucket, now time.Time) {
	elapsed := now.Sub(bucket.last)
	if elapsed <= 0 {
		return
	}
	// At a low rate, replenishing one MTU can take more than the burst window.
	// Carry sub-bit credit even when many packets arrive in that interval.
	const ns = uint64(time.Second)
	nano := uint64(elapsed % time.Second)
	subBit := (bucket.rate%ns)*nano + bucket.fraction
	added := pgwSaturatingMultiply(bucket.rate, uint64(elapsed/time.Second))
	added = pgwSaturatingAdd(added, (bucket.rate/ns)*nano+subBit/ns)
	bucket.fraction = subBit % ns
	if added >= bucket.capacity-bucket.tokens {
		bucket.tokens, bucket.fraction = bucket.capacity, 0
	} else {
		bucket.tokens += added
	}
	bucket.last = now
}

func pgwRateForDuration(rate uint64, duration time.Duration) uint64 {
	if rate == 0 || duration <= 0 {
		return 0
	}
	seconds := uint64(duration / time.Second)
	nanoseconds := uint64(duration % time.Second)
	if seconds != 0 && rate > math.MaxUint64/seconds {
		return math.MaxUint64
	}
	whole := rate * seconds
	partial := (rate/uint64(time.Second))*nanoseconds + (rate%uint64(time.Second))*nanoseconds/uint64(time.Second)
	if partial > math.MaxUint64-whole {
		return math.MaxUint64
	}
	return whole + partial
}

func pgwNextThreshold(total, threshold uint64) uint64 {
	if threshold == 0 {
		return 0
	}
	completed := total / threshold
	if completed == math.MaxUint64 {
		return math.MaxUint64
	}
	return pgwSaturatingMultiply(completed+1, threshold)
}

func pgwSaturatingAdd(left, right uint64) uint64 {
	if right > math.MaxUint64-left {
		return math.MaxUint64
	}
	return left + right
}

func pgwSaturatingMultiply(left, right uint64) uint64 {
	if left != 0 && right > math.MaxUint64/left {
		return math.MaxUint64
	}
	return left * right
}
