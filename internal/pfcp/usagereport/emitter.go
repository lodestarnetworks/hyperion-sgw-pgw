package usagereport

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type Measurement struct {
	UPSEID          uint64
	URRID           uint32
	UplinkPackets   uint64
	DownlinkPackets uint64
	UplinkBytes     uint64
	DownlinkBytes   uint64
	ThresholdEvents uint64
	FirstPacket     time.Time
	LastPacket      time.Time
	// QuotaEvents are the Usage Report Trigger bits (VOLTH, TIMTH, VOLQU,
	// TIMQU) an online-charging URR reached since its QuotaGeneration was
	// provisioned (TS 29.244 clause 5.2.2.2). Each is reported once.
	QuotaMeasuredAt time.Time
	QuotaDuration   time.Duration // cumulative eligible time, including earlier grants
	QuotaGeneration uint64
	QuotaEvents     uint32
}

type EmitterConfig struct {
	PollInterval  time.Duration
	ReportTimeout time.Duration
	RetryBase     time.Duration
	RetryMax      time.Duration
	QueueSize     int
	Workers       int
	Snapshot      func() []Measurement
	// SessionSnapshot, when set, measures the URRs of one session for an
	// immediate report without walking every meter. Otherwise Prepare
	// filters a full Snapshot.
	SessionSnapshot func(upSEID uint64) []Measurement
	ResolveCPSEID   func(upSEID uint64) (uint64, bool)
	Send            func(context.Context, uint64, Report) error
}

type EmitterStats struct {
	ReportsGenerated uint64
	ReportsSent      uint64
	ReportsRetried   uint64
	ReportsFailed    uint64
	QueueFull        uint64
	CounterResets    uint64
	PendingReports   uint64
	TrackedURRs      uint64
}

type emitterKey struct {
	upSEID uint64
	urrID  uint32
}

type emitterState struct {
	baseline         Measurement
	intervalStart    time.Time
	nextSequence     uint32
	pending          *Report
	scheduled        bool
	attempts         int
	nextAttempt      time.Time
	observedThisPoll bool
	// quotaGeneration and quotaReported remember which quota events of the
	// current provisioning have been reported.
	quotaGeneration uint64
	quotaReported   uint32
	// prepared is set while an immediate report awaits its PFCP transaction;
	// the poll neither reports nor resets the URR meanwhile.
	prepared bool
}

type deliveryJob struct {
	key    emitterKey
	report Report
}

type deliveryResult struct {
	key      emitterKey
	sequence uint32
	err      error
}

type Emitter struct {
	config  EmitterConfig
	jobs    chan deliveryJob
	results chan deliveryResult

	// sampleMu orders sampling and publishing baselines. A poll that began
	// before a query must not replace its newer counters or resurrect a URR
	// after final commit. Delivery workers use only mu.
	sampleMu sync.Mutex
	mu       sync.Mutex
	states   map[emitterKey]*emitterState
	stats    EmitterStats
	// immediate counts reports returned in PFCP responses (Prepare).
	immediate uint64
}

func NewEmitter(config EmitterConfig) (*Emitter, error) {
	if config.Snapshot == nil || config.ResolveCPSEID == nil || config.Send == nil {
		return nil, errors.New("PFCP usage emitter requires snapshot, resolver, and sender callbacks")
	}
	if config.PollInterval == 0 {
		config.PollInterval = time.Second
	}
	if config.ReportTimeout == 0 {
		config.ReportTimeout = 5 * time.Second
	}
	if config.RetryBase == 0 {
		config.RetryBase = 250 * time.Millisecond
	}
	if config.RetryMax == 0 {
		config.RetryMax = 30 * time.Second
	}
	if config.QueueSize == 0 {
		config.QueueSize = 4096
	}
	if config.Workers == 0 {
		config.Workers = 8
	}
	if config.PollInterval < 10*time.Millisecond || config.ReportTimeout <= 0 || config.RetryBase <= 0 ||
		config.RetryMax < config.RetryBase || config.QueueSize < 1 || config.Workers < 1 || config.Workers > 256 {
		return nil, errors.New("invalid PFCP usage emitter configuration")
	}
	return &Emitter{
		config: config, jobs: make(chan deliveryJob, config.QueueSize),
		results: make(chan deliveryResult, config.QueueSize+config.Workers),
		states:  make(map[emitterKey]*emitterState),
	}, nil
}

func (e *Emitter) Run(ctx context.Context) {
	var workers sync.WaitGroup
	for index := 0; index < e.config.Workers; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			e.worker(ctx)
		}()
	}
	e.poll(time.Now())
	ticker := time.NewTicker(e.config.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case result := <-e.results:
			e.complete(result, time.Now())
		case now := <-ticker.C:
			e.drainResults(now)
			e.poll(now)
		case <-ctx.Done():
			workersStopped := make(chan struct{})
			go func() {
				workers.Wait()
				close(workersStopped)
			}()
			// A sender can complete at the same instant shutdown is requested.
			// Continue draining while workers stop so result publication cannot
			// block and successful delivery is not left marked pending.
			for {
				select {
				case result := <-e.results:
					e.complete(result, time.Now())
				case <-workersStopped:
					e.drainResults(time.Now())
					return
				}
			}
		}
	}
}

func (e *Emitter) Stats() EmitterStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	stats := e.stats
	stats.TrackedURRs = uint64(len(e.states))
	for _, state := range e.states {
		if state.pending != nil {
			stats.PendingReports++
		}
	}
	return stats
}

func (e *Emitter) poll(now time.Time) {
	e.sampleMu.Lock()
	defer e.sampleMu.Unlock()
	measurements := e.config.Snapshot()
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, state := range e.states {
		state.observedThisPoll = false
	}
	for _, measurement := range measurements {
		if measurement.UPSEID == 0 || measurement.URRID == 0 {
			continue
		}
		key := emitterKey{upSEID: measurement.UPSEID, urrID: measurement.URRID}
		state := e.states[key]
		if state == nil {
			start := canonicalUsageTime(measurement.FirstPacket)
			if start.IsZero() {
				start = canonicalUsageTime(now)
			}
			state = &emitterState{intervalStart: start}
			e.states[key] = state
		}
		state.observedThisPoll = true
		if state.prepared {
			continue
		}
		if countersDecreased(measurement, state.baseline) && state.pending == nil {
			state.baseline = measurement
			state.intervalStart = canonicalUsageTime(now)
			e.stats.CounterResets++
			continue
		}
		if state.pending == nil {
			reported := state.quotaReported
			if state.quotaGeneration != measurement.QuotaGeneration {
				reported = 0
			}
			trigger := measurement.QuotaEvents & quotaTriggers &^ reported
			if measurement.ThresholdEvents > state.baseline.ThresholdEvents {
				trigger |= pfcp.UsageReportTriggerVolumeThreshold
			}
			if trigger != 0 {
				if cpSEID, ready := e.config.ResolveCPSEID(measurement.UPSEID); ready && cpSEID != 0 {
					report := makeIntervalReport(cpSEID, state.nextSequence, state.intervalStart, state.baseline, measurement, now)
					report.Trigger = trigger
					// An immediate query can already have collected this volume.
					if report.TotalBytes() == 0 {
						report.Trigger &^= pfcp.UsageReportTriggerVolumeThreshold
					}
					if report.Trigger != 0 {
						state.pending = &report
						state.nextSequence++
						state.baseline = measurement
						state.intervalStart = report.EndTime
						state.attempts = 0
						state.nextAttempt = time.Time{}
						e.stats.ReportsGenerated++
					}
					state.quotaGeneration, state.quotaReported = measurement.QuotaGeneration, measurement.QuotaEvents
				}
			}
		}
		e.scheduleLocked(key, state, now)
	}
	for key, state := range e.states {
		if !state.observedThisPoll && state.pending == nil && !state.prepared {
			delete(e.states, key)
			continue
		}
		if state.pending != nil {
			e.scheduleLocked(key, state, now)
		}
	}
}

func (e *Emitter) scheduleLocked(key emitterKey, state *emitterState, now time.Time) {
	if state.pending == nil || state.scheduled || state.nextAttempt.After(now) {
		return
	}
	job := deliveryJob{key: key, report: *state.pending}
	select {
	case e.jobs <- job:
		state.scheduled = true
	default:
		state.nextAttempt = now.Add(e.config.RetryBase)
		e.stats.QueueFull++
	}
}

func (e *Emitter) worker(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		select {
		case job := <-e.jobs:
			deliveryCtx, cancel := context.WithTimeout(ctx, e.config.ReportTimeout)
			err := e.config.Send(deliveryCtx, job.key.upSEID, job.report)
			cancel()
			result := deliveryResult{key: job.key, sequence: job.report.Sequence, err: err}
			// The result channel is sized for every queued and in-flight job, so
			// publishing cannot depend on the parent context remaining live. Run
			// drains these results after all workers stop during shutdown.
			e.results <- result
		case <-ctx.Done():
			return
		}
	}
}

func (e *Emitter) drainResults(now time.Time) {
	for {
		select {
		case result := <-e.results:
			e.complete(result, now)
		default:
			return
		}
	}
}

func (e *Emitter) complete(result deliveryResult, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	state := e.states[result.key]
	if state == nil || state.pending == nil || state.pending.Sequence != result.sequence {
		return
	}
	state.scheduled = false
	if result.err == nil {
		state.pending = nil
		state.attempts = 0
		state.nextAttempt = time.Time{}
		e.stats.ReportsSent++
		return
	}
	state.attempts++
	state.nextAttempt = now.Add(retryDelay(e.config.RetryBase, e.config.RetryMax, state.attempts))
	e.stats.ReportsFailed++
	e.stats.ReportsRetried++
}

func makeIntervalReport(cpSEID uint64, sequence uint32, start time.Time, baseline, current Measurement, now time.Time) Report {
	end := canonicalUsageTime(current.LastPacket)
	if current.QuotaGeneration != 0 {
		end = canonicalUsageTime(current.QuotaMeasuredAt)
	}
	if end.IsZero() {
		end = canonicalUsageTime(now)
	}
	start = canonicalUsageTime(start)
	if start.IsZero() || end.Before(start) {
		start = end
	}
	// The first matching packet may have started the time meter before the
	// first confirmed write. Include that activity in the initial interval.
	if current.QuotaGeneration != 0 && baseline.QuotaGeneration == 0 {
		if latestStart := end.Add(-current.QuotaDuration.Truncate(time.Second)); latestStart.Before(start) {
			start = latestStart
		}
	}
	first := canonicalUsageTime(current.FirstPacket)
	if first.Before(start) || first.After(end) {
		first = time.Time{}
	}
	last := canonicalUsageTime(current.LastPacket)
	if last.Before(start) || last.After(end) {
		last = time.Time{}
	}
	r := Report{
		CPSEID: cpSEID, URRID: current.URRID, Sequence: sequence,
		Trigger:         pfcp.UsageReportTriggerVolumeThreshold,
		UplinkPackets:   current.UplinkPackets - baseline.UplinkPackets,
		DownlinkPackets: current.DownlinkPackets - baseline.DownlinkPackets,
		UplinkBytes:     current.UplinkBytes - baseline.UplinkBytes,
		DownlinkBytes:   current.DownlinkBytes - baseline.DownlinkBytes,
		StartTime:       start, EndTime: end, FirstPacket: first, LastPacket: last,
	}
	if current.QuotaGeneration != 0 {
		// Quantize the cumulative clock before subtraction, so repeated short
		// reporting intervals retain their fractional seconds across the URR.
		r.HasMeasuredDuration = true
		r.MeasuredDuration = current.QuotaDuration.Truncate(time.Second) - baseline.QuotaDuration.Truncate(time.Second)
	}
	return r
}

const quotaTriggers = pfcp.UsageReportTriggerTimeQuota | pfcp.UsageReportTriggerVolumeQuota | pfcp.UsageReportTriggerTimeThreshold | pfcp.UsageReportTriggerVolumeThreshold

func countersDecreased(current, baseline Measurement) bool {
	return current.UplinkPackets < baseline.UplinkPackets || current.DownlinkPackets < baseline.DownlinkPackets ||
		current.UplinkBytes < baseline.UplinkBytes || current.DownlinkBytes < baseline.DownlinkBytes ||
		current.ThresholdEvents < baseline.ThresholdEvents || current.QuotaDuration < baseline.QuotaDuration
}

func canonicalUsageTime(value time.Time) time.Time {
	if value.IsZero() {
		return time.Time{}
	}
	return value.UTC().Truncate(time.Second)
}

func retryDelay(base, maximum time.Duration, attempts int) time.Duration {
	delay := base
	for index := 1; index < attempts && delay < maximum; index++ {
		if delay > maximum/2 {
			return maximum
		}
		delay *= 2
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

// Immediate is a set of usage reports prepared for a PFCP response: the
// Session Modification Response to a Query URR (trigger IMMER, TS 29.244
// clause 7.5.5.2) or the Session Deletion Response (TERMR, clause 7.5.7.2).
// The URRs stay frozen until Commit or Abort, so the reports keep the
// sequence the control plane's ledger checks.
type Immediate struct {
	emitter *Emitter
	upSEID  uint64
	keys    []emitterKey
	next    []emitterState
	Reports []Report
}

// Prepare measures the given URRs of one session (every URR of it when urrIDs
// is empty) and builds one report each with the usage since the URR's last
// report, zero usage included. A report still awaiting asynchronous delivery
// comes first: the response carries it too, and its later Session Report
// Request is a duplicate the ledger ignores. A URR already prepared by
// another transaction makes Prepare fail.
func (e *Emitter) Prepare(cpSEID, upSEID uint64, urrIDs []uint32, trigger uint32, now time.Time) (*Immediate, error) {
	if e == nil {
		return &Immediate{}, nil
	}
	if cpSEID == 0 || upSEID == 0 {
		return nil, errors.New("PFCP usage report requires CP-SEID and UP-SEID")
	}
	e.sampleMu.Lock()
	defer e.sampleMu.Unlock()
	var measurements []Measurement
	if e.config.SessionSnapshot != nil {
		measurements = e.config.SessionSnapshot(upSEID)
	} else {
		for _, measurement := range e.config.Snapshot() {
			if measurement.UPSEID == upSEID {
				measurements = append(measurements, measurement)
			}
		}
	}
	all := len(urrIDs) == 0
	wanted, missing := make(map[uint32]bool, len(urrIDs)), make(map[uint32]bool, len(urrIDs))
	for _, id := range urrIDs {
		wanted[id], missing[id] = true, true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := &Immediate{emitter: e, upSEID: upSEID}
	for _, measurement := range measurements {
		if measurement.URRID == 0 || !all && !wanted[measurement.URRID] {
			continue
		}
		delete(missing, measurement.URRID)
		key := emitterKey{upSEID: upSEID, urrID: measurement.URRID}
		current := e.states[key]
		if current == nil {
			start := canonicalUsageTime(measurement.FirstPacket)
			if start.IsZero() {
				start = canonicalUsageTime(now)
			}
			current = &emitterState{intervalStart: start}
		}
		if current.prepared {
			for _, prepared := range out.keys {
				e.states[prepared].prepared = false
			}
			return nil, errors.New("PFCP usage report already being prepared for this URR")
		}
		next := *current
		if next.pending != nil {
			pending := *next.pending
			pending.CPSEID = cpSEID
			out.Reports = append(out.Reports, pending)
			next.pending = nil
		}
		baseline := next.baseline
		if countersDecreased(measurement, baseline) {
			baseline = Measurement{UPSEID: measurement.UPSEID, URRID: measurement.URRID}
		}
		report := makeIntervalReport(cpSEID, next.nextSequence, next.intervalStart, baseline, measurement, now)
		report.Trigger = trigger
		// The interval ends with the query or deletion, not the last packet.
		if end := canonicalUsageTime(now); end.After(report.EndTime) {
			report.EndTime = end
		}
		out.Reports = append(out.Reports, report)
		next.nextSequence++
		next.baseline = measurement
		next.intervalStart = report.EndTime
		next.attempts, next.nextAttempt, next.scheduled = 0, time.Time{}, false
		current.prepared = true
		e.states[key] = current
		out.keys = append(out.keys, key)
		out.next = append(out.next, next)
	}
	if len(missing) != 0 {
		for _, key := range out.keys {
			e.states[key].prepared = false
		}
		return nil, errors.New("PFCP usage report requested for an unmeasured URR")
	}
	return out, nil
}

// Commit records that the reports reached the control plane in the PFCP
// response. A deleted session's URRs are forgotten.
func (i *Immediate) Commit(deleted bool) {
	if i == nil || i.emitter == nil {
		return
	}
	e := i.emitter
	e.sampleMu.Lock()
	defer e.sampleMu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	for index, key := range i.keys {
		if deleted {
			delete(e.states, key)
			continue
		}
		next := i.next[index]
		next.prepared = false
		e.states[key] = &next
	}
	if deleted {
		for key := range e.states {
			if key.upSEID == i.upSEID {
				delete(e.states, key)
			}
		}
	}
	e.immediate += uint64(len(i.Reports))
}

// Abort releases the URRs unchanged after a rejected PFCP transaction.
func (i *Immediate) Abort() {
	if i == nil || i.emitter == nil {
		return
	}
	i.emitter.mu.Lock()
	defer i.emitter.mu.Unlock()
	for _, key := range i.keys {
		if state := i.emitter.states[key]; state != nil {
			state.prepared = false
		}
	}
}

// ImmediateReports counts the reports returned in PFCP responses.
func (e *Emitter) ImmediateReports() uint64 {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.immediate
}
