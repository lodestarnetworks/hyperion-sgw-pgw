package dataplane

import (
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
)

// Queues are shared by every GTP receive worker in one direction. Admission
// reserves peak rates for authenticated QCI 1 QERs. QCI 5 has a separate,
// bounded service allowance. Ordinary data can use all otherwise idle capacity.
const (
	voiceClass = iota
	signalClass
	bulkClass
	classCount
)

type classScheduler struct{ uplink, downlink *directionScheduler }

// A queued frame owns its bytes until the writer returns. Lane queues share the
// configured per-class packet and byte limits across the entire direction.
type scheduledFrame struct {
	data   [2048]byte
	output packetOutput
	next   *scheduledFrame
}
type laneQueue struct{ head, tail *scheduledFrame }
type transmitLane struct {
	queues  [classCount]laneQueue
	packets int
	wake    chan struct{}
	sent    atomic.Uint64
	writing bool
}
type queueTotals struct {
	limits                    config.SGWUQueueLimits
	size, bytes               int
	dequeued, overflow, stale uint64
}
type directionScheduler struct {
	mu                          sync.Mutex
	queues                      [classCount]queueTotals
	lanes                       []transmitLane
	laneShift                   int
	capacity, voice, signalling uint64
	idle                        bool
	next, nextVoice, nextSignal time.Time
	frames                      sync.Pool
}

func newDirectionScheduler(d config.SGWUSchedulerDirection, maxPackets, maxBytes, workers int) *directionScheduler {
	s := &directionScheduler{idle: true, capacity: d.CapacityBPS, voice: d.VoiceBudgetBPS, signalling: d.SignallingBPS,
		lanes: make([]transmitLane, workers), laneShift: 32 - bits.TrailingZeros32(uint32(workers))}
	for i := range s.queues {
		s.queues[i].limits = config.SGWUQueueLimits{Packets: maxPackets, Bytes: maxBytes}
	}
	if d.BulkQueue != nil {
		s.queues[bulkClass].limits = *d.BulkQueue
	}
	s.frames.New = func() any { return new(scheduledFrame) }
	for i := range s.lanes {
		s.lanes[i].wake = make(chan struct{}, 1)
	}
	return s
}

func packetClass(qci uint8) int {
	switch qci {
	case 1:
		return voiceClass
	case 5:
		return signalClass
	default:
		return bulkClass
	}
}

// Match the SO_REUSEPORT tunnel hash, including packets released from an idle
// bearer's buffer outside the normal receive loop. There is one writer per lane.
func (s *directionScheduler) laneFor(p packetOutput) int {
	return int((p.matched.PDR.LocalFTEID.TEID * uint32(2654435761)) >> s.laneShift)
}

func (s *directionScheduler) enqueueBatch(packets []packetOutput) int {
	if len(packets) == 0 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enqueueLocked(packets)
}

func (s *directionScheduler) enqueueLocked(packets []packetOutput) int {
	drops := 0
	for _, p := range packets {
		class := packetClass(p.matched.QER.QCI)
		total := &s.queues[class]
		if total.size == total.limits.Packets || len(p.wire) > total.limits.Bytes-total.bytes {
			total.overflow++
			drops++
			continue
		}
		frame := s.frames.Get().(*scheduledFrame)
		if len(p.wire) <= len(frame.data) {
			copy(frame.data[:], p.wire)
			p.wire = frame.data[:len(p.wire)]
		} else {
			p.wire = append([]byte(nil), p.wire...)
		}
		p.frame = frame
		frame.output = p
		lane := &s.lanes[s.laneFor(p)]
		q := &lane.queues[class]
		if q.tail != nil {
			q.tail.next = frame
		} else {
			q.head = frame
		}
		q.tail = frame
		lane.packets++
		total.size++
		total.bytes += len(p.wire)
		if q.head == frame {
			select {
			case lane.wake <- struct{}{}:
			default:
			}
		}
	}
	return drops
}

func (s *directionScheduler) release(p *scheduledFrame) {
	p.output = packetOutput{}
	s.frames.Put(p)
}

func (q *laneQueue) pop() packetOutput {
	frame := q.head
	q.head = frame.next
	if q.head == nil {
		q.tail = nil
	}
	frame.next = nil
	return frame.output
}

func serviceTime(bytes int, rate uint64) time.Duration {
	return time.Duration((uint64(bytes)*8*uint64(time.Second) + rate - 1) / rate)
}

func advance(virtual, now time.Time, bytes int, rate uint64) time.Time {
	if virtual.IsZero() {
		virtual = now
	} else if earliest := now.Add(-time.Millisecond); virtual.Before(earliest) {
		virtual = earliest
	}
	return virtual.Add(serviceTime(bytes, rate))
}

// Batch up to 100 microseconds ahead. While continuously backlogged preserve
// at most a millisecond of pacing credit to recover from OS timer granularity.
// Discard idle credit so newly arriving traffic cannot bank a large burst.
const schedulerQuantum = 100 * time.Microsecond

func (s *directionScheduler) dequeue(worker int, now time.Time, out *outputBatch) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	lane := &s.lanes[worker]
	if lane.writing {
		return 0
	}
	defer func() {
		if len(out.records) > 0 {
			lane.writing = true
		}
	}()
	for len(out.records) < cap(out.records) {
		if lane.packets == 0 {
			if s.queues[0].size+s.queues[1].size+s.queues[2].size == 0 {
				s.idle = true
			}
			return 0
		}
		if s.idle {
			if s.next.Before(now) {
				s.next = now
			}
			s.idle = false
		}
		deadline := now.Add(schedulerQuantum)
		if s.next.After(deadline) {
			return s.next.Sub(deadline)
		}
		class := bulkClass
		switch {
		case s.queues[voiceClass].size > 0 && !s.nextVoice.After(deadline):
			class = voiceClass
		case s.queues[signalClass].size > 0 && !s.nextSignal.After(deadline):
			class = signalClass
		case lane.queues[bulkClass].head == nil:
			next := s.nextSignal
			if lane.queues[signalClass].head == nil || (lane.queues[voiceClass].head != nil && s.nextVoice.Before(next)) {
				next = s.nextVoice
			}
			return next.Sub(deadline)
		}
		q := &lane.queues[class]
		if q.head == nil {
			// The eligible priority packet belongs to another transmitter.
			// Keep its capacity available until that worker dequeues it.
			return schedulerQuantum
		}
		p := q.pop()
		total := &s.queues[class]
		total.size--
		total.bytes -= len(p.wire)
		lane.packets--
		if !p.matched.Active() {
			total.stale++
			s.release(p.frame)
			continue
		}
		if class == voiceClass {
			s.nextVoice = advance(s.nextVoice, now, p.payloadBytes, s.voice)
		}
		if class == signalClass {
			s.nextSignal = advance(s.nextSignal, now, p.payloadBytes, s.signalling)
		}
		s.next = advance(s.next, now, p.payloadBytes, s.capacity)
		if out.append(p) {
			total.dequeued++
		}
	}
	return 0
}

// offerFromReader avoids a packet copy and a goroutine hand-off for eligible
// bulk on an idle lane. Reservation, ownership and enqueueing the remainder
// are one transaction. This also fences a competing BAR flush or previous
// scheduled write until the kernel consumes all borrowed receive buffers.
func (s *directionScheduler) offerFromReader(worker int, packets []packetOutput, now time.Time, out *outputBatch) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	lane := &s.lanes[worker]
	if lane.writing || lane.packets != 0 || s.queues[voiceClass].size != 0 || s.queues[signalClass].size != 0 {
		return s.enqueueLocked(packets)
	}
	for i := range packets {
		p := &packets[i]
		if packetClass(p.matched.QER.QCI) != bulkClass || s.laneFor(*p) != worker {
			return s.enqueueLocked(packets)
		}
	}
	if s.idle && s.next.Before(now) {
		s.next = now
	}
	deadline := now.Add(schedulerQuantum)
	processed := 0
	for _, p := range packets {
		if s.next.After(deadline) {
			break
		}
		if !p.matched.Active() {
			s.queues[bulkClass].stale++
		} else {
			if !out.append(p) {
				break
			}
			s.next = advance(s.next, now, p.payloadBytes, s.capacity)
			s.queues[bulkClass].dequeued++
		}
		processed++
	}
	if len(out.records) > 0 {
		lane.writing = true
	}
	return s.enqueueLocked(packets[processed:])
}

func (s *directionScheduler) writeComplete(worker, sent int) {
	lane := &s.lanes[worker]
	lane.sent.Add(uint64(sent))
	s.mu.Lock()
	lane.writing = false
	if lane.packets != 0 {
		select {
		case lane.wake <- struct{}{}:
		default:
		}
	}
	s.mu.Unlock()
}

func (f *Forwarder) scheduleFromReader(s *directionScheduler, worker int, writer *udpstats.Reader, side rules.DestinationInterface, packets []packetOutput, out *outputBatch) {
	out.reset()
	drops := s.offerFromReader(worker, packets, time.Now(), out)
	if drops != 0 {
		f.metrics.queueFullDrops.Add(uint64(drops))
		f.metrics.droppedPackets.Add(uint64(drops))
	}
	if len(out.records) != 0 {
		sent := f.writeOutputBatch(writer, out, side)
		s.writeComplete(worker, sent)
	}
}

func (f *Forwarder) queueOutputs(s *directionScheduler, packets []packetOutput) {
	if drops := s.enqueueBatch(packets); drops > 0 {
		f.metrics.queueFullDrops.Add(uint64(drops))
		f.metrics.droppedPackets.Add(uint64(drops))
	}
}

func (f *Forwarder) sendScheduled(s *directionScheduler, worker int, writer *udpstats.Reader, side rules.DestinationInterface) error {
	wire, err := udpstats.NewSendBatch(f.packetBatchSize)
	if err != nil {
		return err
	}
	out := outputBatch{wire: wire, records: make([]packetOutput, 0, f.packetBatchSize)}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		select {
		case <-f.closed:
			return nil
		default:
		}
		out.reset()
		delay := s.dequeue(worker, time.Now(), &out)
		if len(out.records) > 0 {
			sent := f.writeOutputBatch(writer, &out, side)
			s.writeComplete(worker, sent)
			for i := range out.records {
				s.release(out.records[i].frame)
				out.records[i] = packetOutput{}
			}
			continue
		}
		if delay > 0 {
			timer.Reset(delay)
			select {
			case <-f.closed:
				return nil
			case <-timer.C:
			case <-s.lanes[worker].wake:
				timer.Stop()
			}
		} else {
			select {
			case <-f.closed:
				return nil
			case <-s.lanes[worker].wake:
			}
		}
	}
}

func (s *directionScheduler) snapshot(direction string, budget, used uint64) telemetry.SchedulerDirection {
	s.mu.Lock()
	defer s.mu.Unlock()
	result := telemetry.SchedulerDirection{Direction: direction, CapacityBPS: s.capacity, VoiceBudgetBPS: budget, VoiceReservedBPS: used, SignallingBPS: s.signalling}
	result.TransmitWorkerPackets = make([]uint64, len(s.lanes))
	for i := range s.lanes {
		result.TransmitWorkerPackets[i] = s.lanes[i].sent.Load()
	}
	for i, class := range [classCount]string{"voice", "signalling", "bulk"} {
		q := &s.queues[i]
		result.Classes[i] = telemetry.SchedulerClass{Class: class, QueuedPackets: q.size, QueuedBytes: q.bytes, DequeuedPackets: q.dequeued, OverflowPackets: q.overflow, StalePackets: q.stale}
	}
	return result
}
func (f *Forwarder) schedulerStats() []telemetry.SchedulerDirection {
	if f.scheduling == nil {
		return nil
	}
	limit, used := f.rules.VoiceReservations()
	return []telemetry.SchedulerDirection{f.scheduling.uplink.snapshot("uplink", limit[0], used[0]), f.scheduling.downlink.snapshot("downlink", limit[1], used[1])}
}
