// Package pfcpserver implements the SGW-U side of the 3GPP Sxa interface.
package pfcpserver

import (
	"container/heap"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstartup"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/reporting"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type Config struct {
	Listen                  netip.AddrPort
	Advertise               netip.Addr
	AccessUserIP            netip.Addr
	CoreUserIP              netip.Addr
	AllowedCoreDestinations []netip.Addr
	AllowedCP               []netip.Addr
	StartedAt               time.Time
	ReportQueueSize         int
	ReportSuppression       time.Duration
	ReportTimeout           time.Duration
	AssociationTimeout      time.Duration
	GraceWindow             time.Duration
	EnterpriseID            uint16
	Transport               pfcptransport.Config
	// LoadControl reports this SGW-U's load, and overload near its session
	// capacity, to each SGW-C that announced LOAD or OVRL (load_control.go).
	LoadControl bool
}

type Association = pfcpassociation.Record

type Counters struct {
	ErrorReportsSent, ErrorReportsFailed uint64
	AssociationsEstablished              uint64
	SessionsEstablished                  uint64
	SessionsModified                     uint64
	SessionsDeleted                      uint64
	RejectedRequests                     uint64
	DownlinkReportsQueued                uint64
	DownlinkReportsSent                  uint64
	DownlinkReportDatagrams              uint64
	DownlinkReportsFailed                uint64
	DownlinkReportsSuppressed            uint64
	DownlinkReportsDropped               uint64
	PeerRestarts                         uint64
	GraceEntries                         uint64
	GraceExpirations                     uint64
	Reconciliations                      uint64
	StaleSessionsPurged                  uint64
	UsageReportsGenerated                uint64
	UsageReportsSent                     uint64
	UsageReportsRetried                  uint64
	UsageReportsFailed                   uint64
	UsageReportsPending                  uint64
	UsageReportQueueFull                 uint64
	UsageCounterResets                   uint64
	UsageTrackedURRs                     uint64
	// UsageReportsImmediate counts reports carried in Session Modification
	// (Query URR) and Session Deletion Responses; UsageImmediateFailures
	// those that could not be measured or encoded.
	UsageReportsImmediate, UsageImmediateFailures uint64
}

type downlinkReport struct {
	reporting.Buffered
	index     int
	NotBefore time.Time
	Sequence  uint64
}

type reportSuppression struct {
	delay time.Duration
	until time.Time
	first time.Time
}

type reportKey struct {
	UPSEID uint64
	PDRID  uint16
}

type reportHeap []*downlinkReport

func (h reportHeap) Len() int { return len(h) }
func (h reportHeap) Less(i, j int) bool {
	if !h[i].NotBefore.Equal(h[j].NotBefore) {
		return h[i].NotBefore.Before(h[j].NotBefore)
	}
	iIMS, jIMS := h[i].QCI == 5, h[j].QCI == 5
	if iIMS != jIMS {
		return iIMS
	}
	if h[i].ARP != h[j].ARP {
		if h[i].ARP == 0 {
			return false
		}
		if h[j].ARP == 0 {
			return true
		}
		return h[i].ARP < h[j].ARP
	}
	return h[i].Sequence < h[j].Sequence
}
func (h reportHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}
func (h *reportHeap) Push(value any) {
	report := value.(*downlinkReport)
	report.index = len(*h)
	*h = append(*h, report)
}
func (h *reportHeap) Pop() any {
	old := *h
	last := len(old) - 1
	value := old[last]
	old[last] = nil
	value.index = -1
	*h = old[:last]
	return value
}

type SessionObserver interface {
	SessionChanged(upSEID uint64)
	SessionDeleted(upSEID uint64)
}

// Only the packet owner can attest its buffer budget and the identity of a
// retained first packet. Both are needed before advertising delayed reports.
type delayBuffer interface {
	MinimumBufferHold() time.Duration
	FirstBufferedPacket(uint64, uint16) time.Time
	WithFirstBufferedPacket(uint64, uint16, time.Time, func())
	ReofferBufferedReports(map[uint64]struct{}, bool)
}

// deferredBuffer uses existing bearer queues. The callback executes with no
// packet-buffer lock and performs local admission only.
type deferredBuffer interface {
	delayBuffer
	RememberDeferredReport(reporting.Buffered) bool
	ForgetDeferredReport(reporting.Buffered)
	RetryDeferredReport(func(reporting.Buffered) bool) bool
}

// EndMarkerSender is an optional SessionObserver extension. When a committed
// Update FAR with SNDEM moves a forwarding tunnel, the observer ends the old
// path with a GTP-U End Marker (TS 29.244 clause 5.2.2.3, TS 29.281 clause
// 7.3.2). Observers without it keep the previous behaviour.
type EndMarkerSender interface {
	SendEndMarker(upSEID uint64, farID uint32, old rules.FTEID)
}

type endMarker struct {
	farID uint32
	old   rules.FTEID
}

type Server struct {
	load              loadReporter
	minimumBufferHold atomic.Int64
	mayHaveDeferred   bool // protected by mu
	// Association changes and sweeps run exclusively with respect to session
	// requests, so a successful replay cannot race the final stale-rule purge.
	recoveryMu sync.RWMutex
	config     Config
	endpoint   *pfcptransport.Endpoint
	store      *rules.Store

	mu                                   sync.RWMutex
	associations                         *pfcpassociation.Manager
	sessionOwner                         map[uint64]netip.AddrPort
	reconcilePending                     map[netip.Addr]map[uint64]struct{}
	reportNotBefore                      map[reportKey]reportSuppression
	scheduled                            reportHeap
	waiting                              map[reportKey]*downlinkReport
	wakeReports                          chan struct{}
	errorReportsSent, errorReportsFailed atomic.Uint64
	errorReports                         chan accessErrorReport
	readyReports                         chan downlinkReport
	observer                             SessionObserver
	usageEmitter                         *usagereport.Emitter
	// immediateUsageFailures counts Query URR and deletion reports that
	// could not be measured or encoded.
	immediateUsageFailures atomic.Uint64

	associationsEstablished   atomic.Uint64
	sessionsEstablished       atomic.Uint64
	sessionsModified          atomic.Uint64
	sessionsDeleted           atomic.Uint64
	rejectedRequests          atomic.Uint64
	downlinkReportsQueued     atomic.Uint64
	downlinkReportsSent       atomic.Uint64
	downlinkReportDatagrams   atomic.Uint64
	downlinkReportsFailed     atomic.Uint64
	downlinkReportsSuppressed atomic.Uint64
	downlinkReportsDropped    atomic.Uint64
	reportSequence            atomic.Uint64
	pendingReports            atomic.Int64
	peerRestarts              atomic.Uint64
	graceEntries              atomic.Uint64
	graceExpirations          atomic.Uint64
	reconciliations           atomic.Uint64
	staleSessionsPurged       atomic.Uint64
}

var prepareProcedureCode = controlstartup.Procedures(
	(*Server).handle,
	(*Server).sessionEstablishment,
	(*Server).sessionDeletion,
)

func New(config Config, store *rules.Store) (*Server, error) {
	prepareProcedureCode()
	if store == nil {
		return nil, errors.New("sgwu PFCP: nil rule store")
	}
	if !pfcp.SameEndpointFamily(config.Listen.Addr(), config.Advertise) || !pfcp.EndpointAddress(config.AccessUserIP) || !pfcp.EndpointAddress(config.CoreUserIP) {
		return nil, errors.New("sgwu PFCP: listen and advertise must share a PFCP address family and user-plane addresses must be unicast")
	}
	if len(config.AllowedCP) == 0 {
		return nil, errors.New("sgwu PFCP: at least one allowed SGW-C address is required")
	}
	if config.EnterpriseID == 10415 {
		return nil, errors.New("sgwu PFCP: enterprise ID 10415 is reserved for 3GPP")
	}
	for index, addr := range config.AllowedCP {
		if !pfcp.SameEndpointFamily(config.Advertise, addr) {
			return nil, fmt.Errorf("sgwu PFCP: invalid allowed SGW-C address at index %d", index)
		}
		config.AllowedCP[index] = addr.Unmap()
	}
	config.AllowedCoreDestinations = slices.Clone(config.AllowedCoreDestinations)
	for _, ip := range config.AllowedCoreDestinations {
		if !pfcp.SameEndpointFamily(config.CoreUserIP, ip) {
			return nil, errors.New("sgwu PFCP: core destination must match the core GTP-U socket family")
		}
	}
	config.Advertise = config.Advertise.Unmap()
	config.AccessUserIP = config.AccessUserIP.Unmap()
	config.CoreUserIP = config.CoreUserIP.Unmap()
	if config.StartedAt.IsZero() {
		config.StartedAt = time.Now().UTC()
	}
	if config.ReportQueueSize < 0 || config.ReportSuppression < 0 || config.ReportTimeout < 0 {
		return nil, errors.New("sgwu PFCP: invalid downlink report configuration")
	}
	if config.ReportQueueSize == 0 {
		config.ReportQueueSize = 1024
	}
	if config.ReportSuppression == 0 {
		config.ReportSuppression = time.Second
	}
	if config.ReportTimeout == 0 {
		config.ReportTimeout = 5 * time.Second
	}
	associations, err := pfcpassociation.New(pfcpassociation.Config{
		Timeout: config.AssociationTimeout, GraceWindow: config.GraceWindow,
	})
	if err != nil {
		return nil, err
	}
	server := &Server{
		config:           config,
		store:            store,
		associations:     associations,
		sessionOwner:     make(map[uint64]netip.AddrPort),
		reconcilePending: make(map[netip.Addr]map[uint64]struct{}),
		reportNotBefore:  make(map[reportKey]reportSuppression),
		errorReports:     make(chan accessErrorReport, config.ReportQueueSize),
		waiting:          make(map[reportKey]*downlinkReport),
		wakeReports:      make(chan struct{}, 1),
		readyReports:     make(chan downlinkReport, config.ReportQueueSize),
	}
	endpoint, err := pfcptransport.Listen(config.Listen, server.handle, config.Transport)
	if err != nil {
		return nil, err
	}
	server.endpoint = endpoint
	return server, nil
}

func (s *Server) Serve(ctx context.Context) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.reportLoop(child)
	for worker := 0; worker < 4; worker++ {
		go s.reportWorker(child)
	}
	go s.associationLoop(child)
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter != nil {
		go emitter.Run(child)
	}
	return s.endpoint.Serve(child)
}

func (s *Server) Close() error {
	return s.endpoint.Close()
}

func (s *Server) LocalAddr() netip.AddrPort {
	return s.endpoint.LocalAddr()
}

// SetSessionObserver wires post-commit packet-path actions. It must be called
// before Serve starts.
func (s *Server) SetSessionObserver(observer SessionObserver) {
	s.mu.Lock()
	s.observer = observer
	hold := time.Duration(0)
	if buffer, ok := observer.(delayBuffer); ok {
		hold = buffer.MinimumBufferHold()
	}
	s.minimumBufferHold.Store(int64(hold))
	s.mu.Unlock()
}

func (s *Server) notifyChanged(upSEID uint64) {
	s.mu.RLock()
	observer := s.observer
	s.mu.RUnlock()
	if observer != nil {
		observer.SessionChanged(upSEID)
	}
}

func (s *Server) sendEndMarkers(upSEID uint64, markers []endMarker) {
	if len(markers) == 0 {
		return
	}
	s.mu.RLock()
	sender, ok := s.observer.(EndMarkerSender)
	s.mu.RUnlock()
	if !ok {
		return
	}
	for _, marker := range markers {
		sender.SendEndMarker(upSEID, marker.farID, marker.old)
	}
}

func (s *Server) notifyDeleted(upSEID uint64) {
	s.mu.RLock()
	observer := s.observer
	s.mu.RUnlock()
	if observer != nil {
		observer.SessionDeleted(upSEID)
	}
}

func (s *Server) TransportCounters() pfcptransport.Counters {
	return s.endpoint.Counters()
}

func (s *Server) Associations() []Association {
	return s.associations.Snapshot()
}

func (s *Server) AssociationState(peer netip.Addr) pfcpassociation.State {
	return s.associations.State(peer)
}

func (s *Server) GraceRemaining(peer netip.Addr) time.Duration {
	return s.associations.GraceRemaining(peer)
}

func (s *Server) Counters() Counters {
	usage := usagereport.EmitterStats{}
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter != nil {
		usage = emitter.Stats()
	}
	return Counters{
		AssociationsEstablished: s.associationsEstablished.Load(),
		SessionsEstablished:     s.sessionsEstablished.Load(),
		SessionsModified:        s.sessionsModified.Load(),
		SessionsDeleted:         s.sessionsDeleted.Load(),
		RejectedRequests:        s.rejectedRequests.Load(),
		DownlinkReportsQueued:   s.downlinkReportsQueued.Load(),
		DownlinkReportsSent:     s.downlinkReportsSent.Load(),
		DownlinkReportDatagrams: s.downlinkReportDatagrams.Load(),
		ErrorReportsSent:        s.errorReportsSent.Load(), ErrorReportsFailed: s.errorReportsFailed.Load(),
		DownlinkReportsFailed:     s.downlinkReportsFailed.Load(),
		DownlinkReportsSuppressed: s.downlinkReportsSuppressed.Load(),
		DownlinkReportsDropped:    s.downlinkReportsDropped.Load(),
		PeerRestarts:              s.peerRestarts.Load(),
		GraceEntries:              s.graceEntries.Load(),
		GraceExpirations:          s.graceExpirations.Load(),
		Reconciliations:           s.reconciliations.Load(),
		StaleSessionsPurged:       s.staleSessionsPurged.Load(),
		UsageReportsGenerated:     usage.ReportsGenerated,
		UsageReportsSent:          usage.ReportsSent,
		UsageReportsRetried:       usage.ReportsRetried,
		UsageReportsFailed:        usage.ReportsFailed,
		UsageReportsPending:       usage.PendingReports,
		UsageReportQueueFull:      usage.QueueFull,
		UsageCounterResets:        usage.CounterResets,
		UsageTrackedURRs:          usage.TrackedURRs,
		UsageReportsImmediate:     emitter.ImmediateReports(),
		UsageImmediateFailures:    s.immediateUsageFailures.Load(),
	}
}

// SetUsageSource enables telemetry-only PFCP Usage Reports. It must be called
// before Serve so the emitter has one stable dataplane snapshot source.
func (s *Server) SetUsageSource(snapshot func() []usagereport.Measurement) error {
	return s.SetUsageSources(snapshot, nil)
}

// SetUsageSources also takes a per-session measurement, used for the
// immediate reports of a Query URR and the Session Deletion Response; without
// it those filter a full snapshot.
func (s *Server) SetUsageSources(snapshot func() []usagereport.Measurement, session func(uint64) []usagereport.Measurement) error {
	emitter, err := usagereport.NewEmitter(usagereport.EmitterConfig{
		Snapshot: snapshot, SessionSnapshot: session, ReportTimeout: s.config.ReportTimeout,
		QueueSize:     s.config.ReportQueueSize,
		ResolveCPSEID: s.resolveUsageCPSEID, Send: s.sendUsageReport,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usageEmitter != nil {
		return errors.New("sgwu PFCP: usage source is already configured")
	}
	s.usageEmitter = emitter
	return nil
}

func (s *Server) resolveUsageCPSEID(upSEID uint64) (uint64, bool) {
	current, ok := s.store.FindByUPSEID(upSEID)
	if !ok {
		return 0, false
	}
	s.mu.RLock()
	owner, owned := s.sessionOwner[upSEID]
	s.mu.RUnlock()
	if !owned || s.associations.State(owner.Addr()) != pfcpassociation.StateAssociated {
		return 0, false
	}
	return current.CPSEID, true
}

func (s *Server) sendUsageReport(ctx context.Context, upSEID uint64, report usagereport.Report) error {
	current, ok := s.store.FindByUPSEID(upSEID)
	if !ok || current.CPSEID != report.CPSEID {
		return errors.New("sgwu PFCP: usage report session no longer exists")
	}
	s.mu.RLock()
	owner, owned := s.sessionOwner[upSEID]
	s.mu.RUnlock()
	if !owned || s.associations.State(owner.Addr()) != pfcpassociation.StateAssociated {
		return errors.New("sgwu PFCP: usage report association is unavailable")
	}
	reportType, _ := pfcp.NewReportTypeIE(pfcp.ReportUsage)
	usage, err := usagereport.Encode(report)
	if err != nil {
		return err
	}
	response, err := s.endpoint.Do(ctx, owner, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportRequest, SEID: current.CPSEID},
		IEs:    []pfcp.IE{reportType, usage},
	})
	if err != nil {
		return err
	}
	if !response.Header.HasSEID || response.Header.SEID != current.UPSEID {
		return errors.New("sgwu PFCP: usage report response has the wrong UP-SEID")
	}
	causeIE, ok := response.Find(pfcp.IECause)
	if !ok {
		return pfcp.ErrMissingIE
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return err
	}
	if cause != pfcp.CauseRequestAccepted {
		return fmt.Errorf("sgwu PFCP: usage report rejected with cause %d", cause)
	}
	return nil
}

// QueueDownlinkReport never waits for the peer or for queue capacity. A
// retained first packet owns one timer per PDR. Changing the BAR updates the
// same scheduled entry, including when the bounded queue is full.
func (s *Server) QueueDownlinkReport(upSEID uint64, pdrID uint16, qci, arp uint8, delay time.Duration, first time.Time) bool {
	if upSEID == 0 || pdrID == 0 || (delay > 0 && first.IsZero()) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.admitDeferredLocked()
	return s.queueReportLocked(reporting.Buffered{UPSEID: upSEID, PDRID: pdrID, QCI: qci, ARP: arp, First: first, Delay: delay})
}

// Caller holds mu. A deferred offer keeps the peer incarnation, buffering rule
// and original packet deadline. Both ordinary and deferred jobs share the cap.
func (s *Server) queueReportLocked(input reporting.Buffered) bool {
	upSEID, pdrID, first, delay := input.UPSEID, input.PDRID, input.First, input.Delay
	now := time.Now()
	key := reportKey{UPSEID: upSEID, PDRID: pdrID}
	owner, owned := s.sessionOwner[upSEID]
	if !owned {
		return false
	}
	buffer, _ := s.observer.(delayBuffer)
	previous := s.waiting[key]
	if input.BufferEpoch != 0 {
		if s.store.BufferingEpoch(upSEID, pdrID, delay) != input.BufferEpoch || owner != input.Owner || !s.associations.ActiveRecoveryTime(owner.Addr()).Equal(input.Recovery) {
			return false
		}
	}
	window := s.reportNotBefore[key]
	// An immediate overflow notification has no retained head. Preserve its
	// bearer-wide suppression, but distinguish two known buffered packets.
	sameHead := window.first.Equal(first) || (delay == 0 && (first.IsZero() || window.first.IsZero()))
	if window.delay == delay && window.until.After(now) && sameHead {
		s.downlinkReportsSuppressed.Add(1)
		return false
	}
	// A direct callback can arrive after DROBU, expiry or a replacement,
	// even with zero BAR delay. Only the current head can take a queue slot.
	if !first.IsZero() || input.BufferEpoch != 0 || delay != 0 || (previous != nil && previous.Delay != 0) {
		if !s.reportCurrent(upSEID, pdrID, delay, first, buffer) {
			return false
		}
	}
	deferred, _ := buffer.(deferredBuffer)
	if previous == nil && s.pendingReports.Load() >= int64(s.config.ReportQueueSize) {
		s.downlinkReportsDropped.Add(1) // first refused admission, even if retried later
		if deferred != nil && !first.IsZero() {
			input.BufferEpoch = s.store.BufferingEpoch(upSEID, pdrID, delay)
			input.Owner = owner
			input.Recovery = s.associations.ActiveRecoveryTime(owner.Addr())
			if input.BufferEpoch != 0 && !input.Recovery.IsZero() && deferred.RememberDeferredReport(input) {
				s.mayHaveDeferred = true
			}
		}
		return false
	}
	due := now
	if delay > 0 && first.Add(delay).After(now) {
		due = first.Add(delay)
	}
	input.Owner = owner
	if delay > 0 && input.BufferEpoch == 0 {
		input.Recovery = s.associations.ActiveRecoveryTime(owner.Addr())
	}
	if s.mayHaveDeferred && deferred != nil && input.BufferEpoch == 0 {
		// Attribute a direct admission to an older marker only for its original
		// owner and rule. Keep the ordinary wire guard and report unchanged.
		admitted := input
		admitted.BufferEpoch = s.store.BufferingEpoch(upSEID, pdrID, delay)
		admitted.Recovery = s.associations.ActiveRecoveryTime(owner.Addr())
		deferred.ForgetDeferredReport(admitted)
	}
	report := downlinkReport{Buffered: input, NotBefore: due, Sequence: s.reportSequence.Add(1)}
	if previous != nil {
		report.index = previous.index
		*previous = report
		heap.Fix(&s.scheduled, previous.index)
	} else {
		s.pendingReports.Add(1)
		s.waiting[key] = &report
		heap.Push(&s.scheduled, &report)
	}
	s.reportNotBefore[key] = reportSuppression{delay: delay, first: first, until: due.Add(s.config.ReportSuppression)}
	s.wakeScheduler()
	s.downlinkReportsQueued.Add(1)
	return true
}

// Bound each pass so expiring or superseded heads cannot monopolize the
// scheduler. A released admission slot gives the retained FIFO first turn.
func (s *Server) admitDeferredLocked() {
	if !s.mayHaveDeferred {
		return
	}
	buffer, ok := s.observer.(deferredBuffer)
	if !ok {
		s.mayHaveDeferred = false
		return
	}
	for attempts := 0; attempts < 16; attempts++ {
		if s.pendingReports.Load() >= int64(s.config.ReportQueueSize) {
			return
		}
		if !buffer.RetryDeferredReport(s.queueReportLocked) {
			s.mayHaveDeferred = false
			return
		}
	}
	s.wakeScheduler()
}

func (s *Server) wakeScheduler() {
	select {
	case s.wakeReports <- struct{}{}:
	default:
	}
}

// Changes to an earlier deadline wake this single scheduler. No timer or
// worker is allocated per bearer. Queued and in-flight jobs share one cap.
func (s *Server) reportLoop(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		var wake <-chan time.Time
		s.mu.Lock()
		s.admitDeferredLocked()
		if len(s.scheduled) > 0 {
			next := s.scheduled[0]
			if until := time.Until(next.NotBefore); until > 0 {
				timer.Reset(until)
				wake = timer.C
			} else {
				heap.Pop(&s.scheduled)
				delete(s.waiting, reportKey{next.UPSEID, next.PDRID})
				s.mu.Unlock()
				select {
				case s.readyReports <- *next:
				case <-ctx.Done():
					return
				}
				continue
			}
		}
		s.mu.Unlock()
		select {
		case <-s.wakeReports:
		case <-wake:
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) reportCurrent(upSEID uint64, pdrID uint16, delay time.Duration, first time.Time, buffer delayBuffer) bool {
	return buffer != nil && !first.IsZero() && s.store.BufferingEpoch(upSEID, pdrID, delay) != 0 &&
		buffer.FirstBufferedPacket(upSEID, pdrID).Equal(first)
}

func (s *Server) reportWorker(ctx context.Context) {
	for {
		select {
		case report := <-s.errorReports:
			s.sendErrorReport(ctx, report)
		case report := <-s.readyReports:
			s.sendDownlinkReport(ctx, report)
			s.mu.Lock()
			s.pendingReports.Add(-1)
			s.admitDeferredLocked()
			s.mu.Unlock()
			s.reofferChangedBAR(report)
		case <-ctx.Done():
			return
		}
	}
}

// An Update BAR may have tried to requeue the sole retained packet while
// its original report still occupied the last admission slot. Retry only the
// same buffered PDR, after releasing that slot, if its BAR actually changed.
func (s *Server) reofferChangedBAR(sent downlinkReport) {
	if sent.First.IsZero() {
		return
	}
	rule, ok := s.store.LookupByPDR(sent.UPSEID, sent.PDRID)
	if !ok || rule.BAR.DownlinkNotificationDelay == sent.Delay || rule.FAR.ApplyAction != rules.ActionBuffer|rules.ActionNotifyControlPlane {
		return
	}
	s.mu.RLock()
	buffer, _ := s.observer.(delayBuffer)
	sameOwner := s.sessionOwner[sent.UPSEID] == sent.Owner
	s.mu.RUnlock()
	if !sameOwner || buffer == nil || !buffer.FirstBufferedPacket(sent.UPSEID, sent.PDRID).Equal(sent.First) {
		return
	}
	s.QueueDownlinkReport(sent.UPSEID, sent.PDRID, sent.QCI, sent.ARP, rule.BAR.DownlinkNotificationDelay, sent.First)
}

var errStaleDelayedReport = errors.New("buffered downlink report superseded")

func (s *Server) sendDownlinkReport(parent context.Context, report downlinkReport) {
	current, ok := s.store.FindByUPSEID(report.UPSEID)
	if !ok {
		s.downlinkReportsFailed.Add(1)
		return
	}
	s.mu.RLock()
	owner, owned := s.sessionOwner[report.UPSEID]
	buffer, _ := s.observer.(delayBuffer)
	s.mu.RUnlock()
	if !owned {
		s.downlinkReportsFailed.Add(1)
		return
	}
	if !report.First.IsZero() && !s.reportCurrent(report.UPSEID, report.PDRID, report.Delay, report.First, buffer) {
		s.downlinkReportsSuppressed.Add(1)
		return
	}
	if (report.Delay > 0 || report.BufferEpoch != 0) && (owner != report.Owner || report.Recovery.IsZero() || !s.associations.ActiveRecoveryTime(owner.Addr()).Equal(report.Recovery)) {
		s.downlinkReportsSuppressed.Add(1)
		return
	}
	reportType, _ := pfcp.NewReportTypeIE(pfcp.ReportDownlinkData)
	pdrID, _ := pfcp.NewPDRIDIE(report.PDRID)
	downlink, err := pfcp.NewGroupedIE(pfcp.IEDownlinkDataReport, pdrID)
	if err != nil {
		s.downlinkReportsFailed.Add(1)
		return
	}
	ctx, cancel := context.WithTimeout(parent, s.config.ReportTimeout)
	var guard func(func() error) error
	if report.Delay > 0 || report.BufferEpoch != 0 {
		guard = func(write func() error) error {
			// Serialize only this UDP write with replay, activation, discard
			// and expiry. Each retransmission repeats the same ownership check.
			s.recoveryMu.RLock()
			defer s.recoveryMu.RUnlock()
			s.mu.RLock()
			defer s.mu.RUnlock()
			if s.sessionOwner[report.UPSEID] != owner || !s.associations.ActiveRecoveryTime(owner.Addr()).Equal(report.Recovery) {
				return errStaleDelayedReport
			}
			result := errStaleDelayedReport
			s.store.WithBufferingPDR(report.UPSEID, report.PDRID, report.Delay, report.BufferEpoch, func() {
				buffer.WithFirstBufferedPacket(report.UPSEID, report.PDRID, report.First, func() { result = write() })
			})
			return result
		}
	}
	response, err := s.endpoint.DoGuardedObserved(ctx, owner, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionReportRequest, SEID: current.CPSEID,
		},
		IEs: []pfcp.IE{reportType, downlink},
	}, guard, func() { s.downlinkReportDatagrams.Add(1) })
	cancel()
	if errors.Is(err, errStaleDelayedReport) {
		s.downlinkReportsSuppressed.Add(1)
		return
	}
	if err != nil || !response.Header.HasSEID || response.Header.SEID != current.UPSEID {
		s.downlinkReportsFailed.Add(1)
		return
	}
	causeIE, ok := response.Find(pfcp.IECause)
	if !ok {
		s.downlinkReportsFailed.Add(1)
		return
	}
	cause, err := causeIE.Cause()
	if err != nil || cause != pfcp.CauseRequestAccepted {
		s.downlinkReportsFailed.Add(1)
		return
	}
	s.downlinkReportsSent.Add(1)
}

func (s *Server) handle(_ context.Context, peer netip.AddrPort, request pfcp.Message) (*pfcp.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	peerIP := peer.Addr().Unmap()
	if !s.allowed(peerIP) {
		s.rejectedRequests.Add(1)
		return nil, nil
	}
	s.associations.Touch(peerIP)
	if request.Header.MessageType == pfcp.MessageHeartbeatRequest {
		return s.heartbeatResponse(), nil
	}
	switch request.Header.MessageType {
	case pfcp.MessageAssociationSetupRequest, pfcp.MessageAssociationUpdateRequest, pfcp.MessageAssociationReleaseRequest:
		s.recoveryMu.Lock()
		defer s.recoveryMu.Unlock()
	default:
		s.recoveryMu.RLock()
		defer s.recoveryMu.RUnlock()
	}
	switch request.Header.MessageType {
	case pfcp.MessageAssociationSetupRequest:
		return s.associationSetup(peerIP, request), nil
	case pfcp.MessageAssociationUpdateRequest:
		return s.associationUpdate(peerIP), nil
	case pfcp.MessageAssociationReleaseRequest:
		return s.associationRelease(peerIP), nil
	case pfcp.MessageSessionEstablishmentRequest:
		return s.withLoadControl(peerIP, s.sessionEstablishment(peer, request)), nil
	case pfcp.MessageSessionModificationRequest:
		return s.withLoadControl(peerIP, s.sessionModification(peer, request)), nil
	case pfcp.MessageSessionDeletionRequest:
		return s.withLoadControl(peerIP, s.sessionDeletion(peer, request)), nil
	default:
		s.rejectedRequests.Add(1)
		return s.unsupportedResponse(request), nil
	}
}

func (s *Server) heartbeatResponse() *pfcp.Message {
	recovery, _ := pfcp.NewRecoveryTimeStampIE(s.config.StartedAt)
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageHeartbeatResponse},
		IEs:    []pfcp.IE{recovery},
	}
}

func (s *Server) associationSetup(peer netip.Addr, request pfcp.Message) *pfcp.Message {
	nodeIE, nodeOK := request.Find(pfcp.IENodeID)
	recoveryIE, recoveryOK := request.Find(pfcp.IERecoveryTimeStamp)
	if !nodeOK {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IENodeID)
	}
	if !recoveryOK {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IERecoveryTimeStamp)
	}
	nodeAddress, nodeFQDN, err := nodeIE.NodeID()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IENodeID)
	}
	recoveryTime, err := recoveryIE.RecoveryTimeStamp()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IERecoveryTimeStamp)
	}
	s.recordCPFeatures(peer, request)
	result := s.associations.Setup(peer, nodeAddress, nodeFQDN, recoveryTime)
	if result.Reconcile {
		s.beginReconciliation(peer)
	}
	if result.RecoveryChanged {
		s.peerRestarts.Add(1)
	}
	s.associationsEstablished.Add(1)
	return s.associationResponse(pfcp.CauseRequestAccepted)
}

func (s *Server) delayFits(delay time.Duration) bool {
	// Leave one complete PFCP report transaction after the scheduled delay.
	return delay <= time.Duration(s.minimumBufferHold.Load())-s.config.ReportTimeout
}

func (s *Server) associationResponse(cause uint8) *pfcp.Message {
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	recovery, _ := pfcp.NewRecoveryTimeStampIE(s.config.StartedAt)
	ies := []pfcp.IE{nodeID, pfcp.NewCauseIE(cause), recovery}
	if cause == pfcp.CauseRequestAccepted && s.delayFits(50*time.Millisecond) {
		// DDND, TS 29.244 table 8.2.25-1, octet 5 bit 2.
		ies = append(ies, pfcp.IE{Type: pfcp.IEUPFunctionFeatures, Value: []byte{0x02, 0}})
	}
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationSetupResponse},
		IEs:    ies,
	}
}

func (s *Server) associationUpdate(peer netip.Addr) *pfcp.Message {
	epoch := s.associations.SetupEpoch(peer)
	cause := pfcp.CauseRequestAccepted
	state := s.associations.State(peer)
	if state == pfcpassociation.StateReconciling {
		purged, complete := s.completeReconciliation(peer, s.pendingRevisions(peer))
		s.staleSessionsPurged.Add(uint64(purged))
		if complete {
			s.reconciliations.Add(1)
		} else {
			cause = pfcp.CauseSystemFailure
			s.rejectedRequests.Add(1)
		}
	} else if state != pfcpassociation.StateAssociated {
		cause = pfcp.CauseNoAssociation
		s.rejectedRequests.Add(1)
	}
	if cause == pfcp.CauseRequestAccepted {
		s.associations.ConfirmReplay(peer, epoch)
		if state == pfcpassociation.StateReconciling {
			s.mu.Lock()
			replayed := make(map[uint64]struct{})
			for id, owner := range s.sessionOwner {
				if owner.Addr() == peer {
					replayed[id] = struct{}{}
				}
			}
			previouslyDelayed := make(map[uint64]struct{})
			for key, window := range s.reportNotBefore {
				if window.delay > 0 && s.sessionOwner[key.UPSEID].Addr() == peer {
					// A restarted CP can explicitly restore the immediate BAR.
					// Preserve the wakeup for the packet its former grant held.
					previouslyDelayed[key.UPSEID] = struct{}{}
					delete(replayed, key.UPSEID)
					s.cancelReportLocked(key)
				}
			}
			s.mu.Unlock()
			s.reofferBuffered(replayed, false)
			s.reofferBuffered(previouslyDelayed, true)
		}

	}
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationUpdateResponse},
		IEs:    []pfcp.IE{nodeID, pfcp.NewCauseIE(cause)},
	}
}

func (s *Server) associationRelease(peer netip.Addr) *pfcp.Message {
	cause := pfcp.CauseRequestAccepted
	if s.associations.State(peer) == pfcpassociation.StateUnavailable {
		cause = pfcp.CauseNoAssociation
		s.rejectedRequests.Add(1)
	} else {
		_, complete := s.purgePeerSessions(peer)
		s.associations.Release(peer)
		if !complete {
			// The next Setup must reconcile the owners which could not be removed.
			s.associations.RestoreUnavailable(peer)
			cause = pfcp.CauseSystemFailure
			s.rejectedRequests.Add(1)
		}
		s.mu.Lock()
		delete(s.reconcilePending, peer.Unmap())
		s.mu.Unlock()
	}
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationReleaseResponse},
		IEs:    []pfcp.IE{nodeID, pfcp.NewCauseIE(cause)},
	}
}

func (s *Server) sessionEstablishment(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if request.Header.SEID != 0 {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEIncorrect)
	}
	cpFSEIDIE, ok := request.Find(pfcp.IEFSEID)
	if !ok {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IEFSEID)
	}
	cpFSEID, err := cpFSEIDIE.FSEID()
	if err != nil || !cpFSEID.HasEndpoint(peer.Addr().Unmap()) {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IEFSEID)
	}
	state := s.associations.State(peer.Addr())
	if state == pfcpassociation.StateReconciling {
		current, ok := s.store.FindByCPSEID(cpFSEID.SEID)
		if !ok {
			s.rejectedRequests.Add(1)
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoAssociation)
		}
		candidate, err := s.decodeSession(request.IEs, cpFSEID.SEID, current.UPSEID)
		if err != nil {
			s.rejectedRequests.Add(1)
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
		}
		reconciled, err := s.store.Reconcile(cpFSEID.SEID, candidate)
		if err != nil {
			s.rejectedRequests.Add(1)
			if errors.Is(err, rules.ErrCapacity) {
				return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoResources)
			}
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
		}
		s.mu.Lock()
		s.sessionOwner[reconciled.UPSEID] = peer
		if pending := s.reconcilePending[peer.Addr()]; pending != nil {
			delete(pending, reconciled.UPSEID)
		}
		s.mu.Unlock()
		s.notifyChanged(reconciled.UPSEID)
		return s.establishmentResponse(cpFSEID.SEID, reconciled.UPSEID, pfcp.CauseRequestAccepted)
	}
	if state != pfcpassociation.StateAssociated {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoAssociation)
	}
	upSEID, err := s.allocateSEID()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoResources)
	}
	candidate, err := s.decodeSession(request.IEs, cpFSEID.SEID, upSEID)
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
	}
	if err := s.store.Install(candidate); err != nil {
		s.rejectedRequests.Add(1)
		cause := pfcp.CauseRuleCreationFailure
		if errors.Is(err, rules.ErrDuplicate) || errors.Is(err, rules.ErrCapacity) {
			cause = pfcp.CauseNoResources
		}
		return s.establishmentResponse(cpFSEID.SEID, 0, cause).WithFailedRule(err)
	}
	s.mu.Lock()
	s.sessionOwner[upSEID] = peer
	s.mu.Unlock()
	s.notifyChanged(upSEID)
	s.sessionsEstablished.Add(1)
	return s.establishmentResponse(cpFSEID.SEID, upSEID, pfcp.CauseRequestAccepted)
}

func (s *Server) establishmentResponse(cpSEID, upSEID uint64, cause uint8) *pfcp.Message {
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	ies := []pfcp.IE{nodeID, pfcp.NewCauseIE(cause)}
	if cause == pfcp.CauseRequestAccepted {
		fseid, _ := pfcp.EndpointFSEIDIE(upSEID, s.config.Advertise)
		ies = append(ies, fseid)
	}
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionEstablishmentResponse, SEID: cpSEID},
		IEs:    ies,
	}
}

func (s *Server) sessionModification(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if !s.associations.CanMutate(peer.Addr()) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseNoAssociation)
	}
	upSEID := request.Header.SEID
	cpSEID, revision, ok := s.store.ControlVersion(upSEID)
	if !ok || !s.owns(peer, upSEID) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseSessionNotFound)
	}
	// TS 29.244 clause 5.2.2.2 and 7.5.4.10: a Query URR, or the QAURR flag,
	// is answered with the usage since the last report, in the response.
	queried, queryAll, rest, err := queriedURRs(request.IEs)
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IEQueryURR)
	}
	var query *usagereport.Immediate
	if queryAll || len(queried) != 0 {
		if queryAll {
			queried = nil
		}
		if query = s.prepareUsage(cpSEID, upSEID, queried, pfcp.UsageReportTriggerImmediate); query == nil {
			s.rejectedRequests.Add(1)
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseRequestRejected)
		}
		if queryOnly(rest) {
			s.sessionsModified.Add(1)
			response := s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseRequestAccepted)
			response.IEs = append(response.IEs, s.usageReportIEs(query, pfcp.IEUsageReportSessionModification)...)
			query.Commit(false)
			return response
		}
		request.IEs = rest
		// Every early return below rejects the request: the URRs keep
		// their sequence. The accepted response commits and clears query.
		defer func() { query.Abort() }()
	}
	var discard func()
	if flagIEs := pfcp.FindAllIEs(request.IEs, pfcp.IEPFCPSMReqFlags); len(flagIEs) > 0 {
		flags, err := flagIEs[0].PFCPSMReqFlags()
		if len(flagIEs) != 1 || err != nil {
			s.rejectedRequests.Add(1)
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IEPFCPSMReqFlags)
		}
		if flags&pfcp.SMReqDropBufferedPackets != 0 {
			// Use the same server-to-store lock order as access report lookups.
			s.mu.Lock()
			buffer, ok := s.observer.(interface{ DropBufferedPackets(uint64) })
			if !ok {
				s.mu.Unlock()
				s.rejectedRequests.Add(1)
				return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseServiceNotSupported)
			}
			discard = func() {
				buffer.DropBufferedPackets(upSEID)
				s.clearReportSuppressionLocked(upSEID)
			}
		}
	}
	var markers []endMarker
	if forwardingUpdateOnly(request.IEs) {
		err = s.store.ApplyFARs(upSEID, revision, request.Header.SequenceNumber, func(fars map[uint32]rules.FAR) error {
			var updateErr error
			markers, updateErr = updateFARs(fars, request.IEs)
			if updateErr != nil {
				return updateErr
			}
			return s.checkFARFamilies(fars)
		})
	} else {
		err = s.store.ApplyAndDiscard(upSEID, revision, func(session *rules.Session) error {
			if len(request.IEs) > 0 && !session.NoteModification(request.Header.SequenceNumber, discard != nil) {
				return errors.New("stale or unfenced buffer discard")
			}

			var err error
			markers, err = s.applyModifications(session, request.IEs)
			return err
		}, discard)
	}
	if discard != nil {
		s.mu.Unlock()
	}
	if err != nil {
		s.rejectedRequests.Add(1)
		if errors.Is(err, rules.ErrCapacity) {
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseNoResources)
		}
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseRuleCreationFailure).WithRequestedRule(err, request.IEs)
	}
	// Keep the first-packet deadline through ordinary probes/updates. Once
	// the FAR or episode changes, release its pending slot immediately.
	if discard == nil {
		s.mu.Lock()
		buffer, _ := s.observer.(delayBuffer)
		for key, window := range s.reportNotBefore {
			if key.UPSEID != upSEID {
				continue
			}
			if window.delay == 0 {
				delete(s.reportNotBefore, key)
			} else if !s.reportCurrent(upSEID, key.PDRID, window.delay, window.first, buffer) {
				s.cancelReportLocked(key)
			}
		}
		s.mu.Unlock()
	}
	s.notifyChanged(upSEID)
	if len(pfcp.FindAllIEs(request.IEs, pfcp.IEUpdateBAR)) != 0 {
		s.reofferBuffered(map[uint64]struct{}{upSEID: {}}, true)
	}
	// New packets already use the new tunnel; the marker closes the old one.
	s.sendEndMarkers(upSEID, markers)
	s.sessionsModified.Add(1)
	response := s.sessionResponse(pfcp.MessageSessionModificationResponse, cpSEID, pfcp.CauseRequestAccepted)
	response.IEs = append(response.IEs, s.usageReportIEs(query, pfcp.IEUsageReportSessionModification)...)
	query.Commit(false)
	query = nil
	return response
}

func (s *Server) sessionDeletion(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if !s.associations.CanMutate(peer.Addr()) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, 0, pfcp.CauseNoAssociation)
	}
	upSEID := request.Header.SEID
	cpSEID, revision, ok := s.store.ControlVersion(upSEID)
	if !ok || !s.owns(peer, upSEID) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, 0, pfcp.CauseSessionNotFound)
	}
	// TS 29.244 clause 7.5.7.2: the response carries the final usage of
	// every URR, measured before the session's meters disappear.
	final := s.prepareUsage(cpSEID, upSEID, nil, pfcp.UsageReportTriggerTermination)
	if err := s.store.Delete(upSEID, revision); err != nil {
		final.Abort()
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, cpSEID, pfcp.CauseSystemFailure)
	}
	s.mu.Lock()
	delete(s.sessionOwner, upSEID)
	s.clearReportSuppressionLocked(upSEID)
	s.mu.Unlock()
	s.notifyDeleted(upSEID)
	s.sessionsDeleted.Add(1)
	response := s.sessionResponse(pfcp.MessageSessionDeletionResponse, cpSEID, pfcp.CauseRequestAccepted)
	response.IEs = append(response.IEs, s.usageReportIEs(final, pfcp.IEUsageReportSessionDeletion)...)
	final.Commit(true)
	return response
}

// prepareUsage measures URRs for immediate reports. Without a usage source,
// or when the URRs cannot be measured, there is nothing to report.
func (s *Server) prepareUsage(cpSEID, upSEID uint64, urrIDs []uint32, trigger uint32) *usagereport.Immediate {
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter == nil {
		return nil
	}
	prepared, err := emitter.Prepare(cpSEID, upSEID, urrIDs, trigger, time.Now())
	if err != nil {
		s.immediateUsageFailures.Add(1)
		return nil
	}
	return prepared
}

func (s *Server) usageReportIEs(prepared *usagereport.Immediate, container uint16) []pfcp.IE {
	if prepared == nil {
		return nil
	}
	out := make([]pfcp.IE, 0, len(prepared.Reports))
	for _, report := range prepared.Reports {
		ie, err := usagereport.EncodeAs(container, report)
		if err != nil {
			s.immediateUsageFailures.Add(1)
			continue
		}
		out = append(out, ie)
	}
	return out
}

// queriedURRs reads the Query URR IEs and the QAURR flag of a Session
// Modification Request (TS 29.244 clause 7.5.4 and 8.2.31). all is true when
// every URR of the session is queried; rest is the request without the Query
// URR IEs.
func queriedURRs(ies []pfcp.IE) (ids []uint32, all bool, rest []pfcp.IE, err error) {
	rest = make([]pfcp.IE, 0, len(ies))
	for _, ie := range ies {
		switch ie.Type {
		case pfcp.IEQueryURR:
			children, childErr := ie.Children()
			if childErr != nil {
				return nil, false, nil, childErr
			}
			id, found := pfcp.FindIE(children, pfcp.IEURRID)
			if !found {
				return nil, false, nil, pfcp.ErrMissingIE
			}
			value, valueErr := id.Uint32()
			if valueErr != nil || value == 0 {
				return nil, false, nil, errors.New("invalid queried URR ID")
			}
			ids = append(ids, value)
		case pfcp.IEPFCPSMReqFlags:
			if len(ie.Value) >= 1 && ie.Value[0]&pfcp.SMReqQueryAllURRs != 0 {
				all = true
			}
			rest = append(rest, ie)
		default:
			rest = append(rest, ie)
		}
	}
	return ids, all, rest, nil
}

// queryOnly reports whether a request asked for nothing but usage: no IE
// other than a PFCPSMReq-Flags IE whose only flag is QAURR.
func queryOnly(rest []pfcp.IE) bool {
	for _, ie := range rest {
		if ie.Type != pfcp.IEPFCPSMReqFlags || len(ie.Value) < 1 || ie.Value[0]&^pfcp.SMReqQueryAllURRs != 0 {
			return false
		}
	}
	return true
}

func (s *Server) sessionResponse(messageType uint8, cpSEID uint64, cause uint8) *pfcp.Message {
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: messageType, SEID: cpSEID},
		IEs:    []pfcp.IE{pfcp.NewCauseIE(cause)},
	}
}

func (s *Server) unsupportedResponse(request pfcp.Message) *pfcp.Message {
	typ, ok := pfcptransport.ExpectedResponseType(request.Header.MessageType)
	if !ok {
		return nil
	}
	return &pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: request.Header.HasSEID, MessageType: typ, SEID: 0},
		IEs:    []pfcp.IE{pfcp.NewCauseIE(pfcp.CauseServiceNotSupported)},
	}
}

func (s *Server) decodeSession(ies []pfcp.IE, cpSEID, upSEID uint64) (rules.Session, error) {
	session := rules.Session{
		CPSEID: cpSEID,
		UPSEID: upSEID,
		PDRs:   make(map[uint16]rules.PDR),
		FARs:   make(map[uint32]rules.FAR),
		QERs:   make(map[uint32]rules.QER),
		URRs:   make(map[uint32]rules.URR),
		BARs:   make(map[uint8]rules.BAR),
	}
	if types := pfcp.FindAllIEs(ies, pfcp.IEPDNType); len(types) > 0 {
		if len(types) != 1 || len(types[0].Value) != 1 || types[0].Value[0] < 1 || types[0].Value[0] > 3 {
			return rules.Session{}, errors.New("invalid LTE PDN type")
		}
		session.PDNType = types[0].Value[0]
	}
	for ie := range pfcp.IEsOfType(ies, pfcp.IECreateBAR) {
		bar, err := s.decodeBAR(ie)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := session.BARs[bar.ID]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleBAR, uint32(bar.ID), pfcp.IEBARID, "duplicate BAR %d", bar.ID)
		}
		session.BARs[bar.ID] = bar
	}
	for ie := range pfcp.IEsOfType(ies, pfcp.IECreateFAR) {
		far, err := decodeFAR(ie)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := session.FARs[far.ID]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleFAR, far.ID, pfcp.IEFARID, "duplicate FAR %d", far.ID)
		}
		session.FARs[far.ID] = far
	}
	for ie := range pfcp.IEsOfType(ies, pfcp.IECreateQER) {
		qer, err := decodeQER(ie, s.config.EnterpriseID)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := session.QERs[qer.ID]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleQER, qer.ID, pfcp.IEQERID, "duplicate QER %d", qer.ID)
		}
		session.QERs[qer.ID] = qer
	}
	for ie := range pfcp.IEsOfType(ies, pfcp.IECreateURR) {
		urr, err := decodeURR(ie)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := session.URRs[urr.ID]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleURR, urr.ID, pfcp.IEURRID, "duplicate URR %d", urr.ID)
		}
		session.URRs[urr.ID] = urr
	}
	for ie := range pfcp.IEsOfType(ies, pfcp.IECreatePDR) {
		pdr, err := decodePDR(ie)
		if err != nil {
			return rules.Session{}, err
		}
		expectedIP := s.config.AccessUserIP
		if pdr.SourceInterface == rules.SourceCore {
			expectedIP = s.config.CoreUserIP
		}
		if pdr.LocalFTEID.IP.Unmap() != expectedIP {
			return rules.Session{}, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.ID), "PDR %d local F-TEID address %s does not match %s", pdr.ID, pdr.LocalFTEID.IP, expectedIP)
		}
		if _, exists := session.PDRs[pdr.ID]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.ID), pfcp.IEPDRID, "duplicate PDR %d", pdr.ID)
		}
		session.PDRs[pdr.ID] = pdr
	}
	if err := s.checkFARFamilies(session.FARs); err != nil {
		return rules.Session{}, err
	}
	return session, nil
}

func decodePDR(grouped pfcp.IE) (rules.PDR, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.PDR{}, err
	}
	idIE, ok := pfcp.FindIE(children, pfcp.IEPDRID)
	if !ok {
		return rules.PDR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.PDRID()
	if err != nil {
		return rules.PDR{}, err
	}
	pdiIE, ok := pfcp.FindIE(children, pfcp.IEPDI)
	if !ok {
		return rules.PDR{}, pfcp.ErrMissingIE
	}
	pdi, err := pdiIE.Children()
	if err != nil {
		return rules.PDR{}, err
	}
	sourceIE, sourceOK := pfcp.FindIE(pdi, pfcp.IESourceInterface)
	fteidIE, fteidOK := pfcp.FindIE(pdi, pfcp.IEFTEID)
	farIDIE, farOK := pfcp.FindIE(children, pfcp.IEFARID)
	removalIE, removalOK := pfcp.FindIE(children, pfcp.IEOuterHeaderRemoval)
	if !sourceOK || !fteidOK || !farOK || !removalOK {
		return rules.PDR{}, pfcp.ErrMissingIE
	}
	source, err := sourceIE.Interface()
	if err != nil || source > pfcp.InterfaceCore {
		return rules.PDR{}, fmt.Errorf("invalid PDR source interface")
	}
	fteid, err := fteidIE.FTEID()
	if err != nil || !pfcp.EndpointAddress(fteid.TunnelAddress()) {
		return rules.PDR{}, fmt.Errorf("invalid PDR F-TEID")
	}
	removal, err := removalIE.OuterHeaderRemoval()
	if err != nil || (removal != pfcp.GTPURemoval(fteid.TunnelAddress()) && removal != pfcp.OuterHeaderRemovalGTPUUDPIP) {
		return rules.PDR{}, fmt.Errorf("PDR outer header removal does not match local F-TEID")
	}
	farID, err := farIDIE.Uint32()
	if err != nil || farID == 0 {
		return rules.PDR{}, fmt.Errorf("invalid PDR FAR ID")
	}
	precedence := uint32(0)
	if precedenceIE, ok := pfcp.FindIE(children, pfcp.IEPrecedence); ok {
		precedence, err = precedenceIE.Uint32()
		if err != nil {
			return rules.PDR{}, err
		}
	}
	pdr := rules.PDR{
		ID:              id,
		Precedence:      precedence,
		SourceInterface: rules.SourceInterface(source),
		LocalFTEID:      rules.FTEID{TEID: fteid.TEID, IP: fteid.TunnelAddress()},
		FARID:           farID,
	}
	for qerIE := range pfcp.IEsOfType(children, pfcp.IEQERID) {
		qerID, err := qerIE.Uint32()
		if err != nil || qerID == 0 {
			return rules.PDR{}, fmt.Errorf("invalid PDR QER ID")
		}
		pdr.QERIDs = append(pdr.QERIDs, qerID)
	}
	for urrIE := range pfcp.IEsOfType(children, pfcp.IEURRID) {
		urrID, err := urrIE.Uint32()
		if err != nil || urrID == 0 {
			return rules.PDR{}, fmt.Errorf("invalid PDR URR ID")
		}
		pdr.URRIDs = append(pdr.URRIDs, urrID)
	}
	return pdr, nil
}

func decodeFAR(grouped pfcp.IE) (rules.FAR, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.FAR{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEFARID)
	actionIE, actionOK := pfcp.FindIE(children, pfcp.IEApplyAction)
	if !idOK || !actionOK {
		return rules.FAR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id == 0 {
		return rules.FAR{}, fmt.Errorf("invalid FAR ID")
	}
	action, err := actionIE.ApplyAction()
	if err != nil {
		return rules.FAR{}, err
	}
	far := rules.FAR{ID: id, ApplyAction: rules.ApplyAction(action)}
	if barIDIE, ok := pfcp.FindIE(children, pfcp.IEBARID); ok {
		barID, err := barIDIE.BARID()
		if err != nil {
			return rules.FAR{}, err
		}
		far.BARID = barID
	}
	forwardingIE, ok := pfcp.FindIE(children, pfcp.IEForwardingParameters)
	if !ok {
		if action&pfcp.ApplyForward != 0 {
			return rules.FAR{}, pfcp.ErrMissingIE
		}
		return far, nil
	}
	if err := applyForwardingParameters(&far, forwardingIE); err != nil {
		return rules.FAR{}, err
	}
	return far, nil
}

func applyForwardingParameters(far *rules.FAR, grouped pfcp.IE) error {
	children, err := grouped.Children()
	if err != nil {
		return err
	}
	create := grouped.Type == pfcp.IEForwardingParameters
	if dest, ok := pfcp.FindIE(children, pfcp.IEDestinationInterface); ok {
		d, err := dest.Interface()
		if err != nil || d > pfcp.InterfaceCore {
			return fmt.Errorf("invalid FAR destination interface")
		}
		far.DestinationInterface = rules.DestinationInterface(d)
	} else if create {
		return pfcp.ErrMissingIE
	}
	if outerIE, ok := pfcp.FindIE(children, pfcp.IEOuterHeaderCreation); ok {
		outer, err := outerIE.OuterHeaderCreation()
		if err != nil || !pfcp.EndpointAddress(outer.TunnelAddress()) {
			return fmt.Errorf("invalid FAR outer header")
		}
		far.OuterHeader = &rules.FTEID{TEID: outer.TEID, IP: outer.TunnelAddress()}
	}
	if marks := pfcp.FindAllIEs(children, pfcp.IETransportLevelMarking); len(marks) > 0 {
		if len(marks) != 1 || !udpstats.SupportsTransportMarking {
			return fmt.Errorf("unsupported or duplicate FAR transport marking")
		}
		far.TransportMark, err = marks[0].TransportLevelMarking()
		if err != nil {
			return err
		}
	}
	if far.ApplyAction&rules.ActionForward != 0 && far.OuterHeader == nil {
		return pfcp.ErrMissingIE
	}
	return nil
}

func decodeQER(grouped pfcp.IE, enterpriseID uint16) (rules.QER, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.QER{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEQERID)
	gateIE, gateOK := pfcp.FindIE(children, pfcp.IEGateStatus)
	if !idOK || !gateOK {
		return rules.QER{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id == 0 {
		return rules.QER{}, fmt.Errorf("invalid QER ID")
	}
	uplinkOpen, downlinkOpen, err := gateIE.GateStatus()
	if err != nil {
		return rules.QER{}, err
	}
	qer := rules.QER{ID: id, UplinkGateOpen: uplinkOpen, DownlinkGateOpen: downlinkOpen}
	if mbrIE, ok := pfcp.FindIE(children, pfcp.IEMBR); ok {
		uplink, downlink, err := mbrIE.BitRate()
		if err != nil {
			return rules.QER{}, err
		}
		qer.MaxUplinkBitsPerSecond = uplink * 1000
		qer.MaxDownlinkBitsPerSecond = downlink * 1000
	}
	if g, ok := pfcp.FindIE(children, pfcp.IEGBR); ok {
		u, d, err := g.BitRate()
		if err != nil {
			return rules.QER{}, err
		}
		qer.GuaranteedUplinkBPS = u * 1000
		qer.GuaranteedDownlinkBPS = d * 1000
	}
	if metadataIE, ok := pfcp.FindIE(children, pfcp.IEVendorBearerQoS); ok && enterpriseID != 0 {
		metadata, err := metadataIE.VendorBearerQoS()
		if err != nil {
			return rules.QER{}, err
		}
		if metadata.EnterpriseID == enterpriseID {
			qer.QCI = metadata.QCI
			qer.ARP = metadata.ARP
			qer.PreemptionCapable = metadata.PreemptionCapable
			qer.PreemptionVulnerable = metadata.PreemptionVulnerable
		}
	}
	return qer, nil
}

func decodeURR(grouped pfcp.IE) (rules.URR, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.URR{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEURRID)
	methodIE, methodOK := pfcp.FindIE(children, pfcp.IEMeasurementMethod)
	triggersIE, triggersOK := pfcp.FindIE(children, pfcp.IEReportingTriggers)
	thresholdIE, thresholdOK := pfcp.FindIE(children, pfcp.IEVolumeThreshold)
	if !idOK || !methodOK || !triggersOK || !thresholdOK {
		return rules.URR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id == 0 {
		return rules.URR{}, errors.New("invalid URR ID")
	}
	volume, duration, err := methodIE.MeasurementMethod()
	if err != nil || !volume {
		return rules.URR{}, errors.New("SGW-U URR requires volume measurement")
	}
	triggers, err := triggersIE.ReportingTriggers()
	if err != nil || triggers != pfcp.ReportingTriggerVolumeThreshold {
		return rules.URR{}, errors.New("SGW-U URR supports only telemetry volume-threshold reporting")
	}
	threshold, err := thresholdIE.VolumeThreshold()
	if err != nil || !threshold.HasTotal || threshold.HasUplink || threshold.HasDownlink {
		return rules.URR{}, errors.New("SGW-U URR requires one total-volume threshold")
	}
	return rules.URR{ID: id, MeasureVolume: volume, MeasureDuration: duration, ReportingThreshold: threshold.Total}, nil
}

func updateURR(current rules.URR, grouped pfcp.IE) (rules.URR, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.URR{}, err
	}
	idIE, ok := pfcp.FindIE(children, pfcp.IEURRID)
	if !ok {
		return rules.URR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id != current.ID {
		return rules.URR{}, errors.New("invalid updated URR ID")
	}
	updated := current
	if methodIE, ok := pfcp.FindIE(children, pfcp.IEMeasurementMethod); ok {
		volume, duration, err := methodIE.MeasurementMethod()
		if err != nil || !volume {
			return rules.URR{}, errors.New("SGW-U URR requires volume measurement")
		}
		updated.MeasureVolume, updated.MeasureDuration = volume, duration
	}
	if triggersIE, ok := pfcp.FindIE(children, pfcp.IEReportingTriggers); ok {
		triggers, err := triggersIE.ReportingTriggers()
		if err != nil || triggers != pfcp.ReportingTriggerVolumeThreshold {
			return rules.URR{}, errors.New("SGW-U URR supports only telemetry volume-threshold reporting")
		}
	}
	if thresholdIE, ok := pfcp.FindIE(children, pfcp.IEVolumeThreshold); ok {
		threshold, err := thresholdIE.VolumeThreshold()
		if err != nil || !threshold.HasTotal || threshold.HasUplink || threshold.HasDownlink {
			return rules.URR{}, errors.New("SGW-U URR requires one total-volume threshold")
		}
		updated.ReportingThreshold = threshold.Total
	}
	return updated, nil
}

func (s *Server) decodeBAR(grouped pfcp.IE) (rules.BAR, error) {
	children, err := grouped.Children()
	if err != nil {
		return rules.BAR{}, err
	}
	idIE, ok := pfcp.FindIE(children, pfcp.IEBARID)
	if !ok {
		return rules.BAR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.BARID()
	if err != nil {
		return rules.BAR{}, err
	}
	bar := rules.BAR{ID: id}
	delays := pfcp.FindAllIEs(children, pfcp.IEDownlinkDataNotifyDelay)
	if len(delays) > 1 {
		return rules.BAR{}, pfcp.RuleIEErrorf(pfcp.RuleBAR, uint32(id), pfcp.IEDownlinkDataNotifyDelay, "duplicate downlink data notification delay")
	}
	if len(delays) == 1 {
		bar.DownlinkNotificationDelay, err = delays[0].DownlinkDataNotificationDelay()
		if err != nil {
			return rules.BAR{}, err
		}
	}
	if bar.DownlinkNotificationDelay > 0 && !s.delayFits(bar.DownlinkNotificationDelay) {
		return rules.BAR{}, pfcp.RuleIEErrorf(pfcp.RuleBAR, uint32(id), pfcp.IEDownlinkDataNotifyDelay, "notification delay and report timeout exceed the configured SGW-U buffer retention")
	}
	return bar, nil
}

func (s *Server) applyModifications(session *rules.Session, ies []pfcp.IE) ([]endMarker, error) {
	if session.BARs == nil {
		session.BARs = make(map[uint8]rules.BAR)
	}
	if session.URRs == nil {
		session.URRs = make(map[uint32]rules.URR)
	}
	// Apply removals before creates so a control-plane transaction can replace
	// a rule ID. The rules store validates the fully mutated snapshot and only
	// then swaps it into the packet-path indexes.
	for grouped := range pfcp.IEsOfType(ies, pfcp.IERemovePDR) {
		id, err := groupedPDRID(grouped)
		if err != nil {
			return nil, err
		}
		if _, ok := session.PDRs[id]; !ok {
			return nil, fmt.Errorf("unknown PDR %d", id)
		}
		delete(session.PDRs, id)
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IERemoveFAR) {
		id, err := groupedUint32ID(grouped, pfcp.IEFARID)
		if err != nil {
			return nil, err
		}
		if _, ok := session.FARs[id]; !ok {
			return nil, fmt.Errorf("unknown FAR %d", id)
		}
		delete(session.FARs, id)
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IERemoveQER) {
		id, err := groupedUint32ID(grouped, pfcp.IEQERID)
		if err != nil {
			return nil, err
		}
		if _, ok := session.QERs[id]; !ok {
			return nil, fmt.Errorf("unknown QER %d", id)
		}
		delete(session.QERs, id)
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IERemoveURR) {
		id, err := groupedUint32ID(grouped, pfcp.IEURRID)
		if err != nil {
			return nil, err
		}
		if _, ok := session.URRs[id]; !ok {
			return nil, fmt.Errorf("unknown URR %d", id)
		}
		delete(session.URRs, id)
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IERemoveBAR) {
		children, err := grouped.Children()
		if err != nil {
			return nil, err
		}
		idIE, ok := pfcp.FindIE(children, pfcp.IEBARID)
		if !ok {
			return nil, pfcp.ErrMissingIE
		}
		id, err := idIE.BARID()
		if err != nil {
			return nil, err
		}
		if _, ok := session.BARs[id]; !ok {
			return nil, fmt.Errorf("unknown BAR %d", id)
		}
		delete(session.BARs, id)
	}

	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateBAR) {
		bar, err := s.decodeBAR(grouped)
		if err != nil {
			return nil, err
		}
		if _, exists := session.BARs[bar.ID]; exists {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleBAR, uint32(bar.ID), pfcp.IEBARID, "duplicate BAR %d", bar.ID)
		}
		session.BARs[bar.ID] = bar
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateFAR) {
		far, err := decodeFAR(grouped)
		if err != nil {
			return nil, err
		}
		if _, exists := session.FARs[far.ID]; exists {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleFAR, far.ID, pfcp.IEFARID, "duplicate FAR %d", far.ID)
		}
		session.FARs[far.ID] = far
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateQER) {
		qer, err := decodeQER(grouped, s.config.EnterpriseID)
		if err != nil {
			return nil, err
		}
		if _, exists := session.QERs[qer.ID]; exists {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleQER, qer.ID, pfcp.IEQERID, "duplicate QER %d", qer.ID)
		}
		session.QERs[qer.ID] = qer
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateURR) {
		urr, err := decodeURR(grouped)
		if err != nil {
			return nil, err
		}
		if _, exists := session.URRs[urr.ID]; exists {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleURR, urr.ID, pfcp.IEURRID, "duplicate URR %d", urr.ID)
		}
		session.URRs[urr.ID] = urr
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreatePDR) {
		pdr, err := decodePDR(grouped)
		if err != nil {
			return nil, err
		}
		expectedIP := s.config.AccessUserIP
		if pdr.SourceInterface == rules.SourceCore {
			expectedIP = s.config.CoreUserIP
		}
		if pdr.LocalFTEID.IP.Unmap() != expectedIP {
			return nil, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.ID), "PDR %d local F-TEID address %s does not match %s", pdr.ID, pdr.LocalFTEID.IP, expectedIP)
		}
		if _, exists := session.PDRs[pdr.ID]; exists {
			return nil, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.ID), pfcp.IEPDRID, "duplicate PDR %d", pdr.ID)
		}
		session.PDRs[pdr.ID] = pdr
	}

	markers, err := updateFARs(session.FARs, ies)
	if err != nil {
		return nil, err
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IEUpdateBAR) {
		updated, err := s.decodeBAR(grouped)
		if err != nil {
			return nil, err
		}
		current, ok := session.BARs[updated.ID]
		if !ok {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleBAR, uint32(updated.ID), pfcp.IEBARID, "unknown BAR %d", updated.ID)
		}
		children, err := grouped.Children()
		if err != nil {
			return nil, err
		}
		if _, ok := pfcp.FindIE(children, pfcp.IEDownlinkDataNotifyDelay); ok {
			current.DownlinkNotificationDelay = updated.DownlinkNotificationDelay
		}
		session.BARs[current.ID] = current
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IEUpdateQER) {
		qer, err := decodeQER(grouped, s.config.EnterpriseID)
		if err != nil {
			return nil, err
		}
		current, ok := session.QERs[qer.ID]
		if !ok {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleQER, qer.ID, pfcp.IEQERID, "unknown QER %d", qer.ID)
		}
		children, _ := grouped.Children()
		if _, ok := pfcp.FindIE(children, pfcp.IEGBR); !ok {
			qer.GuaranteedUplinkBPS = current.GuaranteedUplinkBPS
			qer.GuaranteedDownlinkBPS = current.GuaranteedDownlinkBPS
		}
		if qer.QCI == 0 {
			qer.QCI = current.QCI
			qer.ARP = current.ARP
			qer.PreemptionCapable = current.PreemptionCapable
			qer.PreemptionVulnerable = current.PreemptionVulnerable
		}
		session.QERs[qer.ID] = qer
	}
	for grouped := range pfcp.IEsOfType(ies, pfcp.IEUpdateURR) {
		id, err := groupedUint32ID(grouped, pfcp.IEURRID)
		if err != nil {
			return nil, err
		}
		current, ok := session.URRs[id]
		if !ok {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IEURRID, "unknown URR %d", id)
		}
		updated, err := updateURR(current, grouped)
		if err != nil {
			return nil, err
		}
		session.URRs[id] = updated
	}
	if len(pfcp.FindAllIEs(ies, pfcp.IEUpdatePDR)) > 0 {
		return nil, errors.New("unsupported PFCP rule operation in LTE bearer profile")
	}
	if err := s.checkFARFamilies(session.FARs); err != nil {
		return nil, err
	}
	return markers, nil
}

func updateFARs(fars map[uint32]rules.FAR, ies []pfcp.IE) ([]endMarker, error) {
	var markers []endMarker
	for grouped := range pfcp.IEsOfType(ies, pfcp.IEUpdateFAR) {
		children, err := grouped.Children()
		if err != nil {
			return nil, err
		}
		idIE, ok := pfcp.FindIE(children, pfcp.IEFARID)
		if !ok {
			return nil, pfcp.ErrMissingIE
		}
		id, err := idIE.Uint32()
		if err != nil {
			return nil, err
		}
		far, ok := fars[id]
		if !ok {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleFAR, id, pfcp.IEFARID, "unknown FAR %d", id)
		}
		previous := far
		if actionIE, ok := pfcp.FindIE(children, pfcp.IEApplyAction); ok {
			action, err := actionIE.ApplyAction()
			if err != nil {
				return nil, err
			}
			far.ApplyAction = rules.ApplyAction(action)
		}
		if barIDIE, ok := pfcp.FindIE(children, pfcp.IEBARID); ok {
			barID, err := barIDIE.BARID()
			if err != nil {
				return nil, err
			}
			far.BARID = barID
		}
		if forwardingIE, ok := pfcp.FindIE(children, pfcp.IEUpdateForwardingParameters); ok {
			if err := applyForwardingParameters(&far, forwardingIE); err != nil {
				return nil, err
			}
			if old, ok := endMarkerTunnel(previous, far, forwardingIE); ok {
				markers = append(markers, endMarker{farID: id, old: old})
			}
		}
		fars[id] = far
	}
	return markers, nil
}

func forwardingUpdateOnly(ies []pfcp.IE) bool {
	for _, ie := range ies {
		if ie.Type != pfcp.IEUpdateFAR {
			return false
		}
	}
	return len(ies) != 0
}

func (s *Server) checkFARFamilies(fars map[uint32]rules.FAR) error {
	for id, far := range fars {
		if far.OuterHeader == nil {
			continue
		}
		local := s.config.AccessUserIP
		if far.DestinationInterface == rules.DestinationCore {
			local = s.config.CoreUserIP
			if len(s.config.AllowedCoreDestinations) != 0 && !slices.Contains(s.config.AllowedCoreDestinations, far.OuterHeader.IP) {
				return pfcp.RuleIEErrorf(pfcp.RuleFAR, id, pfcp.IEOuterHeaderCreation, "outer GTP-U destination is absent from the configured core peers")
			}
		}
		if !pfcp.SameEndpointFamily(local, far.OuterHeader.IP) {
			return pfcp.RuleIEErrorf(pfcp.RuleFAR, id, pfcp.IEOuterHeaderCreation, "outer GTP-U family does not match destination interface")
		}
	}
	return nil
}

func groupedPDRID(grouped pfcp.IE) (uint16, error) {
	children, err := grouped.Children()
	if err != nil {
		return 0, err
	}
	idIE, ok := pfcp.FindIE(children, pfcp.IEPDRID)
	if !ok {
		return 0, pfcp.ErrMissingIE
	}
	return idIE.PDRID()
}

func groupedUint32ID(grouped pfcp.IE, typ uint16) (uint32, error) {
	children, err := grouped.Children()
	if err != nil {
		return 0, err
	}
	idIE, ok := pfcp.FindIE(children, typ)
	if !ok {
		return 0, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id == 0 {
		return 0, fmt.Errorf("invalid rule ID")
	}
	return id, nil
}

func (s *Server) allocateSEID() (uint64, error) {
	for attempt := 0; attempt < 256; attempt++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		seid := binary.BigEndian.Uint64(raw[:])
		if seid == 0 {
			continue
		}
		if _, exists := s.store.FindByUPSEID(seid); !exists {
			return seid, nil
		}
	}
	return 0, errors.New("PFCP SEID allocation exhausted")
}

func (s *Server) allowed(peer netip.Addr) bool {
	for _, allowed := range s.config.AllowedCP {
		if peer == allowed {
			return true
		}
	}
	return false
}

func (s *Server) owns(peer netip.AddrPort, upSEID uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.sessionOwner[upSEID]
	return ok && owner == peer
}

func (s *Server) reofferBuffered(owned map[uint64]struct{}, includeImmediate bool) {
	s.mu.RLock()
	buffer, _ := s.observer.(delayBuffer)
	s.mu.RUnlock()
	if buffer != nil {
		buffer.ReofferBufferedReports(owned, includeImmediate)
	}
}

func (s *Server) cancelReportLocked(key reportKey) {
	delete(s.reportNotBefore, key)
	if job := s.waiting[key]; job != nil {
		heap.Remove(&s.scheduled, job.index)
		delete(s.waiting, key)
		s.pendingReports.Add(-1)
		s.wakeScheduler()
	}
}

func (s *Server) clearReportSuppressionLocked(upSEID uint64) {
	for key := range s.reportNotBefore {
		if key.UPSEID == upSEID {
			s.cancelReportLocked(key)
		}
	}
}

func (s *Server) purgePeerSessions(peer netip.Addr) (int, bool) {
	peer = peer.Unmap()
	s.mu.RLock()
	ids := make([]uint64, 0)
	for upSEID, owner := range s.sessionOwner {
		if owner.Addr().Unmap() == peer {
			ids = append(ids, upSEID)
		}
	}
	s.mu.RUnlock()
	purged := 0
	complete := true
	for _, upSEID := range ids {
		deleted := false
		if session, ok := s.store.FindByUPSEID(upSEID); ok {
			if err := s.store.Delete(upSEID, session.Revision); err != nil {
				complete = false
				continue
			}
			purged++
			deleted = true
		}
		s.mu.Lock()
		delete(s.sessionOwner, upSEID)
		s.clearReportSuppressionLocked(upSEID)
		s.mu.Unlock()
		if deleted {
			s.notifyDeleted(upSEID)
		}
	}
	return purged, complete
}

func (s *Server) beginReconciliation(peer netip.Addr) {
	peer = peer.Unmap()
	s.mu.Lock()
	pending := make(map[uint64]struct{})
	for upSEID, owner := range s.sessionOwner {
		if owner.Addr().Unmap() == peer {
			pending[upSEID] = struct{}{}
		}
	}
	s.reconcilePending[peer] = pending
	s.mu.Unlock()
}

// pendingRevisions snapshots the rule generation to remove. A revision of
// zero means the rule was already gone and only its tracking entry remains.
func (s *Server) pendingRevisions(peer netip.Addr) map[uint64]uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pending := s.reconcilePending[peer.Unmap()]
	revisions := make(map[uint64]uint64, len(pending))
	for id := range pending {
		current, _ := s.store.FindByUPSEID(id)
		revisions[id] = current.Revision
	}
	return revisions
}

func (s *Server) completeReconciliation(peer netip.Addr, revisions map[uint64]uint64) (int, bool) {
	peer = peer.Unmap()
	purged := 0
	for id, revision := range revisions {
		err := s.store.Delete(id, revision)
		if err != nil && !errors.Is(err, rules.ErrNotFound) {
			// Preserve both the rule owner and its pending entry for retry.
			continue
		}
		s.mu.Lock()
		delete(s.reconcilePending[peer], id)
		delete(s.sessionOwner, id)
		s.clearReportSuppressionLocked(id)
		s.mu.Unlock()
		if err == nil {
			purged++
			s.notifyDeleted(id)
		}
	}
	s.mu.Lock()
	pending, exists := s.reconcilePending[peer]
	if !exists || len(pending) > 0 {
		s.mu.Unlock()
		return purged, false
	}
	delete(s.reconcilePending, peer)
	s.mu.Unlock()
	return purged, s.associations.Complete(peer)
}

func (s *Server) associationLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.sweepAssociations()
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) sweepAssociations() {
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	for _, transition := range s.associations.Sweep() {
		switch transition.To {
		case pfcpassociation.StateGrace:
			s.graceEntries.Add(1)
		case pfcpassociation.StateUnavailable:
			purged, _ := s.purgePeerSessions(transition.Peer)
			s.staleSessionsPurged.Add(uint64(purged))
			s.graceExpirations.Add(1)
			s.mu.Lock()
			delete(s.reconcilePending, transition.Peer)
			s.mu.Unlock()
		}
	}
}

// endMarkerTunnel returns the tunnel to end when an Update Forwarding
// Parameters IE with SNDEM moves a forwarding FAR to a different peer tunnel
// (TS 29.244 table 7.5.4.3-2). A FAR that was buffering or dropping had no live
// path, so there is nothing to end.
func endMarkerTunnel(previous, updated rules.FAR, forwardingIE pfcp.IE) (rules.FTEID, bool) {
	children, err := forwardingIE.Children()
	if err != nil {
		return rules.FTEID{}, false
	}
	flagsIE, ok := pfcp.FindIE(children, pfcp.IEPFCPSMReqFlags)
	if !ok {
		return rules.FTEID{}, false
	}
	flags, err := flagsIE.PFCPSMReqFlags()
	if err != nil || flags&pfcp.SMReqSendEndMarker == 0 {
		return rules.FTEID{}, false
	}
	if previous.OuterHeader == nil || updated.OuterHeader == nil || *previous.OuterHeader == *updated.OuterHeader ||
		previous.DestinationInterface != updated.DestinationInterface ||
		previous.ApplyAction&rules.ActionForward == 0 || previous.ApplyAction&rules.ActionDrop != 0 {
		return rules.FTEID{}, false
	}
	return *previous.OuterHeader, true
}

// WithReconciledUserPlane executes a short datagram operation only after all
// controllers sharing this user plane have completed their replay.
func (s *Server) WithReconciledUserPlane(send func(uint64)) {
	if !s.recoveryMu.TryRLock() {
		return
	}
	defer s.recoveryMu.RUnlock()
	s.associations.WithReconciled(s.config.AllowedCP, send)
}
