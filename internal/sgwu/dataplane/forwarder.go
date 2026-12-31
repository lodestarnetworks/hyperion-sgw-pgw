// Package dataplane implements the portable SGW-U GTP-U forwarding path.
package dataplane

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/reporting"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

const GTPUPort uint16 = 2152

const defaultSocketBufferBytes = 16 * 1024 * 1024

const defaultPacketBatchSize = 64

const defaultQERBurstDuration = 100 * time.Millisecond

type Config struct {
	Scheduler               *config.SGWUScheduler
	Access                  netip.AddrPort
	Core                    netip.AddrPort
	RequireBearerAccessPeer bool
	AllowedAccessPeers      []netip.Addr
	AllowedCorePeers        []netip.Addr
	SocketBufferBytes       int
	Workers                 int
	PacketBatchSize         int
	BufferClasses           []BufferClassConfig
	QERBurstDuration        time.Duration
	// AllowedAccessSubnets admits every eNB in these subnets, in addition to
	// the exact addresses in AllowedAccessPeers.
	AllowedAccessSubnets []netip.Prefix
}

type Counters struct {
	PathEchoSent, PathEchoRetries, PathEchoReplies, PathEchoFailures, PathEchoRecoveries, PathEchoDown, PathReportAcknowledged, PathReportFailed, PathEchoWriteErrors uint64
	ErrorIndications                                                                                                                                                  uint64
	UplinkWorkerPackets, DownlinkWorkerPackets                                                                                                                        []uint64
	AccessPackets                                                                                                                                                     uint64
	CorePackets                                                                                                                                                       uint64
	UplinkRXPackets                                                                                                                                                   uint64
	UplinkRXBytes                                                                                                                                                     uint64
	UplinkTXPackets                                                                                                                                                   uint64
	UplinkTXBytes                                                                                                                                                     uint64
	DownlinkRXPackets                                                                                                                                                 uint64
	DownlinkRXBytes                                                                                                                                                   uint64
	DownlinkTXPackets                                                                                                                                                 uint64
	DownlinkTXBytes                                                                                                                                                   uint64
	ForwardedPackets                                                                                                                                                  uint64
	ForwardedBytes                                                                                                                                                    uint64
	UplinkBytes                                                                                                                                                       uint64
	DownlinkBytes                                                                                                                                                     uint64
	DroppedPackets                                                                                                                                                    uint64
	AccessSocketDrops                                                                                                                                                 uint64
	CoreSocketDrops                                                                                                                                                   uint64
	UnknownTEIDs                                                                                                                                                      uint64
	MalformedPackets                                                                                                                                                  uint64
	QueueFullDrops                                                                                                                                                    uint64
	UnauthorizedPeers                                                                                                                                                 uint64
	EchoRequests                                                                                                                                                      uint64
	// Path traffic: GTP-U echo, Error Indication and unsupported messages,
	// included in the socket-level directional totals above.
	AccessPathRXPackets      uint64
	AccessPathTXPackets      uint64
	CorePathRXPackets        uint64
	CorePathTXPackets        uint64
	DownlinkReports          uint64
	DeferredPaging           telemetry.DeferredPaging
	EndMarkers               uint64
	BufferedPackets          uint64
	BufferedBytes            uint64
	BufferEnqueued           uint64
	BufferFlushed            uint64
	BufferExpired            uint64
	BufferOverflowDrops      uint64
	BufferPurged             uint64
	BufferClasses            []BufferClassCounters
	Scheduler                []telemetry.SchedulerDirection
	FastPathFallbacks        uint64
	FastPathRouteMisses      uint64
	FastPathForwardedPackets uint64
	FastPathForwardedBytes   uint64
	FastPathSyncFailures     uint64
	FastPathRewriteErrors    uint64
	FastPathP95Micros        uint64
	FastPathXDPEgressPasses  uint64
	FastPathXDPTargets       uint64
	FastPathXDPRefreshFails  uint64
	FastPathRateDrops        uint64
	FastPathMissingMeters    uint64
	P50LatencyMicros         uint64
	P95LatencyMicros         uint64
	P99LatencyMicros         uint64
	P999LatencyMicros        uint64
	MaxLatencyMicros         uint64
	LatencyBuckets           []LatencyBucket
	QERGateDrops             uint64
	QERRateDrops             uint64
	URRMeteredPackets        uint64
	URRMeteredBytes          uint64
	URRThresholdEvents       uint64
	URRActiveMeters          uint64
}

type LatencyBucket struct {
	UpperBoundMicros uint64
	Count            uint64
}

type FastPathCounters struct {
	AccessPackets      uint64
	CorePackets        uint64
	ForwardedPackets   uint64
	ForwardedBytes     uint64
	UplinkBytes        uint64
	DownlinkBytes      uint64
	DroppedPackets     uint64
	UnauthorizedPeers  uint64
	FallbackPackets    uint64
	RouteMisses        uint64
	RewriteErrors      uint64
	SyncFailures       uint64
	P95LatencyMicros   uint64
	URRMeteredPackets  uint64
	URRMeteredBytes    uint64
	URRThresholdEvents uint64
	URRActiveMeters    uint64
	// XDP mode: packets the XDP stage owned but passed to the TCX stage
	// because their egress device cannot transmit XDP frames, the devices
	// it can redirect to, and failed capability refreshes.
	XDPEgressPasses    uint64
	XDPRedirectTargets uint64
	XDPRefreshFailures uint64
	// RateDrops are packets a QER's maximum bit rate refused in the kernel
	// (also in DroppedPackets); MissingMeters are rules whose QER bucket was
	// not staged, which fall back and must stay zero.
	RateDrops     uint64
	MissingMeters uint64
}

// FastPath is an optional kernel forwarding backend. Packets it does not
// consume continue through the portable UDP path, which remains responsible
// for echo, BAR buffering, DDN, and unsupported packet forms.
type FastPath interface {
	Mode() string
	Counters() FastPathCounters
	Usage() []UsageMeasurement
	SessionChanged(upSEID uint64)
	SessionDeleted(upSEID uint64)
	Close() error
}

type counterSet struct {
	errorIndications  atomic.Uint64
	accessPackets     atomic.Uint64
	corePackets       atomic.Uint64
	accessBytes       atomic.Uint64
	coreBytes         atomic.Uint64
	accessTXPackets   atomic.Uint64
	accessTXBytes     atomic.Uint64
	coreTXPackets     atomic.Uint64
	coreTXBytes       atomic.Uint64
	forwardedPackets  atomic.Uint64
	forwardedBytes    atomic.Uint64
	uplinkBytes       atomic.Uint64
	downlinkBytes     atomic.Uint64
	droppedPackets    atomic.Uint64
	accessSocketDrops atomic.Uint64
	coreSocketDrops   atomic.Uint64
	unknownTEIDs      atomic.Uint64
	malformedPackets  atomic.Uint64
	queueFullDrops    atomic.Uint64
	unauthorizedPeers atomic.Uint64
	echoRequests      atomic.Uint64
	accessPathRX      atomic.Uint64
	accessPathTX      atomic.Uint64
	corePathRX        atomic.Uint64
	corePathTX        atomic.Uint64
	downlinkReports   atomic.Uint64
	endMarkers        atomic.Uint64
	latencyBuckets    [13]atomic.Uint64
	latencyMaxMicros  atomic.Uint64
}

type DownlinkReporter interface {
	QueueDownlinkReport(upSEID uint64, pdrID uint16, qci, arp uint8, delay time.Duration, first time.Time) bool
}

type Forwarder struct {
	pathEchoes              map[rules.UserPath]*echo.Probe[rules.UserPath]
	echoStats               echo.Stats
	scheduling              *classScheduler
	access, core            []*udpWorker
	rules                   *rules.Store
	buffers                 *packetBuffer
	reporter                DownlinkReporter
	errorsControl           ErrorControl
	outgoingErrors          [2]gtpucontrol.PeerLimit
	extensions              [2]gtpucontrol.ExtensionNotifier
	incomingErrors          gtpucontrol.PeerLimit
	requireBearerAccessPeer bool
	allowedAccess           map[netip.Addr]struct{}
	allowedAccessSubnets    []netip.Prefix
	allowedCore             map[netip.Addr]struct{}
	packetBatchSize         int
	fastPath                FastPath
	policy                  *policyEngine

	metrics   counterSet
	closed    chan struct{}
	closeOnce sync.Once
}

type packetOutput struct {
	outerTOS     uint8
	frame        *scheduledFrame
	wire         []byte
	destination  netip.AddrPort
	side         rules.DestinationInterface
	payloadBytes int
	source       rules.SourceInterface
	started      time.Time
	forwarded    bool
	matched      rules.PacketRule
}

type outputBatch struct {
	wire    *udpstats.SendBatch
	records []packetOutput
}

// SetDownlinkReporter wires the PFCP Session Report producer. It must be
// called before Serve starts.
func (f *Forwarder) SetDownlinkReporter(reporter DownlinkReporter) {
	f.reporter = reporter
}

// SetFastPath installs an already-reconciled kernel fast path. It must be
// called before Serve starts.
func (f *Forwarder) SetFastPath(value FastPath) {
	f.fastPath = value
}

func (f *Forwarder) Mode() string {
	if f.fastPath != nil {
		return f.fastPath.Mode() + "+portable-fallback"
	}
	if f.scheduling != nil {
		return "portable-go/udp+class-scheduler"
	}
	return "portable-go/udp"
}

func Listen(config Config, store *rules.Store) (*Forwarder, error) {
	if store == nil {
		return nil, errors.New("sgwu dataplane: nil rule store")
	}
	if !config.Access.Addr().IsValid() || config.Access.Port() == 0 || !config.Core.Addr().IsValid() || config.Core.Port() == 0 {
		return nil, errors.New("sgwu dataplane: both bind addresses are required")
	}
	if !pfcp.EndpointAddress(config.Access.Addr()) || !pfcp.EndpointAddress(config.Core.Addr()) {
		return nil, errors.New("sgwu dataplane: GTP-U binds must be assigned unicast addresses")
	}
	if len(config.AllowedAccessPeers)+len(config.AllowedAccessSubnets) == 0 || len(config.AllowedCorePeers) == 0 {
		return nil, errors.New("sgwu dataplane: access and core peer allowlists are required")
	}
	if config.SocketBufferBytes < 0 || config.SocketBufferBytes > 1<<30 {
		return nil, errors.New("sgwu dataplane: socket buffer bytes must be between 0 and 1073741824")
	}
	if config.SocketBufferBytes == 0 {
		config.SocketBufferBytes = defaultSocketBufferBytes
	}
	if config.PacketBatchSize < 0 || config.PacketBatchSize > 1024 {
		return nil, errors.New("sgwu dataplane: packet batch size must be between 1 and 1024 when set")
	}
	if config.PacketBatchSize == 0 {
		config.PacketBatchSize = defaultPacketBatchSize
	}
	if config.QERBurstDuration < 0 || config.QERBurstDuration > time.Second {
		return nil, errors.New("sgwu dataplane: QER burst duration must be between 0 and 1 second")
	}
	if config.QERBurstDuration == 0 {
		config.QERBurstDuration = defaultQERBurstDuration
	}
	if config.QERBurstDuration < time.Millisecond {
		return nil, errors.New("sgwu dataplane: QER burst duration must be at least 1 millisecond")
	}
	if len(config.BufferClasses) == 0 {
		config.BufferClasses = []BufferClassConfig{
			{QCI: 0, MaxPackets: 65_536, MaxBytes: 64 * 1024 * 1024, MaxPacketsPerBearer: 32, HoldTime: 5 * time.Second},
			{QCI: 5, MaxPackets: 16_384, MaxBytes: 16 * 1024 * 1024, MaxPacketsPerBearer: 64, HoldTime: 10 * time.Second},
		}
	}
	buffers, err := newPacketBuffer(config.BufferClasses)
	if err != nil {
		return nil, err
	}
	allowedAccess, err := peerSet(config.Access.Addr(), config.AllowedAccessPeers)
	if err != nil {
		return nil, fmt.Errorf("sgwu dataplane: access peers: %w", err)
	}
	allowedCore, err := peerSet(config.Core.Addr(), config.AllowedCorePeers)
	if err != nil {
		return nil, fmt.Errorf("sgwu dataplane: core peers: %w", err)
	}
	if config.Workers == 0 {
		config.Workers = 1
	}
	if config.Workers < 1 || config.Workers > 16 || config.Workers&(config.Workers-1) != 0 || config.Workers*config.PacketBatchSize > 2048 {
		return nil, errors.New("sgwu dataplane: invalid worker count or batch memory budget")
	}
	access, err := openWorkers(config.Access, config.Workers, config.SocketBufferBytes)
	if err != nil {
		return nil, fmt.Errorf("listen S1-U: %w", err)
	}
	core, err := openWorkers(config.Core, config.Workers, config.SocketBufferBytes)
	if err != nil {
		_ = closeWorkers(access)
		return nil, fmt.Errorf("listen S5-U: %w", err)
	}
	var scheduling *classScheduler
	if cfg := config.Scheduler; cfg != nil {
		if err = cfg.Validate(); err == nil {
			var peers []netip.Addr
			for _, raw := range cfg.IMSCorePeers {
				ip := netip.MustParseAddr(raw)
				if _, ok := allowedCore[ip]; !ok {
					err = errors.New("scheduler IMS core peer is outside allowed_core_peers")
					break
				}
				peers = append(peers, ip)
			}
			if err == nil {
				err = store.SetVoiceBudget(cfg.Uplink.VoiceBudgetBPS, cfg.Downlink.VoiceBudgetBPS, peers...)
			}
		}
		if err != nil {
			_ = closeWorkers(access)
			_ = closeWorkers(core)
			return nil, err
		}
		scheduling = &classScheduler{
			uplink:   newDirectionScheduler(cfg.Uplink, cfg.QueuePacketsPerClass, cfg.QueueBytesPerClass, config.Workers),
			downlink: newDirectionScheduler(cfg.Downlink, cfg.QueuePacketsPerClass, cfg.QueueBytesPerClass, config.Workers),
		}
	}
	return &Forwarder{
		scheduling: scheduling,
		access:     access, core: core, rules: store,
		buffers:       buffers,
		allowedAccess: allowedAccess, allowedAccessSubnets: config.AllowedAccessSubnets, allowedCore: allowedCore,
		requireBearerAccessPeer: config.RequireBearerAccessPeer,
		packetBatchSize:         config.PacketBatchSize,
		policy:                  newPolicyEngine(config.QERBurstDuration),
		closed:                  make(chan struct{}),
	}, nil
}

func (f *Forwarder) AccessAddr() netip.AddrPort {
	return f.access[0].conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (f *Forwarder) CoreAddr() netip.AddrPort {
	return f.core[0].conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Serve forwards packets until the context is cancelled, Close is called, or
// either UDP socket encounters a fatal error.
func (f *Forwarder) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var probes sync.WaitGroup
	defer func() { cancel(); probes.Wait() }()
	for _, p := range f.pathEchoes {
		p.Start(ctx, &probes)
	}

	loops := len(f.access) * 2
	if f.scheduling != nil {
		if f.fastPath != nil {
			return errors.New("cannot bypass class scheduler with a kernel fast path")
		}
		loops += len(f.access) * 2
	}
	errCh := make(chan error, loops)
	for worker := range f.access {
		if f.scheduling != nil {
			go func() {
				errCh <- f.sendScheduled(f.scheduling.uplink, worker, f.core[worker].reader, rules.DestinationCore)
			}()
			go func() {
				errCh <- f.sendScheduled(f.scheduling.downlink, worker, f.access[worker].reader, rules.DestinationAccess)
			}()
		}
		go func() { errCh <- f.readLoop(rules.SourceAccess, worker) }()
		go func() { errCh <- f.readLoop(rules.SourceCore, worker) }()
	}
	go f.expireBuffers(ctx)
	var first error
	select {
	case <-ctx.Done():
	case <-f.closed:
	case first = <-errCh:
		loops--
	}
	_ = f.Close()
	for range loops {
		<-errCh
	}
	if errors.Is(first, net.ErrClosed) {
		return nil
	}
	return first
}

func (f *Forwarder) Close() error {
	var result error
	f.closeOnce.Do(func() {
		close(f.closed)
		// Release the UDP listeners before detaching the optional fast path.
		// Fast-path teardown can wait on a concurrent rule synchronization;
		// keeping the listeners open during that wait prevents systemd from
		// starting a replacement process after an overloaded shutdown.
		result = errors.Join(closeWorkers(f.access), closeWorkers(f.core))
		if f.fastPath != nil {
			result = errors.Join(result, f.fastPath.Close())
		}
	})
	return result
}

func (f *Forwarder) Counters() Counters {
	var pathsDown uint64
	for _, p := range f.pathEchoes {
		if p.Down() {
			pathsDown++
		}
	}
	bufferCounters := f.buffers.counters()
	policy := f.policy.counters()
	fast := FastPathCounters{}
	if f.fastPath != nil {
		fast = f.fastPath.Counters()
	}
	p50Latency := f.latencyPercentileMicros(500)
	p95Latency := f.latencyPercentileMicros(950)
	p99Latency := f.latencyPercentileMicros(990)
	p999Latency := f.latencyPercentileMicros(999)
	if fast.P95LatencyMicros > p95Latency {
		p95Latency = fast.P95LatencyMicros
	}
	up, down := make([]uint64, len(f.access)), make([]uint64, len(f.core))
	for i, r := range f.access {
		up[i] = r.packets.Load()
		down[i] = f.core[i].packets.Load()
	}
	return Counters{ErrorIndications: f.metrics.errorIndications.Load(),
		UplinkWorkerPackets: up, DownlinkWorkerPackets: down,
		AccessPackets:     f.metrics.accessPackets.Load() + fast.AccessPackets,
		CorePackets:       f.metrics.corePackets.Load() + fast.CorePackets,
		UplinkRXPackets:   f.metrics.accessPackets.Load() + fast.AccessPackets,
		UplinkRXBytes:     f.metrics.accessBytes.Load(),
		UplinkTXPackets:   f.metrics.coreTXPackets.Load(),
		UplinkTXBytes:     f.metrics.coreTXBytes.Load(),
		DownlinkRXPackets: f.metrics.corePackets.Load() + fast.CorePackets,
		DownlinkRXBytes:   f.metrics.coreBytes.Load(),
		DownlinkTXPackets: f.metrics.accessTXPackets.Load(),
		DownlinkTXBytes:   f.metrics.accessTXBytes.Load(),
		ForwardedPackets:  f.metrics.forwardedPackets.Load() + fast.ForwardedPackets,
		ForwardedBytes:    f.metrics.forwardedBytes.Load() + fast.ForwardedBytes,
		UplinkBytes:       f.metrics.uplinkBytes.Load() + fast.UplinkBytes,
		DownlinkBytes:     f.metrics.downlinkBytes.Load() + fast.DownlinkBytes,
		DroppedPackets:    f.metrics.droppedPackets.Load() + fast.DroppedPackets + bufferCounters.Expired + bufferCounters.OverflowDrops + bufferCounters.Purged,
		AccessSocketDrops: f.metrics.accessSocketDrops.Load(),
		CoreSocketDrops:   f.metrics.coreSocketDrops.Load(),
		UnknownTEIDs:      f.metrics.unknownTEIDs.Load(),
		MalformedPackets:  f.metrics.malformedPackets.Load(),
		QueueFullDrops:    f.metrics.queueFullDrops.Load(),
		UnauthorizedPeers: f.metrics.unauthorizedPeers.Load() + fast.UnauthorizedPeers,
		EchoRequests:      f.metrics.echoRequests.Load(),
		PathEchoSent:      f.echoStats.Sent.Load(), PathEchoRetries: f.echoStats.Retries.Load(), PathEchoReplies: f.echoStats.Replies.Load(),
		PathEchoFailures: f.echoStats.Failures.Load(), PathEchoRecoveries: f.echoStats.Recoveries.Load(), PathEchoDown: pathsDown,
		PathReportAcknowledged: f.echoStats.ReportsAck.Load(), PathReportFailed: f.echoStats.ReportsFailed.Load(), PathEchoWriteErrors: f.echoStats.WriteErrors.Load(),
		AccessPathRXPackets:      f.metrics.accessPathRX.Load(),
		AccessPathTXPackets:      f.metrics.accessPathTX.Load(),
		CorePathRXPackets:        f.metrics.corePathRX.Load(),
		CorePathTXPackets:        f.metrics.corePathTX.Load(),
		DownlinkReports:          f.metrics.downlinkReports.Load(),
		DeferredPaging:           bufferCounters.DeferredPaging,
		EndMarkers:               f.metrics.endMarkers.Load(),
		BufferedPackets:          bufferCounters.CurrentPackets,
		BufferedBytes:            bufferCounters.CurrentBytes,
		BufferEnqueued:           bufferCounters.Enqueued,
		BufferFlushed:            bufferCounters.Flushed,
		BufferExpired:            bufferCounters.Expired,
		BufferOverflowDrops:      bufferCounters.OverflowDrops,
		BufferPurged:             bufferCounters.Purged,
		BufferClasses:            bufferCounters.Classes,
		Scheduler:                f.schedulerStats(),
		FastPathFallbacks:        fast.FallbackPackets,
		FastPathRouteMisses:      fast.RouteMisses,
		FastPathForwardedPackets: fast.ForwardedPackets,
		FastPathForwardedBytes:   fast.ForwardedBytes,
		FastPathSyncFailures:     fast.SyncFailures,
		FastPathRewriteErrors:    fast.RewriteErrors,
		FastPathP95Micros:        fast.P95LatencyMicros,
		FastPathXDPEgressPasses:  fast.XDPEgressPasses,
		FastPathXDPTargets:       fast.XDPRedirectTargets,
		FastPathXDPRefreshFails:  fast.XDPRefreshFailures,
		FastPathRateDrops:        fast.RateDrops,
		FastPathMissingMeters:    fast.MissingMeters,
		P50LatencyMicros:         p50Latency,
		P95LatencyMicros:         p95Latency,
		P99LatencyMicros:         p99Latency,
		P999LatencyMicros:        p999Latency,
		MaxLatencyMicros:         f.metrics.latencyMaxMicros.Load(),
		LatencyBuckets:           f.latencyBucketSnapshot(),
		QERGateDrops:             policy.QERGateDrops,
		QERRateDrops:             policy.QERRateDrops + fast.RateDrops,
		URRMeteredPackets:        policy.URRMeteredPackets + fast.URRMeteredPackets,
		URRMeteredBytes:          policy.URRMeteredBytes + fast.URRMeteredBytes,
		URRThresholdEvents:       policy.URRThresholdEvents + fast.URRThresholdEvents,
		URRActiveMeters:          policy.URRActiveMeters + fast.URRActiveMeters,
	}
}

// Usage returns point-in-time, telemetry-only PFCP URR measurements. Usage
// never gates forwarding and is intentionally separate from QER policing.
func (f *Forwarder) Usage() []UsageMeasurement {
	portable := f.policy.usageSnapshot()
	if f.fastPath == nil {
		return portable
	}
	return mergeUsageMeasurements(portable, f.fastPath.Usage())
}

// sessionUsageFastPath is an optional FastPath that reads one session's URR
// meters without walking every kernel meter.
type sessionUsageFastPath interface {
	SessionUsage(upSEID uint64) []UsageMeasurement
}

// SessionUsage measures one session's URRs, both paths merged, for the
// usage reports of a Query URR or a Session Deletion Response (TS 29.244
// clause 7.5.4.10 and 7.5.7.2).
func (f *Forwarder) SessionUsage(upSEID uint64) []UsageMeasurement {
	portable := f.policy.sessionUsage(upSEID)
	switch fast := f.fastPath.(type) {
	case nil:
		return portable
	case sessionUsageFastPath:
		return mergeUsageMeasurements(portable, fast.SessionUsage(upSEID))
	default:
		var kernel []UsageMeasurement
		for _, measurement := range fast.Usage() {
			if measurement.UPSEID == upSEID {
				kernel = append(kernel, measurement)
			}
		}
		return mergeUsageMeasurements(portable, kernel)
	}
}

func mergeUsageMeasurements(left, right []UsageMeasurement) []UsageMeasurement {
	type key struct {
		upSEID uint64
		urrID  uint32
	}
	merged := make(map[key]UsageMeasurement, len(left)+len(right))
	for _, values := range [][]UsageMeasurement{left, right} {
		for _, measurement := range values {
			currentKey := key{upSEID: measurement.UPSEID, urrID: measurement.URRID}
			current := merged[currentKey]
			current.UPSEID = measurement.UPSEID
			current.URRID = measurement.URRID
			current.UplinkPackets = saturatingAdd(current.UplinkPackets, measurement.UplinkPackets)
			current.DownlinkPackets = saturatingAdd(current.DownlinkPackets, measurement.DownlinkPackets)
			current.UplinkBytes = saturatingAdd(current.UplinkBytes, measurement.UplinkBytes)
			current.DownlinkBytes = saturatingAdd(current.DownlinkBytes, measurement.DownlinkBytes)
			current.ThresholdEvents = saturatingAdd(current.ThresholdEvents, measurement.ThresholdEvents)
			if current.FirstPacket.IsZero() || !measurement.FirstPacket.IsZero() && measurement.FirstPacket.Before(current.FirstPacket) {
				current.FirstPacket = measurement.FirstPacket
			}
			if measurement.LastPacket.After(current.LastPacket) {
				current.LastPacket = measurement.LastPacket
			}
			merged[currentKey] = current
		}
	}
	out := make([]UsageMeasurement, 0, len(merged))
	for _, measurement := range merged {
		out = append(out, measurement)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].UPSEID == out[j].UPSEID {
			return out[i].URRID < out[j].URRID
		}
		return out[i].UPSEID < out[j].UPSEID
	})
	return out
}

func (f *Forwarder) readLoop(source rules.SourceInterface, worker int) error {
	input := f.core[worker]
	if source == rules.SourceAccess {
		input = f.access[worker]
	}
	reader := input.reader
	batch, err := reader.NewBatch(f.packetBatchSize, 65_535)
	if err != nil {
		return err
	}
	accessWire, err := udpstats.NewSendBatch(f.packetBatchSize)
	if err != nil {
		return err
	}
	coreWire, err := udpstats.NewSendBatch(f.packetBatchSize)
	if err != nil {
		return err
	}
	accessOutput := outputBatch{wire: accessWire, records: make([]packetOutput, 0, f.packetBatchSize)}
	coreOutput := outputBatch{wire: coreWire, records: make([]packetOutput, 0, f.packetBatchSize)}
	var scheduledAccess, scheduledCore []packetOutput
	var direct outputBatch
	if f.scheduling != nil {
		wire, err := udpstats.NewSendBatch(f.packetBatchSize)
		if err != nil {
			return err
		}
		direct = outputBatch{wire: wire, records: make([]packetOutput, 0, f.packetBatchSize)}
		scheduledAccess = make([]packetOutput, 0, f.packetBatchSize)
		scheduledCore = make([]packetOutput, 0, f.packetBatchSize)
	}
	for {
		n, socketDrops, err := reader.ReadBatch(batch)
		if err != nil {
			return err
		}
		input.packets.Add(uint64(n))
		if socketDrops != 0 {
			f.metrics.droppedPackets.Add(socketDrops)
			if source == rules.SourceAccess {
				f.metrics.accessSocketDrops.Add(socketDrops)
			} else {
				f.metrics.coreSocketDrops.Add(socketDrops)
			}
		}
		if source == rules.SourceAccess {
			f.metrics.accessPackets.Add(uint64(n))
		} else {
			f.metrics.corePackets.Add(uint64(n))
		}
		accessOutput.reset()
		coreOutput.reset()
		var receivedBytes uint64
		for index := 0; index < n; index++ {
			datagram := &batch.Datagrams[index]
			receivedBytes += uint64(datagram.N)
			output, ok := f.prepare(source, datagram.Peer, datagram.Buffer[:datagram.N], datagram.TOS)
			if !ok {
				continue
			}
			if f.scheduling != nil && output.forwarded {
				if output.side == rules.DestinationAccess {
					scheduledAccess = append(scheduledAccess, output)
				} else {
					scheduledCore = append(scheduledCore, output)
				}
				continue
			}
			switch output.side {
			case rules.DestinationAccess:
				if !accessOutput.append(output) && output.forwarded {
					f.metrics.queueFullDrops.Add(1)
					f.metrics.droppedPackets.Add(1)
				}
			case rules.DestinationCore:
				if !coreOutput.append(output) && output.forwarded {
					f.metrics.queueFullDrops.Add(1)
					f.metrics.droppedPackets.Add(1)
				}
			default:
				if output.forwarded {
					f.metrics.droppedPackets.Add(1)
				}
			}
		}
		if source == rules.SourceAccess {
			f.metrics.accessBytes.Add(receivedBytes)
		} else {
			f.metrics.coreBytes.Add(receivedBytes)
		}
		if len(scheduledAccess) > 0 {
			f.scheduleFromReader(f.scheduling.downlink, worker, f.access[worker].reader, rules.DestinationAccess, scheduledAccess, &direct)
			clear(scheduledAccess)
			scheduledAccess = scheduledAccess[:0]
		}
		if len(scheduledCore) > 0 {
			f.scheduleFromReader(f.scheduling.uplink, worker, f.core[worker].reader, rules.DestinationCore, scheduledCore, &direct)
			clear(scheduledCore)
			scheduledCore = scheduledCore[:0]
		}
		f.writeOutputBatch(f.access[worker].reader, &accessOutput, rules.DestinationAccess)
		f.writeOutputBatch(f.core[worker].reader, &coreOutput, rules.DestinationCore)
	}
}

func (b *outputBatch) reset() {
	b.wire.Reset()
	b.records = b.records[:0]
}

func (b *outputBatch) append(output packetOutput) bool {
	var ok bool
	if mark := output.matched.FAR.TransportMark; output.forwarded && mark != 0 {
		ok = b.wire.AppendTOS(output.wire, output.destination, mark.Apply(output.outerTOS))
	} else {
		ok = b.wire.Append(output.wire, output.destination)
	}
	if ok {
		b.records = append(b.records, output)
	}
	return ok
}

func (f *Forwarder) writeOutputBatch(writer *udpstats.Reader, batch *outputBatch, destination rules.DestinationInterface) int {
	if len(batch.records) == 0 {
		return 0
	}
	sent, _ := writer.WriteBatch(batch.wire)
	// The socket reports one completion for the entire sendmmsg batch. Publish
	// monotonic totals once per batch; only the successful prefix was transmitted.
	completed := time.Now()
	var wireBytes, forwarded, upBytes, downBytes, drops, maxMicros, pathSent uint64
	var bucketCounts [len(latencyBounds) + 1]uint64
	for i := range batch.records {
		p := &batch.records[i]
		if i >= sent {
			if p.forwarded {
				drops++
			}
			continue
		}
		wireBytes += uint64(len(p.wire))
		if !p.forwarded {
			pathSent++ // an Echo Response
			continue
		}
		forwarded++
		if p.source == rules.SourceAccess {
			upBytes += uint64(p.payloadBytes)
		} else {
			downBytes += uint64(p.payloadBytes)
		}
		f.policy.recordUsage(p.matched, p.source, p.payloadBytes, completed)
		elapsed := completed.Sub(p.started)
		maxMicros = max(maxMicros, uint64(elapsed/time.Microsecond))
		bucketCounts[latencyBucket(elapsed)]++
	}
	if drops != 0 {
		f.metrics.queueFullDrops.Add(drops)
		f.metrics.droppedPackets.Add(drops)
	}
	if destination == rules.DestinationAccess {
		f.metrics.accessTXPackets.Add(uint64(sent))
		f.metrics.accessTXBytes.Add(wireBytes)
		f.metrics.accessPathTX.Add(pathSent)
	} else {
		f.metrics.coreTXPackets.Add(uint64(sent))
		f.metrics.coreTXBytes.Add(wireBytes)
		f.metrics.corePathTX.Add(pathSent)
	}
	if forwarded != 0 {
		f.metrics.forwardedPackets.Add(forwarded)
		f.metrics.forwardedBytes.Add(upBytes + downBytes)
		if upBytes != 0 {
			f.metrics.uplinkBytes.Add(upBytes)
		}
		if downBytes != 0 {
			f.metrics.downlinkBytes.Add(downBytes)
		}
		f.updateLatencyMax(maxMicros)
		for i, count := range bucketCounts {
			if count != 0 {
				f.metrics.latencyBuckets[i].Add(count)
			}
		}
	}
	return sent
}

func (f *Forwarder) prepare(source rules.SourceInterface, peer netip.AddrPort, packet []byte, outerTOS uint8) (packetOutput, bool) {
	started := time.Now()
	if !f.peerAllowed(source, peer.Addr()) {
		f.metrics.unauthorizedPeers.Add(1)
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	header, payload, err := gtpu.ParseForRelay(packet)
	if err != nil {
		f.metrics.malformedPackets.Add(1)
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	packet = packet[:header.FrameLength]
	if header.MessageType != gtpu.MessageGPDU && header.MessageType != gtpu.MessageEndMarker {
		f.countPathRX(source)
	}
	if kind := header.UnsupportedRequiredExtension(true); kind != 0 {
		f.metrics.droppedPackets.Add(1)
		wire := f.extensions[source].ForRejected(header.MessageType, kind, peer.Addr())
		if wire == nil {
			return packetOutput{}, false
		}
		side := rules.DestinationInterface(source)
		return packetOutput{wire: wire, destination: netip.AddrPortFrom(peer.Addr(), GTPUPort), side: side}, true
	}
	switch header.MessageType {
	case gtpu.MessageSupportedExtensionHeaders:
		// Our only locally originated extension is optional (UDP Port in Error Indication).
		return packetOutput{}, false
	case gtpu.MessageEchoRequest:
		if !gtpu.ValidEchoRequest(header, payload) {
			f.metrics.malformedPackets.Add(1)
			f.metrics.droppedPackets.Add(1)
			return packetOutput{}, false
		}
		f.metrics.echoRequests.Add(1)
		response, err := gtpu.Marshal(gtpu.Header{
			Version:        gtpu.Version,
			ProtocolType:   true,
			Sequence:       true,
			MessageType:    gtpu.MessageEchoResponse,
			SequenceNumber: header.SequenceNumber,
		}, []byte{14, 0})
		if err != nil {
			return packetOutput{}, false
		}
		side := rules.DestinationCore
		if source == rules.SourceAccess {
			side = rules.DestinationAccess
		}
		return packetOutput{wire: response, destination: peer, side: side}, true
	case gtpu.MessageErrorIndication:
		f.receiveError(source, peer, header, payload)
		return packetOutput{}, false
	case gtpu.MessageEchoResponse:
		if len(f.pathEchoes) != 0 && peer.Port() == GTPUPort {
			path := rules.UserPath{Side: rules.DestinationInterface(source), Peer: peer.Addr().Unmap()}
			if p := f.pathEchoes[path]; p != nil && gtpu.ValidEchoResponse(header, payload) {
				p.Reply(header.SequenceNumber, time.Now())
			}
		}
		return packetOutput{}, false
	case gtpu.MessageGPDU, gtpu.MessageEndMarker:
	default:
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}

	matched, ok := f.rules.LookupPacket(source, header.TEID)
	if !ok {
		f.metrics.unknownTEIDs.Add(1)
		if header.MessageType == gtpu.MessageGPDU && header.TEID != 0 && len(payload) > 0 {
			f.sendUnknown(source, peer, header.TEID)
		}
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	if f.requireBearerAccessPeer && source == rules.SourceAccess && !indirectForwarding(matched) && matched.AccessPeer != peer.Addr().Unmap() {
		f.metrics.unauthorizedPeers.Add(1)
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	if f.policy.checkGates(matched, source) != policyAllow {
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	if source == rules.SourceCore && matched.FAR.ApplyAction&rules.ActionBuffer != 0 {
		// TS 23.401 5.3.3.1: an End Marker on an idle old path must not page the UE.
		if header.MessageType == gtpu.MessageEndMarker {
			return packetOutput{}, false
		}
		key := bufferKey{upSEID: matched.UPSEID, pdrID: matched.PDR.ID}
		qci := matched.QER.QCI
		if qci == 0 {
			// In the standards-only Sxa profile the per-session BAR ID is the
			// default bearer QCI. This keeps IMS and bulk pools independent even
			// before an operator has registered a PEN for per-bearer metadata.
			qci = matched.FAR.BARID
		}
		first := f.buffers.enqueue(key, qci, outerTOS, packet, len(payload), time.Now())
		if (matched.BAR.DownlinkNotificationDelay == 0 || !first.IsZero()) && matched.FAR.ApplyAction&rules.ActionNotifyControlPlane != 0 && f.reporter != nil && f.reporter.QueueDownlinkReport(matched.UPSEID, matched.PDR.ID, qci, matched.QER.ARP, matched.BAR.DownlinkNotificationDelay, first) {
			f.metrics.downlinkReports.Add(1)
		}
		// Close the lookup/update race: if PFCP activated the FAR immediately
		// before the enqueue, this second lookup drains the packet now.
		f.flushBuffered(key)
		return packetOutput{}, false
	}
	if matched.FAR.ApplyAction&rules.ActionDrop != 0 || matched.FAR.ApplyAction&rules.ActionForward == 0 || matched.FAR.OuterHeader == nil {
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	if f.policy.allowRate(matched, source, len(payload), started) != policyAllow {
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}

	// Parse has validated the complete frame and GTP-U always stores its TEID
	// at bytes 4..7. Rewriting those bytes in the receive buffer preserves the
	// end-to-end headers while avoiding a packet-sized allocation
	// and copy in the forwarding hot path. sendmmsg consumes the batch before
	// the receive buffers are reused.
	binary.BigEndian.PutUint32(packet[4:8], matched.FAR.OuterHeader.TEID)
	destination := netip.AddrPortFrom(matched.FAR.OuterHeader.IP, GTPUPort)
	var side rules.DestinationInterface
	switch matched.FAR.DestinationInterface {
	case rules.DestinationAccess:
		side = rules.DestinationAccess
	case rules.DestinationCore:
		side = rules.DestinationCore
	default:
		f.metrics.droppedPackets.Add(1)
		return packetOutput{}, false
	}
	return packetOutput{
		wire: packet, destination: destination, side: side, outerTOS: outerTOS,
		payloadBytes: len(payload), source: source, started: started, forwarded: true, matched: matched,
	}, true
}

// SessionChanged is called after an atomic PFCP rule commit. When an idle
// downlink FAR becomes forwarding, every packet retained for that bearer is
// released to the newly installed eNodeB tunnel.
func (f *Forwarder) SessionChanged(upSEID uint64) {
	if current, ok := f.rules.FindByUPSEID(upSEID); ok {
		f.policy.reconcileSession(current)
	}
	if f.fastPath != nil {
		f.fastPath.SessionChanged(upSEID)
	}
	for _, key := range f.buffers.keys(upSEID) {
		f.flushBuffered(key)
	}
}

// indirectForwarding reports an S1-U to S1-U forwarding tunnel of an S1-based
// handover (TS 23.401 clause 5.5.1.2.2). Its packets come from the source
// eNodeB, whose bearer downlink may already point at the target, and they
// return to the access network for the target eNodeB, never to the core. The
// bearer's admitted access peer therefore does not apply; the access peer
// allowlist still does.
func indirectForwarding(rule rules.PacketRule) bool {
	return rule.PDR.SourceInterface == rules.SourceAccess && rule.FAR.DestinationInterface == rules.DestinationAccess
}

// SendEndMarker ends a GTP-U path the control plane has just moved away from
// (TS 29.281 clause 7.3.2, TS 29.244 clause 5.2.2.3). The rule commit has
// already redirected new packets, so with the scheduler enabled the marker joins
// the bearer's own lane and class queue behind every packet still queued for the
// old tunnel and is the last packet the old peer receives on this path.
func (f *Forwarder) SendEndMarker(upSEID uint64, farID uint32, old rules.FTEID) {
	if old.TEID == 0 || !old.IP.IsValid() {
		return
	}
	matched, ok := f.ruleForFAR(upSEID, farID)
	if !ok {
		return
	}
	wire, err := gtpu.Marshal(gtpu.Header{Version: gtpu.Version, ProtocolType: true, MessageType: gtpu.MessageEndMarker, TEID: old.TEID}, nil)
	if err != nil {
		return
	}
	destination := netip.AddrPortFrom(old.IP, GTPUPort)
	side, workers, scheduler := rules.DestinationAccess, f.access, (*directionScheduler)(nil)
	if matched.FAR.DestinationInterface == rules.DestinationCore {
		side, workers = rules.DestinationCore, f.core
	}
	if f.scheduling != nil {
		scheduler = f.scheduling.downlink
		if side == rules.DestinationCore {
			scheduler = f.scheduling.uplink
		}
	}
	f.metrics.endMarkers.Add(1)
	if scheduler != nil {
		f.queueOutputs(scheduler, []packetOutput{{wire: wire, destination: destination, side: side, started: time.Now(), matched: matched}})
		return
	}
	if len(workers) == 0 {
		return
	}
	if _, err := workers[0].conn.WriteToUDPAddrPort(wire, destination); err != nil {
		f.metrics.droppedPackets.Add(1)
		return
	}
	if side == rules.DestinationAccess {
		f.metrics.accessTXPackets.Add(1)
		f.metrics.accessTXBytes.Add(uint64(len(wire)))
	} else {
		f.metrics.coreTXPackets.Add(1)
		f.metrics.coreTXBytes.Add(uint64(len(wire)))
	}
}

// ruleForFAR finds the packet rule of the PDR that forwards through farID, so
// an End Marker is scheduled in the same lane and class as that bearer's data.
func (f *Forwarder) ruleForFAR(upSEID uint64, farID uint32) (rules.PacketRule, bool) {
	current, ok := f.rules.FindByUPSEID(upSEID)
	if !ok {
		return rules.PacketRule{}, false
	}
	pdrID, found := uint16(0), false
	for id, pdr := range current.PDRs {
		if pdr.FARID == farID && (!found || id < pdrID) {
			pdrID, found = id, true
		}
	}
	if !found {
		return rules.PacketRule{}, false
	}
	return f.rules.LookupByPDR(upSEID, pdrID)
}

// MinimumBufferHold is the shortest operator-configured class hold.
func (f *Forwarder) MinimumBufferHold() time.Duration { return f.buffers.minimumHold }

func (f *Forwarder) FirstBufferedPacket(upSEID uint64, pdrID uint16) time.Time {
	return f.buffers.first(bufferKey{upSEID: upSEID, pdrID: pdrID})
}

func (f *Forwarder) WithFirstBufferedPacket(upSEID uint64, pdrID uint16, first time.Time, write func()) {
	f.buffers.mu.Lock()
	defer f.buffers.mu.Unlock()
	if !first.IsZero() && f.buffers.firstLocked(bufferKey{upSEID: upSEID, pdrID: pdrID}).Equal(first) {
		write()
	}
}

// RememberDeferredReport and ForgetDeferredReport are called by the Sxa
// scheduler while it serializes admissions for this worker.
func (f *Forwarder) RememberDeferredReport(report reporting.Buffered) bool {
	return f.buffers.deferReport(report)
}

func (f *Forwarder) ForgetDeferredReport(admitted reporting.Buffered) {
	f.buffers.forgetReport(admitted)
}

func (f *Forwarder) RetryDeferredReport(offer func(reporting.Buffered) bool) bool {
	report, ok := f.buffers.takeDeferred()
	if !ok {
		return false
	}
	admitted := offer(report)
	f.buffers.mu.Lock()
	f.buffers.recordDeferredResultLocked(admitted)
	f.buffers.mu.Unlock()
	if admitted {
		f.metrics.downlinkReports.Add(1)
	}
	return true
}

// ReofferBufferedReports is used after an authoritative CP replay, or an
// explicit BAR update. Report deadlines are measured from the stored packet.
func (f *Forwarder) ReofferBufferedReports(owned map[uint64]struct{}, includeImmediate bool) {
	if f.reporter == nil {
		return
	}
	for _, key := range f.buffers.ownedKeys(owned) {
		rule, ok := f.rules.LookupByPDR(key.upSEID, key.pdrID)
		if !ok || rule.FAR.ApplyAction != rules.ActionBuffer|rules.ActionNotifyControlPlane ||
			(rule.BAR.DownlinkNotificationDelay == 0 && !includeImmediate) {
			continue
		}
		first := f.buffers.first(key)
		if first.IsZero() {
			continue
		}
		qci := rule.QER.QCI
		if qci == 0 {
			qci = rule.FAR.BARID
		}
		if f.reporter.QueueDownlinkReport(key.upSEID, key.pdrID, qci, rule.QER.ARP, rule.BAR.DownlinkNotificationDelay, first) {
			f.metrics.downlinkReports.Add(1)
		}
	}
}

// DropBufferedPackets applies PFCP DROBU without deleting bearer rules,
// policy meters or fast-path state.
func (f *Forwarder) DropBufferedPackets(upSEID uint64) {
	f.buffers.purgeSession(upSEID)
}

// SessionDeleted discards packets whose PFCP ownership no longer exists.
func (f *Forwarder) SessionDeleted(upSEID uint64) {
	f.policy.deleteSession(upSEID)
	if f.fastPath != nil {
		f.fastPath.SessionDeleted(upSEID)
	}
	f.buffers.purgeSession(upSEID)
}

func (f *Forwarder) flushBuffered(key bufferKey) {
	matched, ok := f.rules.LookupByPDR(key.upSEID, key.pdrID)
	if !ok || matched.FAR.ApplyAction&rules.ActionForward == 0 || matched.FAR.ApplyAction&rules.ActionDrop != 0 || matched.FAR.OuterHeader == nil || matched.FAR.DestinationInterface != rules.DestinationAccess {
		return
	}
	drained := f.buffers.drain(key)
	if len(drained.frames) == 0 {
		return
	}
	destination := netip.AddrPortFrom(matched.FAR.OuterHeader.IP, GTPUPort)
	for index, frame := range drained.frames {
		if len(frame.wire) < 8 {
			f.metrics.droppedPackets.Add(1)
			continue
		}
		// Re-read the FAR for every packet so a concurrent release/handover does
		// not drain the remainder toward an endpoint that has just been removed.
		current, exists := f.rules.LookupByPDR(key.upSEID, key.pdrID)
		if exists && current.FAR.ApplyAction&rules.ActionBuffer != 0 && current.FAR.ApplyAction&rules.ActionDrop == 0 {
			qci := current.QER.QCI
			if qci == 0 {
				qci = current.FAR.BARID
			}
			f.buffers.restore(key, drained.pool, qci, drained.frames[index:])
			return
		}
		if !exists || current.FAR.ApplyAction&rules.ActionForward == 0 || current.FAR.OuterHeader == nil || current.FAR.DestinationInterface != rules.DestinationAccess {
			f.metrics.droppedPackets.Add(1)
			continue
		}
		if f.policy.authorize(current, rules.SourceCore, frame.payloadBytes, time.Now()) != policyAllow {
			f.metrics.droppedPackets.Add(1)
			continue
		}
		destination = netip.AddrPortFrom(current.FAR.OuterHeader.IP, GTPUPort)
		binary.BigEndian.PutUint32(frame.wire[4:8], current.FAR.OuterHeader.TEID)
		started := time.Now()
		if f.scheduling != nil {
			f.queueOutputs(f.scheduling.downlink, []packetOutput{{wire: frame.wire, destination: destination, side: rules.DestinationAccess, outerTOS: frame.outerTOS,
				payloadBytes: frame.payloadBytes, source: rules.SourceCore, started: started, forwarded: true, matched: current}})
			continue
		}
		var err error
		if mark := current.FAR.TransportMark; mark != 0 {
			_, err = udpstats.WriteToS(f.access[0].conn, frame.wire, destination, mark.Apply(frame.outerTOS))
		} else {
			_, err = f.access[0].conn.WriteToUDPAddrPort(frame.wire, destination)
		}
		if err != nil {
			f.metrics.droppedPackets.Add(1)
			continue
		}
		f.metrics.accessTXPackets.Add(1)
		f.metrics.accessTXBytes.Add(uint64(len(frame.wire)))
		f.metrics.forwardedPackets.Add(1)
		f.metrics.forwardedBytes.Add(uint64(frame.payloadBytes))
		f.metrics.downlinkBytes.Add(uint64(frame.payloadBytes))
		f.policy.recordUsage(current, rules.SourceCore, frame.payloadBytes, time.Now())
		f.recordLatency(time.Since(started))
	}
}

func (f *Forwarder) expireBuffers(ctx context.Context) {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			f.buffers.expire(now)
		case <-ctx.Done():
			return
		case <-f.closed:
			return
		}
	}
}

func peerSet(local netip.Addr, peers []netip.Addr) (map[netip.Addr]struct{}, error) {
	out := make(map[netip.Addr]struct{}, len(peers))
	for index, peer := range peers {
		if !pfcp.SameEndpointFamily(local, peer) {
			return nil, fmt.Errorf("invalid address at index %d", index)
		}
		out[peer.Unmap()] = struct{}{}
	}
	return out, nil
}

func (f *Forwarder) peerAllowed(source rules.SourceInterface, peer netip.Addr) bool {
	peer = peer.Unmap()
	var allowed map[netip.Addr]struct{}
	if source == rules.SourceAccess {
		allowed = f.allowedAccess
	} else {
		allowed = f.allowedCore
	}
	if _, ok := allowed[peer]; ok {
		return true
	}
	return source == rules.SourceAccess && slices.ContainsFunc(f.allowedAccessSubnets, func(subnet netip.Prefix) bool { return subnet.Contains(peer) })
}

var latencyBounds = [...]time.Duration{
	10 * time.Microsecond,
	25 * time.Microsecond,
	50 * time.Microsecond,
	100 * time.Microsecond,
	250 * time.Microsecond,
	500 * time.Microsecond,
	time.Millisecond,
	2 * time.Millisecond,
	5 * time.Millisecond,
	10 * time.Millisecond,
	25 * time.Millisecond,
	50 * time.Millisecond,
}

func (f *Forwarder) updateLatencyMax(micros uint64) {
	for current := f.metrics.latencyMaxMicros.Load(); micros > current && !f.metrics.latencyMaxMicros.CompareAndSwap(current, micros); current = f.metrics.latencyMaxMicros.Load() {
	}
}

func latencyBucket(elapsed time.Duration) int {
	for index, bound := range latencyBounds {
		if elapsed <= bound {
			return index
		}
	}
	return len(latencyBounds)
}

func (f *Forwarder) recordLatency(elapsed time.Duration) {
	f.updateLatencyMax(uint64(elapsed / time.Microsecond))
	f.metrics.latencyBuckets[latencyBucket(elapsed)].Add(1)
}

func (f *Forwarder) latencyPercentileMicros(perThousand uint64) uint64 {
	var total uint64
	for index := range f.metrics.latencyBuckets {
		total += f.metrics.latencyBuckets[index].Load()
	}
	if total == 0 {
		return 0
	}
	target := (total*perThousand + 999) / 1000
	var cumulative uint64
	for index, bound := range latencyBounds {
		cumulative += f.metrics.latencyBuckets[index].Load()
		if cumulative >= target {
			return uint64(bound / time.Microsecond)
		}
	}
	return uint64(latencyBounds[len(latencyBounds)-1] / time.Microsecond)
}

func (f *Forwarder) latencyBucketSnapshot() []LatencyBucket {
	out := make([]LatencyBucket, len(f.metrics.latencyBuckets))
	for index := range f.metrics.latencyBuckets {
		upper := uint64(latencyBounds[len(latencyBounds)-1] / time.Microsecond)
		if index < len(latencyBounds) {
			upper = uint64(latencyBounds[index] / time.Microsecond)
		}
		out[index] = LatencyBucket{UpperBoundMicros: upper, Count: f.metrics.latencyBuckets[index].Load()}
	}
	return out
}

// countPathRX counts a received GTP-U message that is not bearer traffic: an
// Echo, an Error Indication or an unsupported type. The directional rx totals
// are socket-level and include these; on the canary 978 Echo packets made the
// uplink look 65 % lossy.
func (f *Forwarder) countPathRX(source rules.SourceInterface) {
	if source == rules.SourceAccess {
		f.metrics.accessPathRX.Add(1)
	} else {
		f.metrics.corePathRX.Add(1)
	}
}
