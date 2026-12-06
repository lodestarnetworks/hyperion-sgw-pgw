// Package dataplane implements the portable PGW-U S5-U to SGi forwarding path.
package dataplane

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpucontrol/echo"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpuecn"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const (
	GTPUPort                 uint16 = 2152
	defaultSocketBufferBytes        = 16 * 1024 * 1024
	defaultMaxPacketSize            = 65_535
	defaultLinkMTU                  = 1400
)

type Config struct {
	ECN                gtpuecn.Profile
	InterSGWEndMarkers bool
	S5                 netip.AddrPort
	AllowedSGWPeers    []netip.Addr
	TunnelName         string
	SocketBufferBytes  int
	MaxPacketSize      int
	PacketBatchSize    int
	LinkMTU            uint32
	TUNTXQueueLength   uint16
	Workers            int
	QERBurstDuration   time.Duration
}

type Counters struct {
	ECNDecapDrops, ECNDecapMarked, ECNDecapUnexpected                                                                                                                 uint64
	S5SocketDrops                                                                                                                                                     uint64
	PathEchoSent, PathEchoRetries, PathEchoReplies, PathEchoFailures, PathEchoRecoveries, PathEchoDown, PathReportAcknowledged, PathReportFailed, PathEchoWriteErrors uint64
	ErrorIndications                                                                                                                                                  uint64
	ErrorIndicationsReceived                                                                                                                                          uint64
	ErrorIndicationsUnmatched                                                                                                                                         uint64
	WorkerUplinkPackets, WorkerDownlinkPackets                                                                                                                        []uint64
	UplinkPackets                                                                                                                                                     uint64
	DownlinkPackets                                                                                                                                                   uint64
	UplinkRXPackets                                                                                                                                                   uint64
	UplinkRXBytes                                                                                                                                                     uint64
	UplinkTXPackets                                                                                                                                                   uint64
	UplinkTXBytes                                                                                                                                                     uint64
	DownlinkRXPackets                                                                                                                                                 uint64
	DownlinkRXBytes                                                                                                                                                   uint64
	DownlinkTXPackets                                                                                                                                                 uint64
	DownlinkTXBytes                                                                                                                                                   uint64
	DefaultUplinkPackets                                                                                                                                              uint64
	DefaultUplinkBytes                                                                                                                                                uint64
	DefaultDownlinkPackets                                                                                                                                            uint64
	DefaultDownlinkBytes                                                                                                                                              uint64
	QCI1UplinkPackets                                                                                                                                                 uint64
	QCI1UplinkBytes                                                                                                                                                   uint64
	QCI1DownlinkPackets                                                                                                                                               uint64
	QCI1DownlinkBytes                                                                                                                                                 uint64
	QCI1RoutePackets                                                                                                                                                  uint64
	ActiveTFTFilters                                                                                                                                                  uint64
	ActiveQCI1Sessions                                                                                                                                                uint64
	ActiveQCI1Contexts                                                                                                                                                uint64
	TFTSyncErrors                                                                                                                                                     uint64
	ForwardedPackets                                                                                                                                                  uint64
	ForwardedBytes                                                                                                                                                    uint64
	UplinkBytes                                                                                                                                                       uint64
	DownlinkBytes                                                                                                                                                     uint64
	DroppedPackets                                                                                                                                                    uint64
	UnknownTEIDs                                                                                                                                                      uint64
	TFTUnmatched                                                                                                                                                      uint64
	FragmentDrops                                                                                                                                                     uint64
	UnknownUEAddresses                                                                                                                                                uint64
	UnauthorizedPeers                                                                                                                                                 uint64
	MalformedGTP                                                                                                                                                      uint64
	SGIRouterSolicitations                                                                                                                                            uint64
	MalformedIP                                                                                                                                                       uint64
	SpoofedSources                                                                                                                                                    uint64
	ClosedGates                                                                                                                                                       uint64
	// QuotaExhausted counts packets refused by the quota gate, including
	// credit currently reserved for in-flight packets or lost on recovery.
	QuotaExhausted       uint64
	QERGateDrops         uint64
	QERRateDrops         uint64
	URRMeteredPackets    uint64
	URRMeteredBytes      uint64
	URRThresholdEvents   uint64
	URRActiveMeters      uint64
	WriteErrors          uint64
	QueueFullDrops       uint64
	EchoRequests         uint64
	EndMarkers           uint64
	P50LatencyMicros     uint64
	P95LatencyMicros     uint64
	P99LatencyMicros     uint64
	P999LatencyMicros    uint64
	MaxLatencyMicros     uint64
	LatencyBuckets       []LatencyBucket
	RecoveredGTPLinks    uint64
	RecoveredFirewalls   uint64
	RecoveredPolicyRules uint64
	// FastPath is the kernel accelerator's share; zero without one.
	FastPath FastPathCounters
}

type LatencyBucket struct {
	UpperBoundMicros uint64
	Count            uint64
}

type counterSet struct {
	ecnDecapDrops, ecnDecapMarked, ecnDecapUnexpected atomic.Uint64

	s5SocketDrops      atomic.Uint64
	errorIndications   atomic.Uint64
	uplinkPackets      atomic.Uint64
	downlinkPackets    atomic.Uint64
	uplinkRXBytes      atomic.Uint64
	uplinkTXPackets    atomic.Uint64
	uplinkTXBytes      atomic.Uint64
	downlinkRXBytes    atomic.Uint64
	downlinkTXPackets  atomic.Uint64
	downlinkTXBytes    atomic.Uint64
	forwardedPackets   atomic.Uint64
	forwardedBytes     atomic.Uint64
	uplinkBytes        atomic.Uint64
	downlinkBytes      atomic.Uint64
	droppedPackets     atomic.Uint64
	unknownTEIDs       atomic.Uint64
	tftUnmatched       atomic.Uint64
	unknownUEAddresses atomic.Uint64
	unauthorizedPeers  atomic.Uint64
	malformedGTP       atomic.Uint64
	malformedIP        atomic.Uint64
	spoofedSources     atomic.Uint64
	closedGates        atomic.Uint64
	quotaExhausted     atomic.Uint64
	writeErrors        atomic.Uint64
	echoRequests       atomic.Uint64
	endMarkers         atomic.Uint64
	latencyBuckets     [13]atomic.Uint64
	latencyMaxMicros   atomic.Uint64

	sgiRouterSolicitations    atomic.Uint64
	errorIndicationsReceived  atomic.Uint64
	errorIndicationsUnmatched atomic.Uint64
}

type packetDevice interface {
	io.ReadWriteCloser
	Name() string
}

type portableWorker struct {
	normalECNPeers   map[netip.Addr]struct{}
	fencedDownlink   bool
	reader           *udpstats.Reader
	conn             *net.UDPConn
	tun              packetDevice
	uplink, downlink atomic.Uint64
}

type Forwarder struct {
	decapsulateECN   bool
	packetBatchSize  int
	endMarkerEnabled bool
	switchGates      sync.Map // UP-SEID -> *sync.RWMutex, lifetime bound to the session
	pathEchoes       map[netip.Addr]*echo.Probe[netip.Addr]
	probeStats       echo.Stats
	workers          []*portableWorker
	tun              packetDevice
	rules            *rules.Store
	allowed          map[netip.Addr]struct{}
	maxSize          int
	linkMTU          uint32
	localIP          netip.Addr
	guardError       func(func(uint64))
	outgoingErrors   gtpucontrol.PeerLimit
	extensions       gtpucontrol.ExtensionNotifier
	incomingErrors   gtpucontrol.PeerLimit
	errorReporter    ErrorReporter
	localPort        uint16
	sendErrorGTP     func([]byte, netip.AddrPort) error
	sendGTP          func([]byte, netip.AddrPort, pfcp.TransportMark) error
	policy           *policyEngine
	fastPath         FastPath

	routers   sync.Map // UP-SEID -> per-bearer IPv6 advertisement schedule
	metrics   counterSet
	closed    chan struct{}
	closeOnce sync.Once
}

func Listen(config Config, store *rules.Store) (*Forwarder, error) {
	if store == nil {
		return nil, errors.New("pgwu dataplane: nil rule store")
	}
	if !pfcp.EndpointAddress(config.S5.Addr()) || config.S5.Port() == 0 {
		return nil, errors.New("pgwu dataplane: S5-U bind address is required")
	}
	if config.InterSGWEndMarkers && config.S5.Port() != GTPUPort {
		return nil, errors.New("pgwu dataplane: End Markers require the assigned S5-U address on UDP/2152")
	}
	if len(config.AllowedSGWPeers) == 0 {
		return nil, errors.New("pgwu dataplane: at least one allowed SGW-U peer is required")
	}
	if config.SocketBufferBytes < 0 || config.SocketBufferBytes > 1<<30 {
		return nil, errors.New("pgwu dataplane: socket buffer bytes must be between 0 and 1073741824")
	}
	if config.SocketBufferBytes == 0 {
		config.SocketBufferBytes = defaultSocketBufferBytes
	}
	if config.MaxPacketSize < 0 || config.MaxPacketSize > 65_535 {
		return nil, errors.New("pgwu dataplane: max packet size must be between 0 and 65535")
	}
	if config.MaxPacketSize == 0 {
		config.MaxPacketSize = defaultMaxPacketSize
	}
	if config.MaxPacketSize < 1500 {
		return nil, errors.New("pgwu dataplane: max packet size must be at least 1500")
	}
	if config.LinkMTU == 0 {
		config.LinkMTU = defaultLinkMTU
	}
	if config.LinkMTU < 1280 || config.LinkMTU > 1452 {
		return nil, errors.New("pgwu dataplane: LTE link MTU must be between 1280 and 1452")
	}
	if err := config.ECN.Validate(config.AllowedSGWPeers); err != nil {
		return nil, err
	}
	var normalPeers map[netip.Addr]struct{}
	if len(config.ECN.NormalSGWUPeers) > 0 {
		normalPeers = make(map[netip.Addr]struct{}, len(config.ECN.NormalSGWUPeers))
		for _, peer := range config.ECN.NormalSGWUPeers {
			normalPeers[peer] = struct{}{}
		}
	}
	allowed, err := peerSet(config.S5.Addr(), config.AllowedSGWPeers)
	if err != nil {
		return nil, err
	}
	if config.Workers == 0 {
		config.Workers = 1
	}
	if config.Workers < 1 || config.Workers > 16 || config.Workers&(config.Workers-1) != 0 {
		return nil, errors.New("pgwu dataplane: workers must be 1, 2, 4, 8 or 16")
	}
	if config.PacketBatchSize == 0 {
		config.PacketBatchSize = 1
	}
	if config.PacketBatchSize < 1 || config.PacketBatchSize > 64 {
		return nil, errors.New("pgwu dataplane: GTP-U receive batch size must be between 1 and 64")
	}
	f := &Forwarder{decapsulateECN: config.ECN.Decapsulate, endMarkerEnabled: config.InterSGWEndMarkers, packetBatchSize: config.PacketBatchSize, localIP: config.S5.Addr(), rules: store, allowed: allowed, maxSize: config.MaxPacketSize, linkMTU: config.LinkMTU, policy: newPolicyEngine(config.QERBurstDuration), closed: make(chan struct{})}
	for i := 0; i < config.Workers; i++ {
		w := &portableWorker{normalECNPeers: normalPeers, fencedDownlink: config.InterSGWEndMarkers}
		f.workers = append(f.workers, w)
		if w.conn, err = udpstats.ListenGTPWorker(config.S5, config.Workers); err == nil {
			err = w.conn.SetReadBuffer(config.SocketBufferBytes)
		}
		if err == nil {
			err = w.conn.SetWriteBuffer(config.SocketBufferBytes)
		}
		if err == nil {
			w.reader, err = udpstats.NewReader(w.conn)
			if err == nil && config.ECN.Decapsulate {
				err = w.reader.EnableReceiveTOS()
			}
		}
		if err == nil {
			w.tun, err = openPacketDevice(config.TunnelName, config.LinkMTU, config.TUNTXQueueLength, config.Workers > 1, i == 0)
		}
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("pgwu dataplane: configure worker %d: %w", i, err)
		}
	}
	if config.Workers > 1 {
		if err := udpstats.SteerGTPTunnels(f.workers[0].conn, config.Workers); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("pgwu dataplane: steer GTP workers: %w", err)
		}
	}
	f.tun = f.workers[0].tun
	f.sendGTP = f.workers[0].send
	f.sendErrorGTP = func(wire []byte, peer netip.AddrPort) error {
		return udpstats.SendControl(f.workers[0].conn, wire, peer)
	}
	f.localPort = config.S5.Port()
	return f, nil
}
func (w *portableWorker) send(packet []byte, destination netip.AddrPort, mark pfcp.TransportMark) error {
	var ecn uint8
	if w.normalECNPeers != nil {
		if _, ok := w.normalECNPeers[destination.Addr().Unmap()]; ok {
			ecn = outgoingECN(packet)
		}
	}
	tos := mark.Apply(ecn)
	if w.fencedDownlink {
		return udpstats.TryWriteToS(w.conn, packet, destination, tos)
	}
	if mark != 0 || ecn != 0 {
		_, err := udpstats.WriteToS(w.conn, packet, destination, tos)
		return err
	}
	_, err := w.conn.WriteToUDPAddrPort(packet, destination)
	return err
}
func (f *Forwarder) S5Addr() netip.AddrPort {
	return f.workers[0].conn.LocalAddr().(*net.UDPAddr).AddrPort()
}
func (f *Forwarder) TunnelName() string { return f.tun.Name() }
func (f *Forwarder) Serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var probes sync.WaitGroup
	defer func() { cancel(); probes.Wait() }()
	for _, p := range f.pathEchoes {
		p.Start(ctx, &probes)
	}

	go f.advertiseIPv6(ctx)
	loops := 2 * len(f.workers)
	errCh := make(chan error, loops)
	for _, w := range f.workers {
		go func() { errCh <- f.readGTP(w) }()
		go func() { errCh <- f.readTunnel(w) }()
	}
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
	if errors.Is(first, net.ErrClosed) || errors.Is(first, osErrClosed) {
		return nil
	}
	return first
}
func (f *Forwarder) Close() error {
	var result error
	f.closeOnce.Do(func() {
		close(f.closed)
		// Detach the kernel accelerator first so traffic returns to the
		// portable sockets before they close.
		if f.fastPath != nil {
			result = errors.Join(result, f.fastPath.Close())
		}
		for _, w := range f.workers {
			if w.conn != nil {
				if err := w.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					result = errors.Join(result, err)
				}
			}
			if w.tun != nil {
				if err := w.tun.Close(); err != nil && !errors.Is(err, osErrClosed) {
					result = errors.Join(result, err)
				}
			}
		}
	})
	return result
}

func (f *Forwarder) Counters() Counters {
	var pathsDown uint64
	for _, probe := range f.pathEchoes {
		if probe.Down() {
			pathsDown++
		}
	}

	policy := f.policy.counters()
	up, down := make([]uint64, len(f.workers)), make([]uint64, len(f.workers))
	for i, w := range f.workers {
		up[i], down[i] = w.uplink.Load(), w.downlink.Load()
	}
	var fast FastPathCounters
	if f.fastPath != nil {
		fast = f.fastPath.Counters()
	}
	counters := Counters{FastPath: fast, ECNDecapUnexpected: f.metrics.ecnDecapUnexpected.Load(), ECNDecapDrops: f.metrics.ecnDecapDrops.Load(), ECNDecapMarked: f.metrics.ecnDecapMarked.Load(), S5SocketDrops: f.metrics.s5SocketDrops.Load(), PathEchoDown: pathsDown, PathEchoSent: f.probeStats.Sent.Load(), PathEchoRetries: f.probeStats.Retries.Load(), PathEchoReplies: f.probeStats.Replies.Load(), PathEchoFailures: f.probeStats.Failures.Load(), PathEchoRecoveries: f.probeStats.Recoveries.Load(), PathReportAcknowledged: f.probeStats.ReportsAck.Load(), PathReportFailed: f.probeStats.ReportsFailed.Load(), PathEchoWriteErrors: f.probeStats.WriteErrors.Load(), ErrorIndications: f.metrics.errorIndications.Load(), WorkerUplinkPackets: up, WorkerDownlinkPackets: down,
		UplinkPackets: f.metrics.uplinkPackets.Load(), DownlinkPackets: f.metrics.downlinkPackets.Load(),
		UplinkRXPackets: f.metrics.uplinkPackets.Load(), UplinkRXBytes: f.metrics.uplinkRXBytes.Load(),
		UplinkTXPackets: f.metrics.uplinkTXPackets.Load(), UplinkTXBytes: f.metrics.uplinkTXBytes.Load(),
		DownlinkRXPackets: f.metrics.downlinkPackets.Load(), DownlinkRXBytes: f.metrics.downlinkRXBytes.Load(),
		DownlinkTXPackets: f.metrics.downlinkTXPackets.Load(), DownlinkTXBytes: f.metrics.downlinkTXBytes.Load(),
		ForwardedPackets: f.metrics.forwardedPackets.Load(), ForwardedBytes: f.metrics.forwardedBytes.Load(),
		UplinkBytes: f.metrics.uplinkBytes.Load(), DownlinkBytes: f.metrics.downlinkBytes.Load(),
		DroppedPackets: f.metrics.droppedPackets.Load(), UnknownTEIDs: f.metrics.unknownTEIDs.Load(),
		TFTUnmatched:       f.metrics.tftUnmatched.Load(),
		UnknownUEAddresses: f.metrics.unknownUEAddresses.Load(), UnauthorizedPeers: f.metrics.unauthorizedPeers.Load(),
		MalformedGTP: f.metrics.malformedGTP.Load(), MalformedIP: f.metrics.malformedIP.Load(),
		SGIRouterSolicitations: f.metrics.sgiRouterSolicitations.Load(),
		SpoofedSources:         f.metrics.spoofedSources.Load(), ClosedGates: f.metrics.closedGates.Load(),
		QuotaExhausted: f.metrics.quotaExhausted.Load(),
		QERGateDrops:   policy.QERGateDrops, QERRateDrops: policy.QERRateDrops,
		URRMeteredPackets: policy.URRMeteredPackets, URRMeteredBytes: policy.URRMeteredBytes,
		URRThresholdEvents: policy.URRThresholdEvents, URRActiveMeters: policy.URRActiveMeters,
		WriteErrors: f.metrics.writeErrors.Load(), EchoRequests: f.metrics.echoRequests.Load(),
		EndMarkers:       f.metrics.endMarkers.Load(),
		P50LatencyMicros: f.latencyPercentileMicros(500), P95LatencyMicros: f.latencyPercentileMicros(950),
		P99LatencyMicros: f.latencyPercentileMicros(990), P999LatencyMicros: f.latencyPercentileMicros(999),
		MaxLatencyMicros: f.metrics.latencyMaxMicros.Load(), LatencyBuckets: f.latencyBucketSnapshot(),
		ErrorIndicationsReceived: f.metrics.errorIndicationsReceived.Load(), ErrorIndicationsUnmatched: f.metrics.errorIndicationsUnmatched.Load(),
	}
	foldFastPath(&counters, fast)
	return counters
}

// foldFastPath adds the kernel fast path's traffic to the PGW-U totals in the
// portable counters' own units, so dashboards and alerts keep their meaning
// whichever path forwarded a packet. RX uplink and TX downlink bytes include
// the 8-byte GTP-U header; the others count the inner IP packet.
func foldFastPath(c *Counters, fast FastPathCounters) {
	const gtpHeader = 8
	c.UplinkPackets += fast.UplinkPackets
	c.UplinkRXPackets += fast.UplinkPackets
	c.UplinkRXBytes += fast.UplinkBytes + gtpHeader*fast.UplinkPackets
	c.UplinkTXPackets += fast.UplinkPackets
	c.UplinkTXBytes += fast.UplinkBytes
	c.DownlinkPackets += fast.DownlinkPackets
	c.DownlinkRXPackets += fast.DownlinkPackets
	c.DownlinkRXBytes += fast.DownlinkBytes
	c.DownlinkTXPackets += fast.DownlinkPackets
	c.DownlinkTXBytes += fast.DownlinkBytes + gtpHeader*fast.DownlinkPackets
	c.ForwardedPackets += fast.UplinkPackets + fast.DownlinkPackets
	c.ForwardedBytes += fast.UplinkBytes + fast.DownlinkBytes
	c.UplinkBytes += fast.UplinkBytes
	c.DownlinkBytes += fast.DownlinkBytes
	c.QERRateDrops += fast.RateDrops
	c.DroppedPackets += fast.RateDrops + fast.RewriteErrors
	c.ECNDecapMarked += fast.ECNDecapMarked
	c.ECNDecapUnexpected += fast.ECNDecapUnexpected
}

func (f *Forwarder) readGTP(w *portableWorker) error {
	batch, err := w.reader.NewBatch(f.packetBatchSize, f.maxSize)
	if err != nil {
		return err
	}
	for {
		n, dropped, err := w.reader.ReadBatch(batch)
		if err != nil {
			return err
		}
		if dropped != 0 {
			f.metrics.s5SocketDrops.Add(dropped)
			f.metrics.droppedPackets.Add(dropped)
		}
		w.uplink.Add(uint64(n))
		f.metrics.uplinkPackets.Add(uint64(n))
		var bytes uint64
		for i := range n {
			d := &batch.Datagrams[i]
			bytes += uint64(d.N)
			f.handleGTPTo(w.tun, netip.AddrPortFrom(d.Peer.Addr().Unmap(), d.Peer.Port()), d.Buffer[:d.N], d.TOS)
		}
		f.metrics.uplinkRXBytes.Add(bytes)
	}
}

func (f *Forwarder) readTunnel(w *portableWorker) error {
	buffer := make([]byte, f.maxSize)
	gtpBuffer := make([]byte, f.maxSize+8)
	for {
		n, err := w.tun.Read(buffer)
		if err != nil {
			return err
		}
		f.metrics.downlinkPackets.Add(1)
		f.metrics.downlinkRXBytes.Add(uint64(n))
		w.downlink.Add(1)
		f.handleTunnelInto(buffer[:n], gtpBuffer, w.send)
	}
}

func (f *Forwarder) handleGTP(peer netip.AddrPort, packet []byte) {
	f.handleGTPTo(f.tun, peer, packet, 0)
}
func (f *Forwarder) handleGTPTo(tun packetDevice, peer netip.AddrPort, packet []byte, outerDS uint8) {
	started := time.Now()
	if _, ok := f.allowed[peer.Addr().Unmap()]; !ok {
		f.drop(&f.metrics.unauthorizedPeers)
		return
	}
	header, payload, err := gtpu.ParseForForwarding(packet)
	if err != nil || header.FrameLength != len(packet) {
		f.drop(&f.metrics.malformedGTP)
		return
	}
	if kind := header.UnsupportedRequiredExtension(false); kind != 0 {
		f.metrics.droppedPackets.Add(1)
		if wire := f.extensions.ForRejected(header.MessageType, kind, peer.Addr()); wire != nil {
			if err := f.sendGTP(wire, netip.AddrPortFrom(peer.Addr(), GTPUPort), 0); err != nil {
				f.drop(&f.metrics.writeErrors)
			}
		}
		return
	}
	switch header.MessageType {
	case gtpu.MessageSupportedExtensionHeaders:
		// Our only locally originated extension is optional (UDP Port in Error Indication).
		return
	case gtpu.MessageEchoRequest:
		if !gtpu.ValidEchoRequest(header, payload) {
			f.drop(&f.metrics.malformedGTP)
			return
		}
		f.metrics.echoRequests.Add(1)
		response, err := gtpu.Marshal(gtpu.Header{
			Version: gtpu.Version, ProtocolType: true, Sequence: true,
			MessageType: gtpu.MessageEchoResponse, SequenceNumber: header.SequenceNumber,
		}, []byte{14, 0})
		if err == nil && f.sendGTP(response, peer, 0) != nil {
			f.drop(&f.metrics.writeErrors)
		}
		return
	case gtpu.MessageEchoResponse:
		if probe := f.pathEchoes[peer.Addr().Unmap()]; probe != nil && peer.Port() == 2152 && gtpu.ValidEchoResponse(header, payload) {
			probe.Reply(header.SequenceNumber, time.Now())
		}
		return
	case gtpu.MessageEndMarker:
		f.metrics.endMarkers.Add(1)
		return
	case gtpu.MessageErrorIndication:
		f.receiveError(peer, header, payload)
		return
	case gtpu.MessageGPDU:
	default:
		f.drop(&f.metrics.malformedGTP)
		return
	}
	inner, valid := gtpv2.ParseIPPacket(payload)
	if !valid || inner.Length != len(payload) {
		f.drop(&f.metrics.malformedIP)
		return
	}
	current, ok := f.rules.LookupUplinkPacket(header.TEID, payload)
	if !ok {
		if _, known := f.rules.LookupUplink(header.TEID); known {
			f.drop(&f.metrics.tftUnmatched)
		} else {
			f.drop(&f.metrics.unknownTEIDs)
			if header.TEID != 0 {
				f.sendUnknown(peer, header.TEID)
			}
		}
		return
	}
	if peer.Addr().Unmap() != current.Remote.IP.Unmap() {
		f.drop(&f.metrics.unauthorizedPeers)
		return
	}
	if inner.Source.Is6() && (inner.Destination.IsMulticast() || inner.Destination.IsLinkLocalUnicast() || isNeighborDiscovery(inner, payload)) {
		if !f.handleNeighborDiscovery(current, inner, payload, outerDS) {
			f.drop(&f.metrics.malformedIP)
		}
		return
	}
	if !usableInner(inner.Source) || !usableInner(inner.Destination) {
		f.drop(&f.metrics.malformedIP)
		return
	}
	if (!inner.Source.Is4() || inner.Source != current.UEIPv4) && !current.UEIPv6Prefix.Contains(inner.Source) {
		f.drop(&f.metrics.spoofedSources)
		return
	}
	var changed bool
	if f.decapsulateECN {
		var forward bool
		changed, forward = f.applyECN(payload, inner.TrafficClass, outerDS)
		if !forward {
			return
		}
	}
	if current.QuotaURRID != 0 {
		gate, ok := f.switchGate(current.UPSEID)
		if !ok {
			f.drop(&f.metrics.quotaExhausted)
			return
		}
		gate.RLock()
		defer gate.RUnlock()
		if !current.Current() {
			f.drop(&f.metrics.quotaExhausted)
			return
		}
	}
	switch f.policy.authorize(current, true, len(payload), time.Now()) {
	case policyGateClosed:
		f.drop(&f.metrics.closedGates)
		return
	case policyRateExceeded:
		f.metrics.droppedPackets.Add(1)
		return
	}
	var reservation quotaReservation
	if current.QuotaURRID != 0 {
		var granted bool
		reservation, granted = f.policy.reserveQuota(current, true, len(payload), time.Now())
		if !granted {
			f.drop(&f.metrics.quotaExhausted)
			return
		}
	}
	written, err := tun.Write(payload)
	delivered := err == nil && written == len(payload)
	if reservation.state != nil {
		reservation.finish(delivered, time.Now())
	}
	if !delivered {
		f.drop(&f.metrics.writeErrors)
		return
	}
	if changed {
		f.metrics.ecnDecapMarked.Add(1)
	}
	f.metrics.uplinkTXPackets.Add(1)
	f.metrics.uplinkTXBytes.Add(uint64(len(payload)))
	f.policy.recordUsage(current, true, len(payload), time.Now())
	f.forwarded(len(payload), true, time.Since(started))
}

func (f *Forwarder) handleTunnel(packet []byte) {
	f.handleTunnelInto(packet, make([]byte, len(packet)+8), f.sendGTP)
}

func (f *Forwarder) handleTunnelInto(packet, gtpBuffer []byte, send func([]byte, netip.AddrPort, pfcp.TransportMark) error) {
	started := time.Now()
	inner, valid := gtpv2.ParseIPPacket(packet)
	if !valid || inner.Length != len(packet) {
		f.drop(&f.metrics.malformedIP)
		return
	}
	if !usableInner(inner.Source) || !usableInner(inner.Destination) || isNeighborDiscovery(inner, packet) {
		if validSGIRouterSolicitation(inner, packet) {
			f.drop(&f.metrics.sgiRouterSolicitations)
		} else {
			f.drop(&f.metrics.malformedIP)
		}
		return
	}
	current, ok := f.rules.LookupDownlinkPacket(inner.Destination, packet)
	if !ok {
		f.drop(&f.metrics.unknownUEAddresses)
		return
	}
	if f.endMarkerEnabled || current.QuotaURRID != 0 {
		gate, ok := f.switchGate(current.UPSEID)
		if !ok {
			f.drop(&f.metrics.unknownUEAddresses)
			return
		}
		gate.RLock()
		defer gate.RUnlock()
		if !current.Current() {
			// A switch committed between classification and acquiring the gate.
			// Reclassify only within the PDN that owns this gate.
			id := current.UPSEID
			current, ok = f.rules.LookupDownlinkPacket(inner.Destination, packet)
			if !ok || current.UPSEID != id {
				f.drop(&f.metrics.unknownUEAddresses)
				return
			}
		}
	}
	switch f.policy.authorize(current, false, len(packet), time.Now()) {
	case policyGateClosed:
		f.drop(&f.metrics.closedGates)
		return
	case policyRateExceeded:
		f.metrics.droppedPackets.Add(1)
		return
	}
	n, err := gtpu.MarshalTo(gtpBuffer, gtpu.Header{
		Version: gtpu.Version, ProtocolType: true, MessageType: gtpu.MessageGPDU, TEID: current.Remote.TEID,
	}, packet)
	if err != nil {
		f.drop(&f.metrics.malformedGTP)
		return
	}
	var reservation quotaReservation
	if current.QuotaURRID != 0 {
		var granted bool
		reservation, granted = f.policy.reserveQuota(current, false, len(packet), time.Now())
		if !granted {
			f.drop(&f.metrics.quotaExhausted)
			return
		}
	}
	err = send(gtpBuffer[:n], netip.AddrPortFrom(current.Remote.IP, GTPUPort), current.DownlinkMark)
	if reservation.state != nil {
		reservation.finish(err == nil, time.Now())
	}
	if err != nil {
		f.drop(&f.metrics.writeErrors)
		return
	}
	f.metrics.downlinkTXPackets.Add(1)
	f.metrics.downlinkTXBytes.Add(uint64(n))
	f.policy.recordUsage(current, false, len(packet), time.Now())
	f.forwarded(len(packet), false, time.Since(started))
}

// ReconcileSession and DeleteSession implement rules.Observer for portable
// token-bucket and usage-meter lifecycle.
func (f *Forwarder) ReconcileSession(current rules.Session) {
	if f.endMarkerEnabled || current.HasQuota() {
		if _, exists := f.switchGates.Load(current.UPSEID); !exists {
			f.switchGates.LoadOrStore(current.UPSEID, new(sync.RWMutex))
		}
	}
	f.policy.reconcileSession(current)
	f.policy.reconcileQuotas(current, time.Now())
	if f.fastPath != nil {
		if current.HasQuota() {
			f.fastPath.DeleteSession(current.UPSEID)
		} else {
			f.fastPath.ReconcileSession(current)
		}
	}
	if current.UEIPv6Prefix.IsValid() {
		f.routers.LoadOrStore(current.UPSEID, &routerLease{teid: current.Local.TEID})
	}
}
func (f *Forwarder) DeleteSession(upSEID uint64) {
	f.switchGates.Delete(upSEID)
	f.policy.deleteSession(upSEID)
	if f.fastPath != nil {
		f.fastPath.DeleteSession(upSEID)
	}
	f.routers.Delete(upSEID)
}

// Usage merges the kernel fast path's URR volume into the portable meters, so
// PFCP usage reports carry one total per bearer whichever path forwarded it.
func (f *Forwarder) Usage() []UsageMeasurement {
	var kernel []FastPathUsage
	if f.fastPath != nil {
		kernel = f.fastPath.Usage()
	}
	out := f.policy.usageSnapshotWith(kernel)
	return append(out, f.policy.quotaSnapshot(0, time.Now())...)
}

// SessionUsage measures one session's URRs, both paths merged, for the
// usage reports of a Query URR or a Session Deletion Response.
func (f *Forwarder) SessionUsage(upSEID uint64) []UsageMeasurement {
	var kernel []FastPathUsage
	switch fast := f.fastPath.(type) {
	case nil:
	case sessionUsageFastPath:
		kernel = fast.SessionUsage(upSEID)
	default:
		kernel = fast.Usage()
	}
	out := f.policy.sessionUsageWith(upSEID, kernel)
	return append(out, f.policy.quotaSnapshot(upSEID, time.Now())...)
}

func (f *Forwarder) drop(reason *atomic.Uint64) {
	reason.Add(1)
	f.metrics.droppedPackets.Add(1)
}

func (f *Forwarder) forwarded(payloadBytes int, uplink bool, elapsed time.Duration) {
	f.metrics.forwardedPackets.Add(1)
	f.metrics.forwardedBytes.Add(uint64(payloadBytes))
	if uplink {
		f.metrics.uplinkBytes.Add(uint64(payloadBytes))
	} else {
		f.metrics.downlinkBytes.Add(uint64(payloadBytes))
	}
	f.recordLatency(elapsed)
}

func usableInner(a netip.Addr) bool {
	if a.Is4() {
		return !a.IsUnspecified() && !a.IsMulticast()
	}
	return a.Is6() && a.IsGlobalUnicast() && !a.Is4In6()
}

func peerSet(local netip.Addr, peers []netip.Addr) (map[netip.Addr]struct{}, error) {
	out := make(map[netip.Addr]struct{}, len(peers))
	for index, peer := range peers {
		if !pfcp.SameEndpointFamily(local, peer) {
			return nil, fmt.Errorf("pgwu dataplane: SGW peer %d does not match the S5-U socket family", index)
		}
		out[peer.Unmap()] = struct{}{}
	}
	return out, nil
}

var latencyBounds = [...]time.Duration{
	10 * time.Microsecond, 25 * time.Microsecond, 50 * time.Microsecond,
	100 * time.Microsecond, 250 * time.Microsecond, 500 * time.Microsecond,
	time.Millisecond, 2 * time.Millisecond, 5 * time.Millisecond,
	10 * time.Millisecond, 25 * time.Millisecond, 50 * time.Millisecond,
}

func (f *Forwarder) recordLatency(elapsed time.Duration) {
	micros := uint64(elapsed / time.Microsecond)
	for current := f.metrics.latencyMaxMicros.Load(); micros > current && !f.metrics.latencyMaxMicros.CompareAndSwap(current, micros); current = f.metrics.latencyMaxMicros.Load() {
	}
	for index, bound := range latencyBounds {
		if elapsed <= bound {
			f.metrics.latencyBuckets[index].Add(1)
			return
		}
	}
	f.metrics.latencyBuckets[len(f.metrics.latencyBuckets)-1].Add(1)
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
