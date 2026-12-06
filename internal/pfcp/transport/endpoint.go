// Package transport provides bounded PFCP/UDP delivery and transaction handling.
package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstartup"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/responsecache"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	ErrClosed               = errors.New("pfcp transport: endpoint closed")
	ErrTimeout              = errors.New("pfcp transport: transaction timed out")
	ErrUnsupportedRequest   = errors.New("pfcp transport: unsupported request type")
	ErrTransactionCollision = errors.New("pfcp transport: transaction collision")
)

const maxInflightResponseReplays = 8

type Config struct {
	DSCP              uint8
	RetransmitTimeout time.Duration
	MaxRetransmits    int
	MaxWorkers        int
	ResponseCacheSize int
	ResponseCacheTTL  time.Duration
	SocketBufferBytes int
}

func DefaultConfig() Config {
	return Config{
		RetransmitTimeout: time.Second,
		MaxRetransmits:    3,
		MaxWorkers:        128,
		ResponseCacheSize: 2048,
		ResponseCacheTTL:  30 * time.Second,
		SocketBufferBytes: 4 << 20,
	}
}

type Handler func(context.Context, netip.AddrPort, pfcp.Message) (*pfcp.Message, error)

type Counters struct {
	Received           uint64
	Sent               uint64
	Malformed          uint64
	Retransmitted      uint64
	TimedOut           uint64
	CacheHits          uint64
	WorkerDrops        uint64
	SocketDrops        uint64
	InflightDuplicates uint64
	InflightReplays    uint64
}

type counterSet struct {
	received           atomic.Uint64
	sent               atomic.Uint64
	malformed          atomic.Uint64
	retransmitted      atomic.Uint64
	timedOut           atomic.Uint64
	cacheHits          atomic.Uint64
	workerDrops        atomic.Uint64
	socketDrops        atomic.Uint64
	inflightDuplicates atomic.Uint64
	inflightReplays    atomic.Uint64
}

type transactionKey struct {
	peer     netip.AddrPort
	sequence uint32
}

type requestKey struct {
	transactionKey
	nodeReportEpoch uint64
	typ             uint8
}

type inflightRequest struct {
	replays int
}

type receivedRequest struct {
	key     requestKey
	message pfcp.Message
}

type Endpoint struct {
	conn            *net.UDPConn
	reader          *udpstats.Reader
	handler         Handler
	config          Config
	next            atomic.Uint32
	nodeReportEpoch atomic.Uint64

	pendingMu sync.Mutex
	pending   map[transactionKey]pendingTransaction

	cache         *responsecache.Cache[requestKey]
	inflightMu    sync.Mutex
	inflight      map[requestKey]*inflightRequest
	activeWorkers int
	waiting       chan receivedRequest

	metrics   counterSet
	closed    chan struct{}
	closeOnce sync.Once
}

type pendingTransaction struct {
	expectedType uint8
	response     chan pfcp.Message
}

var prepareProcedureCode = controlstartup.Procedures(
	(*Endpoint).DoGuarded,
	(*Endpoint).dispatch,
	(*Endpoint).handleRequest,
	pfcp.ParseMessages,
	pfcp.Message.MarshalBinary,
)

func Listen(local netip.AddrPort, handler Handler, config Config) (*Endpoint, error) {
	prepareProcedureCode()
	if !local.Addr().IsValid() {
		return nil, errors.New("pfcp transport: local address is required")
	}
	if config.RetransmitTimeout <= 0 || config.MaxRetransmits < 0 || config.MaxWorkers <= 0 || config.ResponseCacheSize < 0 || config.ResponseCacheTTL < 0 || config.SocketBufferBytes < 0 {
		return nil, errors.New("pfcp transport: invalid configuration")
	}
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
	if err != nil {
		return nil, fmt.Errorf("listen PFCP on %s: %w", local, err)
	}
	if err := udpstats.SetControlDSCP(conn, local.Addr(), config.DSCP); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("configure control DSCP: %w", err)
	}
	if config.SocketBufferBytes > 0 {
		if err := conn.SetReadBuffer(config.SocketBufferBytes); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("size PFCP receive buffer: %w", err)
		}
		if err := conn.SetWriteBuffer(config.SocketBufferBytes); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("size PFCP send buffer: %w", err)
		}
	}
	reader, err := udpstats.NewReader(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("enable PFCP receive-queue accounting: %w", err)
	}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("seed PFCP sequence number: %w", err)
	}
	e := &Endpoint{
		conn:     conn,
		reader:   reader,
		handler:  handler,
		config:   config,
		waiting:  make(chan receivedRequest, 2*min(config.MaxWorkers, 64)),
		pending:  make(map[transactionKey]pendingTransaction),
		cache:    responsecache.New[requestKey](config.ResponseCacheSize, config.ResponseCacheTTL),
		inflight: make(map[requestKey]*inflightRequest),
		closed:   make(chan struct{}),
	}
	e.next.Store(binary.BigEndian.Uint32(seed[:]) & 0x00ff_ffff)
	return e, nil
}

func (e *Endpoint) LocalAddr() netip.AddrPort {
	return e.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (e *Endpoint) Counters() Counters {
	return Counters{
		Received:           e.metrics.received.Load(),
		Sent:               e.metrics.sent.Load(),
		Malformed:          e.metrics.malformed.Load(),
		Retransmitted:      e.metrics.retransmitted.Load(),
		TimedOut:           e.metrics.timedOut.Load(),
		CacheHits:          e.metrics.cacheHits.Load(),
		WorkerDrops:        e.metrics.workerDrops.Load(),
		SocketDrops:        e.metrics.socketDrops.Load(),
		InflightDuplicates: e.metrics.inflightDuplicates.Load(),
		InflightReplays:    e.metrics.inflightReplays.Load(),
	}
}

func (e *Endpoint) Serve(ctx context.Context) error {
	stop := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = e.Close()
		case <-stop:
		}
	}()
	defer close(stop)
	buffer := make([]byte, 65_535)
	for {
		n, peer, dropped, err := e.reader.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("read PFCP datagram: %w", err)
		}
		e.metrics.socketDrops.Add(dropped)
		e.metrics.received.Add(1)
		messages, err := pfcp.ParseMessages(buffer[:n])
		if err != nil {
			e.metrics.malformed.Add(1)
			continue
		}
		peer = canonical(peer)
		for _, message := range messages {
			e.dispatch(ctx, peer, message)
		}
	}
}

func (e *Endpoint) Close() error {
	var result error
	e.closeOnce.Do(func() {
		close(e.closed)
		result = e.conn.Close()
	})
	if errors.Is(result, net.ErrClosed) {
		return nil
	}
	return result
}

func (e *Endpoint) Do(ctx context.Context, peer netip.AddrPort, request pfcp.Message) (pfcp.Message, error) {
	return e.DoGuarded(ctx, peer, request, nil)
}

// DoOnce sends a single datagram for a non-idempotent operation whose outcome
// cannot safely be inferred if its response is lost.
func (e *Endpoint) DoOnce(ctx context.Context, peer netip.AddrPort, request pfcp.Message) (pfcp.Message, error) {
	return e.do(ctx, peer, request, nil, nil, 0)
}

// DoGuarded invokes guard for each wire attempt, including retransmissions.
// A guard can abort a superseded request or call its nonblocking write exactly
// once under its own locks. Those locks are released before waiting for a reply.
func (e *Endpoint) DoGuarded(ctx context.Context, peer netip.AddrPort, request pfcp.Message, guard func(write func() error) error) (pfcp.Message, error) {
	return e.DoGuardedObserved(ctx, peer, request, guard, nil)
}

// DoGuardedObserved calls written after each successful UDP write, including
// a retransmission. A nil guard preserves the ordinary socket write path.
func (e *Endpoint) DoGuardedObserved(ctx context.Context, peer netip.AddrPort, request pfcp.Message, guard func(write func() error) error, written func()) (pfcp.Message, error) {
	return e.do(ctx, peer, request, guard, written, e.config.MaxRetransmits)
}

func (e *Endpoint) do(ctx context.Context, peer netip.AddrPort, request pfcp.Message, guard func(write func() error) error, written func(), maxRetransmits int) (pfcp.Message, error) {
	expected, ok := ExpectedResponseType(request.Header.MessageType)
	if !ok {
		return pfcp.Message{}, fmt.Errorf("%w: %d", ErrUnsupportedRequest, request.Header.MessageType)
	}
	peer = canonical(peer)
	if !peer.Addr().IsValid() || peer.Port() == 0 {
		return pfcp.Message{}, errors.New("pfcp transport: remote address and port are required")
	}

	request = request.Clone()
	request.Header.FollowOn = false
	var key transactionKey
	var pending pendingTransaction
	registered := false
	for attempt := 0; attempt < 128; attempt++ {
		sequence := e.allocateSequence()
		key = transactionKey{peer: peer, sequence: sequence}
		pending = pendingTransaction{expectedType: expected, response: make(chan pfcp.Message, 1)}
		e.pendingMu.Lock()
		if _, exists := e.pending[key]; !exists {
			e.pending[key] = pending
			registered = true
		}
		e.pendingMu.Unlock()
		if registered {
			request.Header.SequenceNumber = sequence
			break
		}
	}
	if !registered {
		return pfcp.Message{}, ErrTransactionCollision
	}
	defer func() {
		e.pendingMu.Lock()
		delete(e.pending, key)
		e.pendingMu.Unlock()
	}()

	wire, err := request.MarshalBinary()
	if err != nil {
		return pfcp.Message{}, err
	}
	for attempt := 0; attempt <= maxRetransmits; attempt++ {
		select {
		case <-ctx.Done():
			return pfcp.Message{}, ctx.Err()
		case <-e.closed:
			return pfcp.Message{}, ErrClosed
		default:
		}
		if guard == nil {
			_, err = e.conn.WriteToUDPAddrPort(wire, peer)
		} else {
			err = guard(func() error { return udpstats.SendControl(e.conn, wire, peer) })
		}
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return pfcp.Message{}, ErrClosed
			}
			return pfcp.Message{}, fmt.Errorf("send PFCP request: %w", err)
		}
		e.metrics.sent.Add(1)
		if written != nil {
			written()
		}
		if attempt > 0 {
			e.metrics.retransmitted.Add(1)
		}
		timer := time.NewTimer(e.config.RetransmitTimeout)
		select {
		case response := <-pending.response:
			if !timer.Stop() {
				<-timer.C
			}
			return response, nil
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return pfcp.Message{}, ctx.Err()
		case <-e.closed:
			if !timer.Stop() {
				<-timer.C
			}
			return pfcp.Message{}, ErrClosed
		case <-timer.C:
		}
	}
	e.metrics.timedOut.Add(1)
	return pfcp.Message{}, ErrTimeout
}

// dispatch consumes a decoded message. ParseMessages owns every IE value, so
// callers may reuse the UDP read buffer immediately. A message has exactly
// one recipient, either a waiting transaction or a request handler.
// ResetNodeReportEpoch retires cached node reports on a single-peer control
// endpoint after peer loss or reconciliation. The bounded cache expires old
// replies normally; old in-flight handlers cannot populate the new epoch.
func (e *Endpoint) ResetNodeReportEpoch() { e.nodeReportEpoch.Add(1) }

func (e *Endpoint) dispatch(ctx context.Context, peer netip.AddrPort, message pfcp.Message) {
	if IsResponseType(message.Header.MessageType) {
		key := transactionKey{peer: peer, sequence: message.Header.SequenceNumber}
		e.pendingMu.Lock()
		pending, ok := e.pending[key]
		e.pendingMu.Unlock()
		if ok && pending.expectedType == message.Header.MessageType {
			select {
			case pending.response <- message:
			default:
			}
		}
		return
	}

	cacheKey := requestKey{transactionKey: transactionKey{peer: peer, sequence: message.Header.SequenceNumber}, typ: message.Header.MessageType}
	if message.Header.MessageType == pfcp.MessageNodeReportRequest {
		cacheKey.nodeReportEpoch = e.nodeReportEpoch.Load()
	}
	e.inflightMu.Lock()
	if wire, ok := e.cached(cacheKey); ok {
		e.inflightMu.Unlock()
		e.metrics.cacheHits.Add(1)
		if _, err := e.conn.WriteToUDPAddrPort(wire, peer); err == nil {
			e.metrics.sent.Add(1)
		}
		return
	}
	if e.handler == nil {
		e.inflightMu.Unlock()
		return
	}
	if inflight, exists := e.inflight[cacheKey]; exists {
		if inflight.replays < maxInflightResponseReplays {
			inflight.replays++
		}
		e.inflightMu.Unlock()
		e.metrics.cacheHits.Add(1)
		e.metrics.inflightDuplicates.Add(1)
		return
	}

	request := receivedRequest{key: cacheKey, message: message}
	if e.activeWorkers < e.config.MaxWorkers {
		e.activeWorkers++
		e.inflight[cacheKey] = &inflightRequest{}
		e.inflightMu.Unlock()
		go e.runRequests(ctx, request)
		return
	}
	// A peer can submit its next transaction as soon as it receives a
	// reply, while our worker is still sending cached replays or retiring.
	// Allow two bounded waiting batches, without blocking the UDP reader.
	// Retransmissions of a queued transaction share the same entry.
	select {
	case e.waiting <- request:
		e.inflight[cacheKey] = &inflightRequest{}
	default:
		e.metrics.workerDrops.Add(1)
	}
	e.inflightMu.Unlock()
}

func (e *Endpoint) runRequests(ctx context.Context, request receivedRequest) {
	for {
		e.handleRequest(ctx, request)
		e.inflightMu.Lock()
		select {
		case request = <-e.waiting:
			e.inflightMu.Unlock()
		default:
			e.activeWorkers--
			e.inflightMu.Unlock()
			return
		}
	}
}

func (e *Endpoint) handleRequest(ctx context.Context, request receivedRequest) {
	key := request.key
	select {
	case <-e.closed:
		e.finishRequest(key)
		return
	case <-ctx.Done():
		e.finishRequest(key)
		return
	default:
	}
	if key.typ == pfcp.MessageNodeReportRequest && key.nodeReportEpoch != e.nodeReportEpoch.Load() {
		e.finishRequest(key)
		return
	}
	response, err := e.handler(ctx, key.peer, request.message)
	if err != nil || response == nil {
		e.finishRequest(key)
		return
	}
	response.Header.SequenceNumber = key.sequence
	response.Header.FollowOn = false
	wire, err := response.MarshalBinary()
	if err != nil {
		e.finishRequest(key)
		return
	}
	e.putCached(key, wire)
	responses := e.completeRequest(key)
	if responses > 1 {
		e.metrics.inflightReplays.Add(uint64(responses - 1))
	}
	for i := 0; i < responses; i++ {
		if _, err := e.conn.WriteToUDPAddrPort(wire, key.peer); err == nil {
			e.metrics.sent.Add(1)
		}
	}
}

func (e *Endpoint) completeRequest(key requestKey) int {
	e.inflightMu.Lock()
	defer e.inflightMu.Unlock()
	responses := 1
	if inflight, exists := e.inflight[key]; exists {
		responses += inflight.replays
	}
	delete(e.inflight, key)
	return responses
}

func (e *Endpoint) finishRequest(key requestKey) {
	e.inflightMu.Lock()
	delete(e.inflight, key)
	e.inflightMu.Unlock()
}

func (e *Endpoint) allocateSequence() uint32 {
	for {
		next := e.next.Add(1) & 0x00ff_ffff
		if next != 0 {
			return next
		}
	}
}

func (e *Endpoint) cached(key requestKey) ([]byte, bool) {
	return e.cache.Get(key)
}

func (e *Endpoint) putCached(key requestKey, wire []byte) {
	e.cache.Put(key, wire)
}

func canonical(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func IsResponseType(messageType uint8) bool {
	switch messageType {
	case pfcp.MessageHeartbeatResponse,
		pfcp.MessageAssociationSetupResponse,
		pfcp.MessageAssociationUpdateResponse,
		pfcp.MessageAssociationReleaseResponse,
		pfcp.MessageVersionNotSupportedResponse,
		pfcp.MessageNodeReportResponse,
		pfcp.MessageSessionSetDeletionResponse,
		pfcp.MessageSessionEstablishmentResponse,
		pfcp.MessageSessionModificationResponse,
		pfcp.MessageSessionDeletionResponse,
		pfcp.MessageSessionReportResponse:
		return true
	default:
		return false
	}
}

func ExpectedResponseType(requestType uint8) (uint8, bool) {
	switch requestType {
	case pfcp.MessageHeartbeatRequest:
		return pfcp.MessageHeartbeatResponse, true
	case pfcp.MessageAssociationSetupRequest:
		return pfcp.MessageAssociationSetupResponse, true
	case pfcp.MessageAssociationUpdateRequest:
		return pfcp.MessageAssociationUpdateResponse, true
	case pfcp.MessageAssociationReleaseRequest:
		return pfcp.MessageAssociationReleaseResponse, true
	case pfcp.MessageNodeReportRequest:
		return pfcp.MessageNodeReportResponse, true
	case pfcp.MessageSessionSetDeletionRequest:
		return pfcp.MessageSessionSetDeletionResponse, true
	case pfcp.MessageSessionEstablishmentRequest:
		return pfcp.MessageSessionEstablishmentResponse, true
	case pfcp.MessageSessionModificationRequest:
		return pfcp.MessageSessionModificationResponse, true
	case pfcp.MessageSessionDeletionRequest:
		return pfcp.MessageSessionDeletionResponse, true
	case pfcp.MessageSessionReportRequest:
		return pfcp.MessageSessionReportResponse, true
	default:
		return 0, false
	}
}
