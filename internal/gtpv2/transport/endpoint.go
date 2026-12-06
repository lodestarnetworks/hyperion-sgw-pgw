// Package transport provides bounded GTPv2-C/UDP delivery and transaction handling.
package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstartup"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/responsecache"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var (
	ErrClosed               = errors.New("gtpv2 transport: endpoint closed")
	ErrTimeout              = errors.New("gtpv2 transport: transaction timed out")
	ErrUnsupportedRequest   = errors.New("gtpv2 transport: unsupported request type")
	ErrTransactionCollision = errors.New("gtpv2 transport: transaction collision")
)

const maxInflightResponseReplays = 8

type Config struct {
	// MatchModifyCommands limits high-sequence Update Bearer Requests to
	// an active command or its cached 98. Low-sequence PGW updates stay independent.
	MatchModifyCommands           bool
	ActiveModifyTriggerReplayOnly bool
	// A recovered SGW can answer a repeated 97 from the same PGW with
	// its durable 98. The handler must check the saved transaction and
	// request content. Leaving it nil silently discards unmatched triggers.
	ReplayModifyTrigger Handler
	// When no volatile S11 waiter survives, the SGW may accept a delayed 98
	// only against a durable, still-current command. It sends no S11 response.
	RecoveredModifyOutcome func(netip.AddrPort, gtpv2.Message)
	// MatchDeleteCommands accepts high-sequence Delete Bearer Requests only in reply to a local command.
	MatchDeleteCommands bool
	// MatchResourceCommands accepts high-sequence Create Bearer Requests only
	// in reply to a local Bearer Resource Command.
	MatchResourceCommands bool
	// ActiveDeleteTriggerReplayOnly stops replaying a triggered 99 after its 100
	// waiter ends. An SGW can then fence the old 66 even if its EBI is reused.
	ActiveDeleteTriggerReplayOnly bool
	// RequestGeneration namespaces the duplicate cache and in-flight requests
	// across durable peer restarts. It must be nonblocking on the UDP reader.
	RequestGeneration func(netip.AddrPort, gtpv2.Message) uint64
	PriorityDSCP      gtpv2.PriorityDSCP
	DSCP              uint8
	// DiagnosticPeers permits bounded header-error replies to configured control-plane nodes.
	// DiagnosticTEID resolves a remote tunnel identifier only for the configured session owner.
	DiagnosticTEID  func(peer netip.AddrPort, localTEID uint32) uint32
	DiagnosticPeers []netip.Addr
	// InvertedPeerARP selects peers whose PCI and PVI bit convention is the
	// inverse of the endpoint's fixed process configuration.
	InvertedPeerARP   []netip.Addr
	RetransmitTimeout time.Duration
	MaxRetransmits    int
	MaxWorkers        int
	// MaxQueuedRequests bounds the requests that wait, in arrival order, for
	// a busy worker; beyond it they are dropped, and 0 drops every request
	// that finds the workers busy. MaxQueueWait retires a waiting request
	// before it runs: by then its peer has retransmitted it at least once
	// or given up. 0 lets requests wait without a limit.
	MaxQueuedRequests int
	MaxQueueWait      time.Duration
	ResponseCacheSize int
	ResponseCacheTTL  time.Duration
	SocketBufferBytes int
}

func DefaultConfig() Config {
	return Config{
		RetransmitTimeout: time.Second,
		MaxRetransmits:    3,
		MaxWorkers:        128,
		MaxQueuedRequests: 4096,
		MaxQueueWait:      3 * time.Second,
		ResponseCacheSize: 2048,
		ResponseCacheTTL:  30 * time.Second,
		SocketBufferBytes: 4 << 20,
	}
}

type Handler func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error)

type afterResponseKey struct{}
type dispatchGenerationKey struct{}

// DispatchGeneration identifies the peer generation observed when a request arrived.
func DispatchGeneration(ctx context.Context) (uint64, bool) {
	n, ok := ctx.Value(dispatchGenerationKey{}).(uint64)
	return n, ok
}

// afterResponse holds work a handler wants done once its response is sent.
type afterResponse struct {
	mu   sync.Mutex
	done bool
	fns  []func()
}

// AfterResponse schedules fn to run in its own goroutine once the response to
// the request whose handler received ctx has been sent, so that a request this
// node sends next cannot overtake that response. Call it before the handler
// returns. It reports false, and fn never runs, when ctx does not come from a
// request handler or that handler has returned. fn does not run when the
// handler returns no response.
func AfterResponse(ctx context.Context, fn func()) bool {
	hooks, ok := ctx.Value(afterResponseKey{}).(*afterResponse)
	if !ok || fn == nil {
		return false
	}
	hooks.mu.Lock()
	defer hooks.mu.Unlock()
	if hooks.done {
		return false
	}
	hooks.fns = append(hooks.fns, fn)
	return true
}

func (h *afterResponse) finish(sent bool) {
	h.mu.Lock()
	fns := h.fns
	h.fns, h.done = nil, true
	h.mu.Unlock()
	if !sent {
		return
	}
	for _, fn := range fns {
		go fn()
	}
}

type Counters struct {
	Received      uint64
	Sent          uint64
	Malformed     uint64
	Retransmitted uint64
	TimedOut      uint64
	CacheHits     uint64
	WorkerDrops   uint64
	// QueuedRequests counts requests that waited for a busy worker,
	// QueueExpired those retired after MaxQueueWait, and QueueDepth the
	// requests waiting now.
	QueuedRequests        uint64
	QueueExpired          uint64
	QueueDepth            uint64
	SocketDrops           uint64
	ActiveTransactions    uint64
	TransactionCollisions uint64
	InflightDuplicates    uint64
	InflightReplays       uint64
}

type transactionKey struct {
	peer     netip.AddrPort
	sequence uint32
}

type requestKey struct {
	generation uint64
	transactionKey
	typ uint8
}

type pendingTransaction struct {
	expectedType uint8
	response     chan gtpv2.Message
}

type inflightRequest struct {
	replays int
}

// queuedRequest is a request admitted to the in-flight table that waits for,
// or runs on, a worker.
type queuedRequest struct {
	key      requestKey
	peer     netip.AddrPort
	message  gtpv2.Message
	handler  Handler
	enqueued time.Time
}

// requestQueue is the FIFO of requests waiting for a worker.
type requestQueue struct {
	items []queuedRequest
	head  int
}

func (q *requestQueue) len() int { return len(q.items) - q.head }

func (q *requestQueue) push(request queuedRequest) { q.items = append(q.items, request) }

func (q *requestQueue) pop() (queuedRequest, bool) {
	if q.head == len(q.items) {
		return queuedRequest{}, false
	}
	request := q.items[q.head]
	q.items[q.head] = queuedRequest{}
	q.head++
	switch {
	case q.head == len(q.items):
		q.items, q.head = q.items[:0], 0
	case q.head >= 1024 && 2*q.head >= len(q.items):
		n := copy(q.items, q.items[q.head:])
		clear(q.items[n:])
		q.items, q.head = q.items[:n], 0
	}
	return request, true
}

type Endpoint struct {
	diagnosticMu    sync.Mutex
	diagnosticPeers map[netip.Addr]time.Time
	invertedARP     map[netip.Addr]bool
	conn            *net.UDPConn
	reader          *udpstats.Reader
	handler         Handler
	config          Config
	next            atomic.Uint32

	// workMu guards the worker slots and the requests waiting for one.
	workMu        sync.Mutex
	activeWorkers int
	waiting       requestQueue

	reserved   map[transactionKey]struct{}
	pendingMu  sync.Mutex
	pending    map[transactionKey]pendingTransaction
	cache      *responsecache.Cache[requestKey]
	inflightMu sync.Mutex
	inflight   map[requestKey]*inflightRequest

	received              atomic.Uint64
	sent                  atomic.Uint64
	malformed             atomic.Uint64
	retransmitted         atomic.Uint64
	timedOut              atomic.Uint64
	cacheHits             atomic.Uint64
	workerDrops           atomic.Uint64
	queuedRequests        atomic.Uint64
	queueExpired          atomic.Uint64
	socketDrops           atomic.Uint64
	transactionCollisions atomic.Uint64
	inflightDuplicates    atomic.Uint64
	inflightReplays       atomic.Uint64
	closed                chan struct{}
	closeOnce             sync.Once
}

var prepareProcedureCode = controlstartup.Procedures(
	(*Endpoint).do,
	(*Endpoint).dispatch,
	gtpv2.ParseMessages,
	gtpv2.Message.MarshalBinary,
)

func Listen(local netip.AddrPort, handler Handler, config Config) (*Endpoint, error) {
	prepareProcedureCode()
	if !local.Addr().IsValid() {
		return nil, errors.New("gtpv2 transport: local address is required")
	}
	if config.RetransmitTimeout <= 0 || config.MaxRetransmits < 0 || config.MaxWorkers <= 0 || config.MaxQueuedRequests < 0 || config.MaxQueueWait < 0 || config.ResponseCacheSize < 0 || config.ResponseCacheTTL < 0 || config.SocketBufferBytes < 0 {
		return nil, errors.New("gtpv2 transport: invalid configuration")
	}
	if err := config.PriorityDSCP.Validate(); err != nil {
		return nil, err
	}
	if len(config.PriorityDSCP) != 0 && !udpstats.SupportsTransportMarking {
		return nil, errors.New("gtpv2 transport: per-message marking is unsupported")
	}
	config.PriorityDSCP = maps.Clone(config.PriorityDSCP)
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(local))
	if err != nil {
		return nil, fmt.Errorf("listen GTPv2-C on %s: %w", local, err)
	}
	if err := udpstats.SetControlDSCP(conn, local.Addr(), config.DSCP); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("configure control DSCP: %w", err)
	}
	if config.SocketBufferBytes > 0 {
		if err := conn.SetReadBuffer(config.SocketBufferBytes); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("size GTPv2-C receive buffer: %w", err)
		}
		if err := conn.SetWriteBuffer(config.SocketBufferBytes); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("size GTPv2-C send buffer: %w", err)
		}
	}
	reader, err := udpstats.NewReader(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("enable GTPv2-C receive-queue accounting: %w", err)
	}
	var seed [4]byte
	if _, err := rand.Read(seed[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("seed GTPv2-C sequence number: %w", err)
	}
	endpoint := &Endpoint{
		conn: conn, reader: reader, handler: handler, config: config,
		pending: make(map[transactionKey]pendingTransaction),
		cache:   responsecache.New[requestKey](config.ResponseCacheSize, config.ResponseCacheTTL), closed: make(chan struct{}),
		inflight: make(map[requestKey]*inflightRequest),
	}
	for _, peer := range config.DiagnosticPeers {
		if endpoint.diagnosticPeers == nil {
			endpoint.diagnosticPeers = make(map[netip.Addr]time.Time, len(config.DiagnosticPeers))
		}
		endpoint.diagnosticPeers[peer.Unmap()] = time.Time{}
	}
	for _, peer := range config.InvertedPeerARP {
		if endpoint.invertedARP == nil {
			endpoint.invertedARP = make(map[netip.Addr]bool, len(config.InvertedPeerARP))
		}
		endpoint.invertedARP[peer.Unmap()] = true
	}
	endpoint.next.Store(binary.BigEndian.Uint32(seed[:]) & initiatedSequenceMask)
	return endpoint, nil
}

func (e *Endpoint) LocalAddr() netip.AddrPort {
	return e.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (e *Endpoint) Counters() Counters {
	e.pendingMu.Lock()
	active := len(e.pending)
	e.pendingMu.Unlock()
	e.workMu.Lock()
	depth := e.waiting.len()
	e.workMu.Unlock()
	return Counters{
		Received: e.received.Load(), Sent: e.sent.Load(), Malformed: e.malformed.Load(),
		Retransmitted: e.retransmitted.Load(), TimedOut: e.timedOut.Load(),
		CacheHits: e.cacheHits.Load(), WorkerDrops: e.workerDrops.Load(), SocketDrops: e.socketDrops.Load(),
		QueuedRequests: e.queuedRequests.Load(), QueueExpired: e.queueExpired.Load(), QueueDepth: uint64(depth),
		ActiveTransactions: uint64(active), TransactionCollisions: e.transactionCollisions.Load(),
		InflightDuplicates: e.inflightDuplicates.Load(), InflightReplays: e.inflightReplays.Load(),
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
			return fmt.Errorf("read GTPv2-C datagram: %w", err)
		}
		e.socketDrops.Add(dropped)
		e.received.Add(1)
		peer = canonical(peer)
		messages, err := gtpv2.ParseMessages(buffer[:n])
		if err != nil {
			e.malformed.Add(1)
			e.replyHeaderError(peer, buffer[:n])
			continue
		}
		for _, message := range messages {
			if e.invertedARP[peer.Addr()] {
				if err := message.InvertARPPreemption(); err != nil {
					e.malformed.Add(1)
					continue
				}
			}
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

// Do sends a request and waits for its response, retransmitting according to
// the endpoint configuration.
func (e *Endpoint) Do(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (gtpv2.Message, error) {
	return e.do(ctx, peer, request, false, 0)
}

// DoPatient retransmits like Do and then keeps waiting for a late response
// until ctx ends. An MME answers Create, Update and Delete Bearer only after
// the UE has answered (NAS T3485 is 8 s) and possibly after paging, which can
// outlast the retransmission window; a response that arrives after the
// requester gave up would leave the bearer state of the two nodes apart.
func (e *Endpoint) DoPatient(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (gtpv2.Message, error) {
	if commandTrigger(request.Header.MessageType) != 0 {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	return e.do(ctx, peer, request, true, 0)
}

// ReserveSequence holds an ordinary locally initiated transaction number
// across attempts. Pass zero for a fresh number or the journaled number
// while rebuilding an endpoint before Serve. Other procedures skip it.
func (e *Endpoint) ReserveSequence(peer netip.AddrPort, saved uint32) (uint32, error) {
	if saved > initiatedSequenceMask {
		return 0, ErrTransactionCollision
	}
	return e.reserveSequence(peer, saved, 0)
}

// ReserveModifySequence permits a recovered command to reclaim exactly the
// same high-half sequence before the UDP receiver is started.
func (e *Endpoint) ReserveModifySequence(peer netip.AddrPort, saved uint32) (uint32, error) {
	if !e.config.MatchModifyCommands || saved != 0 && (saved < commandSequenceBit || saved > 0xffffff) {
		return 0, ErrTransactionCollision
	}
	return e.reserveSequence(peer, saved, commandSequenceBit)
}

func (e *Endpoint) reserveSequence(peer netip.AddrPort, saved, rangeBit uint32) (uint32, error) {
	peer = canonical(peer)
	if !peer.IsValid() || peer.Port() == 0 {
		return 0, ErrTransactionCollision
	}
	e.pendingMu.Lock()
	defer e.pendingMu.Unlock()
	if e.reserved == nil {
		e.reserved = make(map[transactionKey]struct{})
	}
	for tries := 0; tries < 128; tries++ {
		seq := saved
		if seq == 0 {
			seq = e.allocateSequence() | rangeBit
		}
		key := transactionKey{peer: peer, sequence: seq}
		_, live := e.pending[key]
		_, held := e.reserved[key]
		if !live && !held {
			e.reserved[key] = struct{}{}
			return seq, nil
		}
		if saved != 0 {
			break
		}
	}
	return 0, ErrTransactionCollision
}

// Notify sends a message that has no response (TS 29.274 table 6.1-1), such
// as Trace Session Activation or Deactivation, once, with a fresh sequence
// number. The peer never answers it, so nothing is retransmitted.
func (e *Endpoint) Notify(peer netip.AddrPort, message gtpv2.Message) error {
	switch message.Header.MessageType {
	case gtpv2.MessageTraceSessionActivation, gtpv2.MessageTraceSessionDeactivation:
	default:
		return fmt.Errorf("%w: %d", ErrUnsupportedRequest, message.Header.MessageType)
	}
	peer = canonical(peer)
	if !peer.Addr().IsValid() || peer.Port() == 0 {
		return errors.New("gtpv2 transport: remote address and port are required")
	}
	message = message.Clone()
	message.Header.SequenceNumber = e.allocateSequence()
	message.Header.Piggybacked = false
	wire, err := e.marshalForPeer(peer, message)
	if err != nil {
		return err
	}
	if _, err = e.writeWire(wire, peer); err == nil {
		e.sent.Add(1)
	}
	return err
}

func (e *Endpoint) ReleaseSequence(peer netip.AddrPort, seq uint32) {
	e.pendingMu.Lock()
	delete(e.reserved, transactionKey{peer: canonical(peer), sequence: seq})
	e.pendingMu.Unlock()
}

func (e *Endpoint) DoReserved(ctx context.Context, peer netip.AddrPort, request gtpv2.Message, seq uint32) (gtpv2.Message, error) {
	if seq == 0 || seq > initiatedSequenceMask {
		return gtpv2.Message{}, ErrTransactionCollision
	}
	return e.do(ctx, peer, request, false, seq)
}

func (e *Endpoint) do(ctx context.Context, peer netip.AddrPort, request gtpv2.Message, patient bool, fixed uint32) (gtpv2.Message, error) {
	triggerType := commandTrigger(request.Header.MessageType)
	isCommand := triggerType != 0 && patient
	expected, ok := ExpectedResponseType(request.Header.MessageType)
	if isCommand {
		expected, ok = triggerType, true
	}
	if !ok {
		return gtpv2.Message{}, fmt.Errorf("%w: %d", ErrUnsupportedRequest, request.Header.MessageType)
	}
	peer = canonical(peer)
	if !peer.Addr().IsValid() || peer.Port() == 0 {
		return gtpv2.Message{}, errors.New("gtpv2 transport: remote address and port are required")
	}
	request = request.Clone()
	request.Header.Piggybacked = false

	var key transactionKey
	var pending pendingTransaction
	registered := false
	for attempt := 0; attempt < 128; attempt++ {
		seq := fixed
		if seq == 0 {
			seq = e.allocateSequence()
			if isCommand {
				seq |= commandSequenceBit
			}
		}
		key = transactionKey{peer: peer, sequence: seq}
		pending = pendingTransaction{expectedType: expected, response: make(chan gtpv2.Message, 1)}
		e.pendingMu.Lock()
		_, held := e.reserved[key]
		if _, exists := e.pending[key]; !exists && held == (fixed != 0 && (fixed <= initiatedSequenceMask || isCommand)) {
			e.pending[key] = pending
			registered = true
		}
		e.pendingMu.Unlock()
		if registered {
			request.Header.SequenceNumber = key.sequence
			break
		}
		if fixed != 0 {
			break
		}
	}
	if !registered {
		e.transactionCollisions.Add(1)
		return gtpv2.Message{}, ErrTransactionCollision
	}
	defer func() {
		e.pendingMu.Lock()
		delete(e.pending, key)
		e.pendingMu.Unlock()
	}()

	wire, err := e.marshalForPeer(peer, request)
	if err != nil {
		return gtpv2.Message{}, err
	}
	for attempt := 0; attempt <= e.config.MaxRetransmits; attempt++ {
		select {
		case <-ctx.Done():
			return gtpv2.Message{}, ctx.Err()
		case <-e.closed:
			return gtpv2.Message{}, ErrClosed
		default:
		}
		if attempt == 0 && fixed > initiatedSequenceMask && !isCommand {
			if err := e.publishCommandTrigger(ctx, key, wire); err != nil {
				return gtpv2.Message{}, err
			}
		}
		if _, err := e.writeWire(wire, peer); err != nil {
			if errors.Is(err, net.ErrClosed) {
				return gtpv2.Message{}, ErrClosed
			}
			return gtpv2.Message{}, fmt.Errorf("send GTPv2-C request: %w", err)
		}
		e.sent.Add(1)
		if attempt > 0 {
			e.retransmitted.Add(1)
		}
		timer := time.NewTimer(e.config.RetransmitTimeout)
		select {
		case response := <-pending.response:
			stopTimer(timer)
			return transactionResponse(response)
		case <-ctx.Done():
			stopTimer(timer)
			return gtpv2.Message{}, ctx.Err()
		case <-e.closed:
			stopTimer(timer)
			return gtpv2.Message{}, ErrClosed
		case <-timer.C:
		}
	}
	if patient {
		select {
		case response := <-pending.response:
			return transactionResponse(response)
		case <-ctx.Done():
			e.timedOut.Add(1)
			return gtpv2.Message{}, fmt.Errorf("%w: %w", ErrTimeout, ctx.Err())
		case <-e.closed:
			return gtpv2.Message{}, ErrClosed
		}
	}
	e.timedOut.Add(1)
	return gtpv2.Message{}, ErrTimeout
}

// TS 29.274 section 10.3. Inspect the final GTP header so duplicate-cache
// replies and every retransmission use the original packet's message priority.
func (e *Endpoint) writeWire(wire []byte, peer netip.AddrPort) (int, error) {
	if len(e.config.PriorityDSCP) != 0 {
		h, _, err := gtpv2.Parse(wire)
		if err != nil {
			return 0, err
		}
		if mark, ok := e.config.PriorityDSCP[h.MessagePriority]; h.HasPriority && ok {
			return udpstats.WriteToS(e.conn, wire, peer, mark<<2)
		}
	}
	return e.conn.WriteToUDPAddrPort(wire, peer)
}

// marshalForPeer produces final wire bytes before caching or retransmission.
func (e *Endpoint) marshalForPeer(peer netip.AddrPort, message gtpv2.Message) ([]byte, error) {
	if e.invertedARP[peer.Addr()] {
		message = message.Clone()
		if err := message.InvertARPPreemption(); err != nil {
			return nil, err
		}
	}
	return message.MarshalBinary()
}

// dispatch consumes a decoded message. ParseMessages owns every IE value, so
// callers may reuse the UDP read buffer immediately. A message has exactly
// one recipient, either a waiting transaction or a request handler.
func (e *Endpoint) dispatch(ctx context.Context, peer netip.AddrPort, message gtpv2.Message) {
	if IsResponseType(message.Header.MessageType) {
		key := transactionKey{peer: peer, sequence: message.Header.SequenceNumber}
		e.pendingMu.Lock()
		pending, ok := e.pending[key]
		e.pendingMu.Unlock()
		if ok && (pending.expectedType == message.Header.MessageType || isCommandFailureFor(pending.expectedType, message.Header.MessageType) || (message.Header.MessageType == gtpv2.MessageVersionNotSupported && len(message.IEs) == 0)) {
			select {
			case pending.response <- message:
			default:
			}
		} else if !ok && message.Header.MessageType == gtpv2.MessageUpdateBearerResponse && message.Header.SequenceNumber >= commandSequenceBit && e.config.RecoveredModifyOutcome != nil {
			if e.acquireWorker() {
				go func() {
					e.config.RecoveredModifyOutcome(peer, message)
					e.drainWaiting(ctx)
				}()
			} else {
				e.workerDrops.Add(1)
			}
		}
		return
	}

	cacheKey := requestKey{transactionKey: transactionKey{peer: peer, sequence: message.Header.SequenceNumber}, typ: message.Header.MessageType}
	if e.config.RequestGeneration != nil {
		cacheKey.generation = e.config.RequestGeneration(peer, message)
	}
	if wire, ok := e.cached(cacheKey); ok && e.canReplayCommand(cacheKey, wire) {
		e.cacheHits.Add(1)
		if _, err := e.writeWire(wire, peer); err == nil {
			e.sent.Add(1)
		}
		return
	}
	handler := e.handler
	isDeleteTrigger := message.Header.MessageType == gtpv2.MessageDeleteBearerRequest
	isUpdateTrigger := message.Header.MessageType == gtpv2.MessageUpdateBearerRequest
	isCreateTrigger := message.Header.MessageType == gtpv2.MessageCreateBearerRequest
	if (isDeleteTrigger || isUpdateTrigger || isCreateTrigger) && message.Header.SequenceNumber&commandSequenceBit != 0 {
		e.pendingMu.Lock()
		pending, ok := e.pending[cacheKey.transactionKey]
		e.pendingMu.Unlock()
		if ok && triggerMatches(pending.expectedType, message.Header.MessageType) {
			select {
			case pending.response <- message:
			default:
			}
			return
		}
		if isDeleteTrigger && e.config.MatchDeleteCommands || isCreateTrigger && e.config.MatchResourceCommands {
			return
		}
		if isUpdateTrigger && e.config.MatchModifyCommands {
			handler = e.config.ReplayModifyTrigger
		}
	}
	if handler == nil {
		return
	}
	e.inflightMu.Lock()
	if inflight, exists := e.inflight[cacheKey]; exists {
		if inflight.replays < maxInflightResponseReplays {
			inflight.replays++
		}
		e.inflightMu.Unlock()
		e.cacheHits.Add(1)
		e.inflightDuplicates.Add(1)
		return
	}
	e.inflight[cacheKey] = &inflightRequest{}
	e.inflightMu.Unlock()
	e.submit(ctx, queuedRequest{key: cacheKey, peer: peer, message: message, handler: handler})
}

// submit runs an admitted request on a free worker. When every worker is
// busy the request waits, in arrival order, instead of being dropped. A
// dropped request costs its peer a full T3-RESPONSE before the
// retransmission, and a burst larger than the worker pool, such as an
// attach storm after a cell outage, loses whole procedures once the peer
// has spent N3-REQUESTS (TS 29.274 clause 7.6). Retransmissions of a waiting
// request join it through the in-flight table and receive its response.
func (e *Endpoint) submit(ctx context.Context, request queuedRequest) {
	e.workMu.Lock()
	if e.activeWorkers < e.config.MaxWorkers {
		e.activeWorkers++
		e.workMu.Unlock()
		go e.work(ctx, request)
		return
	}
	if e.waiting.len() < e.config.MaxQueuedRequests {
		request.enqueued = time.Now()
		e.waiting.push(request)
		e.workMu.Unlock()
		e.queuedRequests.Add(1)
		return
	}
	e.workMu.Unlock()
	e.finishRequest(request.key)
	e.workerDrops.Add(1)
}

// acquireWorker takes a worker slot without waiting.
func (e *Endpoint) acquireWorker() bool {
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if e.activeWorkers >= e.config.MaxWorkers {
		return false
	}
	e.activeWorkers++
	return true
}

// work handles request and then, on the same worker slot, every request
// that waits for one.
func (e *Endpoint) work(ctx context.Context, request queuedRequest) {
	e.handleRequest(ctx, request)
	e.drainWaiting(ctx)
}

// drainWaiting hands the caller's worker slot to each waiting request in
// turn and releases it when none is left. A request that waited longer than
// MaxQueueWait is retired unhandled: its peer has retransmitted it at least
// once or given up, and a retransmission after retirement is a new request.
func (e *Endpoint) drainWaiting(ctx context.Context) {
	for {
		e.workMu.Lock()
		request, ok := e.waiting.pop()
		if !ok {
			e.activeWorkers--
			e.workMu.Unlock()
			return
		}
		e.workMu.Unlock()
		if e.config.MaxQueueWait > 0 && time.Since(request.enqueued) > e.config.MaxQueueWait {
			e.finishRequest(request.key)
			e.queueExpired.Add(1)
			continue
		}
		e.handleRequest(ctx, request)
	}
}

func (e *Endpoint) handleRequest(ctx context.Context, request queuedRequest) {
	cacheKey, peer, message, handler := request.key, request.peer, request.message, request.handler
	if !request.enqueued.IsZero() {
		select {
		case <-e.closed:
			e.finishRequest(cacheKey)
			return
		case <-ctx.Done():
			e.finishRequest(cacheKey)
			return
		default:
		}
	}
	hooks := &afterResponse{}
	sent := false
	defer func() { hooks.finish(sent) }()
	completed := false
	defer func() {
		if !completed {
			e.finishRequest(cacheKey)
		}
	}()
	handlerCtx := context.WithValue(ctx, afterResponseKey{}, hooks)
	if e.config.RequestGeneration != nil {
		handlerCtx = context.WithValue(handlerCtx, dispatchGenerationKey{}, cacheKey.generation)
	}
	var command *commandReceipt
	if commandTrigger(message.Header.MessageType) != 0 {
		command = &commandReceipt{endpoint: e, key: cacheKey, header: message.Header}
		handlerCtx = context.WithValue(handlerCtx, commandReceiptKey{}, command)
	}
	response, err := handler(handlerCtx, peer, message)
	if command != nil && command.published.Load() {
		return
	}
	if err != nil || response == nil {
		return
	}
	response.Header.SequenceNumber = message.Header.SequenceNumber
	response.Header.Piggybacked = false
	// TS 29.274 section 12.3.9.3.4 recommends carrying the priority
	// from the initial message into its triggered reply.
	if len(e.config.PriorityDSCP) != 0 && response.Header.HasTEID && !response.Header.HasPriority && message.Header.HasPriority {
		response.Header.HasPriority = true
		response.Header.MessagePriority = message.Header.MessagePriority
	}
	wire, err := e.marshalForPeer(peer, *response)
	if err != nil {
		return
	}
	e.putCached(cacheKey, wire)
	responses := e.completeRequest(cacheKey)
	completed = true
	if responses > 1 {
		e.inflightReplays.Add(uint64(responses - 1))
	}
	for responseIndex := 0; responseIndex < responses; responseIndex++ {
		if _, err := e.writeWire(wire, peer); err == nil {
			e.sent.Add(1)
		}
	}
	sent = true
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

// initiatedSequenceMask keeps the most significant bit of the 24-bit sequence
// number clear. TS 29.274 clause 7.6 reserves sequence numbers with that bit
// set for Command messages and the requests they trigger; a peer can match an
// initiated request carrying it against a Command transaction it never sent.
const initiatedSequenceMask = 0x007f_ffff

func (e *Endpoint) allocateSequence() uint32 {
	for {
		next := e.next.Add(1) & initiatedSequenceMask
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

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}

func canonical(addr netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
}

func IsResponseType(messageType uint8) bool {
	switch messageType {
	case gtpv2.MessageEchoResponse, gtpv2.MessageVersionNotSupported, gtpv2.MessageModifyBearerFailureIndication, gtpv2.MessageDeleteBearerFailureIndication,
		gtpv2.MessageDeletePDNConnectionSetResponse, gtpv2.MessageUpdatePDNConnectionSetResponse,
		gtpv2.MessageCreateSessionResponse, gtpv2.MessageModifyBearerResponse,
		gtpv2.MessageDeleteSessionResponse, gtpv2.MessageCreateBearerResponse,
		gtpv2.MessageUpdateBearerResponse, gtpv2.MessageDeleteBearerResponse,
		gtpv2.MessageReleaseAccessBearersResponse, gtpv2.MessageModifyAccessBearersResponse, gtpv2.MessageDownlinkDataNotificationAck, gtpv2.MessagePGWRestartNotificationAck,
		gtpv2.MessageChangeNotificationResponse, gtpv2.MessageSuspendAcknowledge, gtpv2.MessageResumeAcknowledge,
		gtpv2.MessageBearerResourceFailureIndication:
		return true
	default:
		return false
	}
}

// UnsupportedResponseType maps a request this node does not implement to the
// message that answers it, so the peer receives a definite answer instead of
// retransmitting until it times out. Commands are answered by their failure
// indications. One-way messages, such as Stop Paging Indication, have none.
func UnsupportedResponseType(requestType uint8) (uint8, bool) {
	if response, ok := ExpectedResponseType(requestType); ok {
		return response, true
	}
	switch requestType {
	case gtpv2.MessageRemoteUEReportNotification,
		gtpv2.MessageModifyBearerCommand, gtpv2.MessageDeleteBearerCommand, gtpv2.MessageBearerResourceCommand,
		gtpv2.MessagePGWDownlinkTriggeringNotification,
		gtpv2.MessageCreateIndirectDataForwardingTunnelRequest, gtpv2.MessageDeleteIndirectDataForwardingTunnelRequest:
		// Each of these answers is the next message type (TS 29.274 table 6.1-1).
		return requestType + 1, true
	}
	return 0, false
}

// UnsupportedResponse answers a request this node does not implement with
// cause #68 Service not supported, or returns nil for one-way messages. A
// Delete Bearer Failure Indication names each bearer of the command, and a
// Bearer Resource Failure Indication echoes the LBI and PTI.
func UnsupportedResponse(request gtpv2.Message, teid uint32) *gtpv2.Message {
	responseType, ok := UnsupportedResponseType(request.Header.MessageType)
	if !ok {
		return nil
	}
	ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseServiceNotSupported, 0)}
	switch request.Header.MessageType {
	case gtpv2.MessageDeleteBearerCommand:
		for _, grouped := range gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0) {
			children, err := grouped.Children()
			if err != nil {
				continue
			}
			if ebi, found := gtpv2.FindIE(children, gtpv2.IEEBI, 0); found {
				if context, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseServiceNotSupported, 0)); err == nil {
					ies = append(ies, context)
				}
			}
		}
	case gtpv2.MessageBearerResourceCommand:
		for _, typ := range []uint8{gtpv2.IEEBI, gtpv2.IEPTI} {
			if ie, found := request.Find(typ, 0); found {
				ies = append(ies, ie)
			}
		}
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: request.Header.HasTEID, MessageType: responseType, TEID: teid},
		IEs:    ies,
	}
}

func ExpectedResponseType(requestType uint8) (uint8, bool) {
	switch requestType {
	case gtpv2.MessageEchoRequest:
		return gtpv2.MessageEchoResponse, true
	case gtpv2.MessagePGWRestartNotification:
		return gtpv2.MessagePGWRestartNotificationAck, true
	case gtpv2.MessageDeletePDNConnectionSetRequest:
		return gtpv2.MessageDeletePDNConnectionSetResponse, true
	case gtpv2.MessageUpdatePDNConnectionSetRequest:
		return gtpv2.MessageUpdatePDNConnectionSetResponse, true
	case gtpv2.MessageCreateSessionRequest:
		return gtpv2.MessageCreateSessionResponse, true
	case gtpv2.MessageModifyBearerRequest:
		return gtpv2.MessageModifyBearerResponse, true
	case gtpv2.MessageModifyAccessBearersRequest:
		return gtpv2.MessageModifyAccessBearersResponse, true
	case gtpv2.MessageDeleteSessionRequest:
		return gtpv2.MessageDeleteSessionResponse, true
	case gtpv2.MessageCreateBearerRequest:
		return gtpv2.MessageCreateBearerResponse, true
	case gtpv2.MessageUpdateBearerRequest:
		return gtpv2.MessageUpdateBearerResponse, true
	case gtpv2.MessageDeleteBearerRequest:
		return gtpv2.MessageDeleteBearerResponse, true
	case gtpv2.MessageReleaseAccessBearersRequest:
		return gtpv2.MessageReleaseAccessBearersResponse, true
	case gtpv2.MessageDownlinkDataNotification:
		return gtpv2.MessageDownlinkDataNotificationAck, true
	case gtpv2.MessageChangeNotificationRequest:
		return gtpv2.MessageChangeNotificationResponse, true
	case gtpv2.MessageSuspendNotification:
		return gtpv2.MessageSuspendAcknowledge, true
	case gtpv2.MessageResumeNotification:
		return gtpv2.MessageResumeAcknowledge, true
	default:
		return 0, false
	}
}
