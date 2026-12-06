package radius

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Server is one accounting server and its shared secret (RFC 2866 section
// 3). Servers are tried in the order given.
type Server struct {
	Address netip.AddrPort
	Secret  []byte
}

// ClientConfig configures retransmission and failover (RFC 2866 section 2:
// the client retransmits, and may fail over to another server).
type ClientConfig struct {
	Servers []Server
	// Bind is the local address; zero lets the kernel choose.
	Bind netip.Addr
	// Timeout is the wait for each attempt, Attempts the tries per server.
	Timeout  time.Duration
	Attempts int
	// DeadTime keeps a server that failed every attempt out of rotation.
	DeadTime time.Duration
	// Sockets each carry up to 256 outstanding requests (the identifier).
	Sockets int
}

// Stats are cumulative client counters.
type Stats struct {
	Requests, Responses, Retransmissions, Failovers, Failures, BadResponses uint64
	ServersUp                                                               int
}

type outstanding struct {
	authenticator [16]byte
	secret        []byte
	server        netip.AddrPort
	answer        chan struct{}
}

type socket struct {
	conn    *net.UDPConn
	mu      sync.Mutex
	waiting map[uint8]*outstanding
	next    uint8
	free    chan struct{}
}

// Client sends Accounting-Requests. It is safe for concurrent use.
type Client struct {
	cfg     ClientConfig
	sockets []*socket
	next    atomic.Uint32
	mu      sync.Mutex
	deadAt  []time.Time
	closed  chan struct{}
	wg      sync.WaitGroup

	requests, responses, retransmissions, failovers, failures, bad atomic.Uint64
}

// NewClient opens the client's sockets.
func NewClient(cfg ClientConfig) (*Client, error) {
	if len(cfg.Servers) == 0 {
		return nil, errors.New("radius: at least one accounting server is required")
	}
	for _, server := range cfg.Servers {
		if !server.Address.IsValid() || server.Address.Port() == 0 || len(server.Secret) == 0 {
			return nil, errors.New("radius: every server needs an address, a port and a shared secret")
		}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if cfg.Attempts <= 0 {
		cfg.Attempts = 3
	}
	if cfg.DeadTime <= 0 {
		cfg.DeadTime = 30 * time.Second
	}
	if cfg.Sockets <= 0 {
		cfg.Sockets = 4
	}
	c := &Client{cfg: cfg, deadAt: make([]time.Time, len(cfg.Servers)), closed: make(chan struct{})}
	for range cfg.Sockets {
		local := &net.UDPAddr{}
		if cfg.Bind.IsValid() {
			local.IP = cfg.Bind.AsSlice()
		}
		conn, err := net.ListenUDP("udp", local)
		if err != nil {
			c.Close()
			return nil, err
		}
		s := &socket{conn: conn, waiting: make(map[uint8]*outstanding), free: make(chan struct{}, 1)}
		c.sockets = append(c.sockets, s)
		c.wg.Add(1)
		go c.read(s)
	}
	return c, nil
}

func (c *Client) read(s *socket) {
	defer c.wg.Done()
	buffer := make([]byte, maxLength)
	for {
		n, from, err := s.conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			select {
			case <-c.closed:
				return
			default:
				continue
			}
		}
		if n < headerLength {
			c.bad.Add(1)
			continue
		}
		s.mu.Lock()
		waiting := s.waiting[buffer[1]]
		s.mu.Unlock()
		if waiting == nil || netip.AddrPortFrom(from.Addr().Unmap(), from.Port()) != waiting.server ||
			!validResponse(buffer[:n], buffer[1], waiting.authenticator, waiting.secret) {
			// RFC 2866 section 3: a response that does not authenticate is
			// silently discarded.
			c.bad.Add(1)
			continue
		}
		select {
		case waiting.answer <- struct{}{}:
		default:
		}
	}
}

// validResponse accepts an Accounting-Response to the request with this
// Identifier and Request Authenticator (RFC 2866 sections 3 and 4.2).
func validResponse(raw []byte, identifier uint8, requestAuthenticator [16]byte, secret []byte) bool {
	return len(raw) >= headerLength && raw[0] == CodeAccountingResponse && raw[1] == identifier &&
		VerifyResponse(raw, requestAuthenticator, secret)
}

// reserve takes a free identifier on some socket. The identifier holds a nil
// placeholder until the request is published with its authenticator.
func (c *Client) reserve(ctx context.Context) (*socket, uint8, error) {
	for {
		start := int(c.next.Add(1))
		for offset := range c.sockets {
			s := c.sockets[(start+offset)%len(c.sockets)]
			s.mu.Lock()
			if len(s.waiting) < 256 {
				for {
					id := s.next
					s.next++
					if _, used := s.waiting[id]; !used {
						s.waiting[id] = nil
						s.mu.Unlock()
						return s, id, nil
					}
				}
			}
			s.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		case <-c.closed:
			return nil, 0, errors.New("radius: client closed")
		case <-c.sockets[start%len(c.sockets)].free:
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (s *socket) release(id uint8) {
	s.mu.Lock()
	delete(s.waiting, id)
	s.mu.Unlock()
	select {
	case s.free <- struct{}{}:
	default:
	}
}

// ErrNoServer means every server failed every attempt.
var ErrNoServer = errors.New("radius: no accounting server answered")

// Send delivers one Accounting-Request built by build, which receives the
// time since the accounted event (for Acct-Delay-Time, RFC 2866 section
// 5.2). Servers are tried in order, skipping those recently dead. It
// returns the index of the server that answered.
func (c *Client) Send(ctx context.Context, event time.Time, build func(delay time.Duration) []Attribute) (int, error) {
	c.requests.Add(1)
	order := c.order()
	first := true
	for position, index := range order {
		server := c.cfg.Servers[index]
		if position > 0 {
			c.failovers.Add(1)
		}
		ok, err := c.sendTo(ctx, server, event, build, &first)
		if err != nil {
			c.failures.Add(1)
			return 0, err
		}
		if ok {
			c.responses.Add(1)
			c.mu.Lock()
			c.deadAt[index] = time.Time{}
			c.mu.Unlock()
			return index, nil
		}
		c.mu.Lock()
		c.deadAt[index] = time.Now()
		c.mu.Unlock()
	}
	c.failures.Add(1)
	return 0, ErrNoServer
}

// order lists live servers first, preferred first, then dead ones.
func (c *Client) order() []int {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	live, dead := make([]int, 0, len(c.cfg.Servers)), []int{}
	for index := range c.cfg.Servers {
		if at := c.deadAt[index]; !at.IsZero() && now.Sub(at) < c.cfg.DeadTime {
			dead = append(dead, index)
			continue
		}
		live = append(live, index)
	}
	return append(live, dead...)
}

// sendTo makes the attempts on one server. RFC 2866 section 3: the
// Identifier changes when the Attributes change (Acct-Delay-Time does), and
// otherwise a retransmission is the same datagram from the same socket, so
// an answer to any earlier copy counts.
func (c *Client) sendTo(ctx context.Context, server Server, event time.Time, build func(time.Duration) []Attribute, first *bool) (bool, error) {
	var s *socket
	var id uint8
	var raw []byte
	var request *outstanding
	defer func() {
		if s != nil {
			s.release(id)
		}
	}()
	for attempt := 0; attempt < c.cfg.Attempts; attempt++ {
		if !*first {
			c.retransmissions.Add(1)
		}
		*first = false
		attributes := build(max(time.Since(event), 0))
		if s != nil {
			again, err := EncodeRequest(Packet{Code: CodeAccountingRequest, Identifier: id, Attributes: attributes}, server.Secret)
			if err != nil {
				return false, err
			}
			if !bytes.Equal(again, raw) {
				s.release(id)
				s = nil
			}
		}
		if s == nil {
			var err error
			if s, id, err = c.reserve(ctx); err != nil {
				s = nil
				return false, err
			}
			if raw, err = EncodeRequest(Packet{Code: CodeAccountingRequest, Identifier: id, Attributes: attributes}, server.Secret); err != nil {
				return false, err
			}
			request = &outstanding{secret: server.Secret, server: server.Address, answer: make(chan struct{}, 1)}
			copy(request.authenticator[:], raw[4:20])
			s.mu.Lock()
			s.waiting[id] = request
			s.mu.Unlock()
		}
		if _, err := s.conn.WriteToUDPAddrPort(raw, server.Address); err != nil {
			continue
		}
		timer := time.NewTimer(c.cfg.Timeout)
		select {
		case <-request.answer:
			timer.Stop()
			return true, nil
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false, ctx.Err()
		case <-c.closed:
			timer.Stop()
			return false, errors.New("radius: client closed")
		}
	}
	return false, nil
}

// Stats snapshots the counters.
func (c *Client) Stats() Stats {
	out := Stats{Requests: c.requests.Load(), Responses: c.responses.Load(), Retransmissions: c.retransmissions.Load(),
		Failovers: c.failovers.Load(), Failures: c.failures.Load(), BadResponses: c.bad.Load()}
	c.mu.Lock()
	now := time.Now()
	for _, at := range c.deadAt {
		if at.IsZero() || now.Sub(at) >= c.cfg.DeadTime {
			out.ServersUp++
		}
	}
	c.mu.Unlock()
	return out
}

// Close stops the client.
func (c *Client) Close() error {
	select {
	case <-c.closed:
		return nil
	default:
		close(c.closed)
	}
	for _, s := range c.sockets {
		s.conn.Close()
	}
	c.wg.Wait()
	return nil
}
