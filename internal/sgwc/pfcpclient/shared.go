package pfcpclient

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Shared is one PFCP endpoint for several SGW-U associations. An SGW-U
// sends its requests (Session Report, Node Report, Heartbeat) to the SGW-C's
// PFCP port (TS 29.244 clause 7.2.2), so every association of one SGW-C uses
// the same local address and port. Requests are handed to the Client whose
// SGW-U sent them; requests from any other peer are ignored.
//
// Node report replies are cached per endpoint; a Client resetting the cache
// epoch after an association change also retires other SGW-Us' cached
// replies, so a retransmitted node report may be handled twice. Node reports
// only update path state, which tolerates that.
type Shared struct {
	endpoint *pfcptransport.Endpoint
	mu       sync.RWMutex
	clients  map[netip.AddrPort]*Client
}

// Listen opens a shared PFCP endpoint.
func Listen(listen netip.AddrPort, transport pfcptransport.Config) (*Shared, error) {
	s := &Shared{clients: make(map[netip.AddrPort]*Client)}
	endpoint, err := pfcptransport.Listen(listen, s.handle, transport)
	if err != nil {
		return nil, err
	}
	s.endpoint = endpoint
	return s, nil
}

// NewOnShared creates a Client for one SGW-U on a shared endpoint. Its
// config.Listen is replaced by the endpoint's address.
func NewOnShared(config Config, shared *Shared) (*Client, error) {
	if shared == nil {
		return nil, fmt.Errorf("sgwc PFCP: missing shared endpoint")
	}
	return newClient(config, shared)
}

func (s *Shared) register(c *Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.clients[c.config.Remote]; exists {
		return fmt.Errorf("sgwc PFCP: SGW-U %s configured twice", c.config.Remote)
	}
	s.clients[c.config.Remote] = c
	return nil
}

func (s *Shared) unregister(c *Client) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.clients[c.config.Remote] == c {
		delete(s.clients, c.config.Remote)
	}
}

func (s *Shared) handle(ctx context.Context, peer netip.AddrPort, request pfcp.Message) (*pfcp.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	s.mu.RLock()
	c := s.clients[peer]
	s.mu.RUnlock()
	if c == nil {
		return nil, nil
	}
	return c.handle(ctx, peer, request)
}

func (s *Shared) Serve(ctx context.Context) error { return s.endpoint.Serve(ctx) }
func (s *Shared) Close() error                    { return s.endpoint.Close() }
func (s *Shared) LocalAddr() netip.AddrPort       { return s.endpoint.LocalAddr() }
func (s *Shared) TransportCounters() pfcptransport.Counters {
	return s.endpoint.Counters()
}
