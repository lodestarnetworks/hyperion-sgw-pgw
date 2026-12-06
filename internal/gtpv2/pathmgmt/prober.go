// Package pathmgmt implements GTPv2-C path management: periodic Echo Request
// to every peer, path failure detection and restart detection through the
// peer's Recovery IE (TS 29.274 clause 7.1 and TS 23.007).
package pathmgmt

import (
	"context"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// DefaultInterval is the Echo Request period used when none is configured.
// TS 23.007 leaves T(echo) to the operator but requires it to be at least
// 60 seconds per path.
const DefaultInterval = 60 * time.Second

const maxConcurrentEchoes = 32

// Transport is the part of the GTPv2-C endpoint the prober needs. Do must
// retransmit (T3/N3) before it reports a timeout.
type Transport interface {
	Do(context.Context, netip.AddrPort, gtpv2.Message) (gtpv2.Message, error)
}

type Config struct {
	Transport Transport
	// Interval between echo rounds; zero selects DefaultInterval.
	Interval time.Duration
	// Recovery is this node's restart counter, sent in every Echo Request.
	Recovery uint8
	// Interface-specific feature mask, TS 29.274 §11.2.2.
	NodeFeatures uint8
	// Peers returns the current GTP-C peers of the interface.
	Peers func() []netip.AddrPort
	// OnResponse receives every Echo Response, for Recovery IE restart
	// detection.
	OnResponse func(context.Context, netip.AddrPort, gtpv2.Message)
	// OnPathChange is called when a peer stops answering (after N3
	// retransmissions) or answers again.
	OnPathChange func(peer netip.AddrPort, up bool)
}

type Counters struct {
	EchoRequests uint64
	EchoFailures uint64
	PathFailures uint64
	PathsDown    uint64
}

type Prober struct {
	config Config

	mu sync.Mutex
	// Last completed probe result for each monitored peer. A missing peer has no observation.
	up map[netip.AddrPort]bool

	echoRequests atomic.Uint64
	echoFailures atomic.Uint64
	pathFailures atomic.Uint64
}

func New(config Config) *Prober {
	if config.Interval == 0 {
		config.Interval = DefaultInterval
	}
	return &Prober{config: config, up: make(map[netip.AddrPort]bool)}
}

// Run probes every peer once per interval until ctx ends.
func (p *Prober) Run(ctx context.Context) {
	if p == nil || p.config.Transport == nil || p.config.Peers == nil || p.config.Interval < 0 {
		return
	}
	ticker := time.NewTicker(p.config.Interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.Round(ctx)
		}
	}
}

// Round sends one Echo Request to every current peer and waits for the
// outcomes.
func (p *Prober) Round(ctx context.Context) {
	peers := p.config.Peers()
	slots := make(chan struct{}, maxConcurrentEchoes)
	var wg sync.WaitGroup
	for _, peer := range peers {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Add(1)
		go func(peer netip.AddrPort) {
			defer wg.Done()
			defer func() { <-slots }()
			p.probe(ctx, peer)
		}(peer)
	}
	wg.Wait()
	p.forgetGone(peers)
}

func (p *Prober) probe(ctx context.Context, peer netip.AddrPort) {
	p.echoRequests.Add(1)
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(p.config.Recovery)},
	}
	if p.config.NodeFeatures != 0 {
		request.IEs = append(request.IEs, gtpv2.IE{Type: gtpv2.IENodeFeatures, Value: []byte{p.config.NodeFeatures}})
	}
	response, err := p.config.Transport.Do(ctx, peer, request)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		p.echoFailures.Add(1)
		p.setPath(peer, false)
		return
	}
	p.setPath(peer, true)
	if p.config.OnResponse != nil {
		p.config.OnResponse(ctx, peer, response)
	}
}

func (p *Prober) setPath(peer netip.AddrPort, up bool) {
	p.mu.Lock()
	wasUp, known := p.up[peer]
	// The initial successful probe is not a recovery event.
	changed := known && wasUp != up || !known && !up
	p.up[peer] = up
	p.mu.Unlock()
	if !changed {
		return
	}
	if !up {
		p.pathFailures.Add(1)
	}
	if p.config.OnPathChange != nil {
		p.config.OnPathChange(peer, up)
	}
}

// forgetGone drops path state for peers that are no longer in use.
func (p *Prober) forgetGone(current []netip.AddrPort) {
	keep := make(map[netip.AddrPort]struct{}, len(current))
	for _, peer := range current {
		keep[peer] = struct{}{}
	}
	p.mu.Lock()
	for peer := range p.up {
		if _, ok := keep[peer]; !ok {
			delete(p.up, peer)
		}
	}
	p.mu.Unlock()
}

// PathState describes an observed GTP-C peer, never a subscriber address.
type PathState struct {
	Interface string         `json:"interface"`
	Peer      netip.AddrPort `json:"peer"`
	Up        bool           `json:"up"`
}

// Paths omits peers until their first probe completes and after they leave the probe set.
func (p *Prober) Paths(iface string) []PathState {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	paths := make([]PathState, 0, len(p.up))
	for peer, up := range p.up {
		paths = append(paths, PathState{Interface: iface, Peer: peer, Up: up})
	}
	p.mu.Unlock()
	sort.Slice(paths, func(i, j int) bool { return paths[i].Peer.Compare(paths[j].Peer) < 0 })
	return paths
}

func (p *Prober) Counters() Counters {
	if p == nil {
		return Counters{}
	}
	p.mu.Lock()
	var down uint64
	for _, up := range p.up {
		if !up {
			down++
		}
	}
	p.mu.Unlock()
	return Counters{
		EchoRequests: p.echoRequests.Load(), EchoFailures: p.echoFailures.Load(),
		PathFailures: p.pathFailures.Load(), PathsDown: down,
	}
}
