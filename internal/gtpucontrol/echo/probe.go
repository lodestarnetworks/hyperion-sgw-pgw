// Package echo supervises a configured GTP-U next hop on its owning worker socket.
package echo

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

type Owner struct {
	Controller netip.AddrPort
	Epoch      uint64
}
type Control[K comparable] interface {
	WithPathOwner(K, func(Owner))
	ReportUserPath(context.Context, K, Owner, bool, func(func() error) error) error
}
type Probe[K comparable] struct {
	peer                            netip.Addr
	path                            K
	control                         Control[K]
	socket                          *net.UDPConn
	interval, timeout               time.Duration
	retries                         int
	mu                              sync.Mutex
	next, deadline                  time.Time
	sequence                        uint16
	attempts                        int
	down, reportedDown, recoveryDue bool
	announcedTo                     Owner
	pendingOwner                    Owner
	recordTX                        func(int)
	stats                           *Stats
}
type Stats struct{ Sent, Retries, Replies, Failures, Recoveries, ReportsFailed, ReportsAck, WriteErrors atomic.Uint64 }

func (p *Probe[K]) poll(clock func() time.Time) {
	active := false
	p.control.WithPathOwner(p.path, func(owner Owner) {
		active = true
		p.mu.Lock()
		defer p.mu.Unlock()
		now := clock()
		if p.attempts > 0 && p.pendingOwner != owner {
			p.attempts = 0
		}
		if p.attempts > 0 {
			if now.Before(p.deadline) {
				return
			}
			if p.attempts > p.retries {
				p.attempts = 0
				if !p.down {
					p.down = true
					p.stats.Failures.Add(1)
				}
				return
			}
		} else {
			if now.Before(p.next) {
				return
			}
			p.sequence++
		}
		request, _ := gtpu.Marshal(gtpu.Header{Version: gtpu.Version, ProtocolType: true, Sequence: true, SequenceNumber: p.sequence, MessageType: gtpu.MessageEchoRequest}, nil)
		if err := udpstats.SendControl(p.socket, request, netip.AddrPortFrom(p.peer, 2152)); err != nil {
			p.stats.WriteErrors.Add(1)
			if p.attempts == 0 {
				p.next = now.Add(p.timeout)
			} else {
				p.deadline = now.Add(p.timeout)
			}
			return
		}
		sentAt := clock()
		if p.attempts == 0 {
			p.pendingOwner = owner
			p.next = sentAt.Add(p.interval)
		} else {
			p.stats.Retries.Add(1)
		}
		p.attempts++
		p.deadline = sentAt.Add(p.timeout)
		p.stats.Sent.Add(1)
		p.recordTX(len(request))
	})
	if !active {
		p.mu.Lock()
		p.attempts = 0
		p.mu.Unlock()
	}
}
func (p *Probe[K]) Reply(seq uint16, now time.Time) {
	p.control.WithPathOwner(p.path, func(owner Owner) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.attempts == 0 || p.sequence != seq || p.pendingOwner != owner || !now.Before(p.deadline) {
			return
		}
		p.attempts = 0
		p.stats.Replies.Add(1)
		if p.down {
			p.down = false
			p.stats.Recoveries.Add(1)
		}
	})
}
func (p *Probe[K]) publish(ctx context.Context) {
	var owner Owner
	p.control.WithPathOwner(p.path, func(o Owner) { owner = o })
	if !owner.Controller.IsValid() {
		return
	}
	p.mu.Lock()
	down := p.down
	need := down && (!p.reportedDown || owner != p.announcedTo) || !down && p.recoveryDue
	p.mu.Unlock()
	if !need {
		return
	}
	err := p.control.ReportUserPath(ctx, p.path, owner, !down, func(write func() error) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		if down != p.down {
			return errors.New("GTP-U path changed before report delivery")
		}
		err := write()
		if err == nil {
			if down {
				p.recoveryDue = true
			} else {
				p.reportedDown = false
			}
		}
		return err
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.stats.ReportsFailed.Add(1)
		return
	}
	p.announcedTo = owner
	p.reportedDown = down
	if !down {
		p.recoveryDue = false
	}
	p.stats.ReportsAck.Add(1)
}
func (p *Probe[K]) run(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.poll(time.Now)
		}
	}
}
func (p *Probe[K]) reportLoop(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.publish(ctx)
		}
	}
}

// New constructs a probe with a random initial sequence. The caller publishes
// a bounded set of configured peers and retains the existing UDP socket.
func New[K comparable](key K, peer netip.Addr, socket *net.UDPConn, control Control[K], interval, timeout time.Duration, retries int, stats *Stats, recordTX func(int)) (*Probe[K], error) {
	if interval < time.Minute || interval > time.Hour || timeout < time.Second || timeout > 10*time.Second || retries < 1 || retries > 5 || timeout*time.Duration(1+retries) >= interval {
		return nil, errors.New("invalid GTP-U path echo timers")
	}
	var seed [2]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return &Probe[K]{path: key, peer: peer, socket: socket, control: control, interval: interval, timeout: timeout, retries: retries, stats: stats, recordTX: recordTX, sequence: binary.BigEndian.Uint16(seed[:])}, nil
}
func (p *Probe[K]) Start(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(2)
	go p.run(ctx, wg)
	go p.reportLoop(ctx, wg)
}
func (p *Probe[K]) Down() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.down }
