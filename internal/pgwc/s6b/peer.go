package s6b

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/policyapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type sessionOwner interface {
	KnownAAASession(string) bool
	ReleaseAAASession(context.Context, string)
}

type Peer struct {
	cfg           config.S6bPeer
	assoc         *gx.Association
	mu            sync.Mutex
	ledger        *ledger
	owner         sessionOwner
	limit         int
	failed        error
	activeCreates map[string]bool
}

func bindingKey(path string) ([]byte, error) {
	encoded, err := policyapi.LoadTokenFile(path)
	if err != nil {
		return nil, errors.New("s6b: could not read owner-only binding_key_file")
	}
	key, err := hex.DecodeString(string(bytes.TrimSpace(encoded)))
	if err != nil || len(key) != 32 {
		return nil, errors.New("s6b: binding key must contain 64 hexadecimal digits")
	}
	return key, nil
}
func Open(cfg config.S6bPeer, path string, maxBytes int64, maxSessions int, identity []byte, active []session.Session) (*Peer, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	key, err := bindingKey(cfg.BindingKeyFile)
	if err != nil {
		return nil, err
	}
	l, err := openLedger(cfg, path, maxBytes, identity, key, active, false)
	if err != nil {
		return nil, err
	}
	p := &Peer{cfg: cfg, ledger: l, limit: 2*maxSessions + 32, activeCreates: make(map[string]bool)}
	p.assoc = gx.NewAssociation(cfg.DiameterPeer(), application, "s6b AAA", []uint32{diam.AA, diam.SessionTermination}, map[uint32]gx.RequestHandler{diam.AbortSession: p.request, diam.ReAuth: p.request})
	return p, nil
}
func (p *Peer) Close() error { return p.ledger.journal.Close() }
func (p *Peer) Ready() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failed == nil && p.assoc.Ready()
}

func (p *Peer) save(b binding) error {
	if p.failed != nil {
		return p.failed
	}
	if err := p.ledger.write(b); err != nil {
		p.failed = errors.New("s6b: private state unavailable")
		return p.failed
	}
	return nil
}
func (p *Peer) Authorize(ctx context.Context, r gateway.AccessAuthorization) (string, error) {
	nai, err := permanentNAI(r.IMSI, p.cfg.HomePLMN)
	if err != nil {
		return "", err
	}
	if !p.Ready() {
		return "", errors.New("s6b: AAA unavailable")
	}
	if r.ExistingSession != "" {
		p.mu.Lock()
		b, ok := p.ledger.rows[r.ExistingSession]
		p.mu.Unlock()
		if !ok || b.NAI != nai || b.APN != r.APN || b.PGW != r.PGW || b.Work != "" {
			return "", errors.New("s6b: active binding unavailable")
		}
		if err := aa(ctx, p.assoc, b.ID, nai, b.APN, b.PGW); err != nil {
			return "", err
		}
		return b.ID, nil
	}
	var token [16]byte
	rand.Read(token[:])
	id := fmt.Sprintf("%s;%d;%d;%x", p.cfg.OriginHost, binary.BigEndian.Uint32(token[:4]), binary.BigEndian.Uint32(token[4:8]), token[8:])
	b := binding{ID: id, NAI: nai, APN: r.APN, PGW: r.PGW}
	p.mu.Lock()
	if len(p.ledger.rows) >= p.limit {
		p.mu.Unlock()
		return "", errors.New("s6b: binding capacity exhausted")
	}
	if err := p.save(b); err != nil {
		p.mu.Unlock()
		return "", err
	}
	p.activeCreates[id] = true
	p.mu.Unlock()
	err = aa(ctx, p.assoc, id, nai, b.APN, b.PGW)
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.activeCreates, id)
	if err != nil {
		if errors.Is(err, gateway.ErrAccessDenied) {
			b.Work = workForget
		} else {
			b.Work, b.Cause = workClose, gateway.AccessLogout
		}
		if e := p.save(b); e != nil {
			return "", e
		}
		return "", err
	}
	return id, nil
}
func (p *Peer) Terminate(id string, cause gateway.AccessTerminationCause) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.ledger.rows[id]
	if !ok || b.Work == workClose {
		return
	}
	if b.Work == workAbort {
		cause = gateway.AccessAdministrative
	}
	b.Work, b.Cause = workClose, cause
	p.save(b)
}

// On receipt of ASR/RAR (TS 29.273 sections 9.1.2.4/5), durably record
// the accepted action before ASA/RAA. The worker performs GTP and Diameter
// exchanges outside the association reader and outside the ledger lock.
func (p *Peer) request(a *gx.Association, c diam.Conn, m *diam.Message) {
	id := textAVP(m, avp.SessionID)
	result := uint32(diam.AuthorizationRejected)
	if a.Trusted(c, m) && one(m, avp.DestinationHost) != nil && id != "" {
		p.mu.Lock()
		b, ok := p.ledger.rows[id]
		switch {
		case !ok || p.owner == nil || p.activeCreates[id] || !p.owner.KnownAAASession(id) || b.Work == workClose:
			result = diam.UnknownSessionID
		case textAVP(m, avp.UserName) != b.NAI:
			result = diam.AuthorizationRejected
		case m.Header.CommandCode == diam.ReAuth && (hasField(m, 1522, 10415) || one(m, avp.ReAuthRequestType) == nil || number(m, avp.ReAuthRequestType) != 0):
			result = diam.UnableToComply
		default:
			if m.Header.CommandCode == diam.AbortSession {
				b.Work = workAbort
			} else if b.Work != workAbort {
				b.Work = workReauth
			}
			if p.save(b) == nil {
				result = diam.Success
			} else {
				result = diam.UnableToComply
			}
		}
		p.mu.Unlock()
	}
	ans := a.Answer(m, result)
	if id != "" {
		ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id)))
	}
	ans.WriteTo(c)
}

func (p *Peer) Run(ctx context.Context, owner sessionOwner) {
	p.mu.Lock()
	p.owner = owner
	p.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); p.assoc.Run(ctx) }()
	defer func() { <-done }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.runPending(ctx)
		}
	}
}
func (p *Peer) runPending(ctx context.Context) {
	p.mu.Lock()
	var batch []binding
	for _, b := range p.ledger.rows {
		if b.Work != "" {
			batch = append(batch, b)
		}
	}
	p.mu.Unlock()
	for _, b := range batch {
		if ctx.Err() != nil {
			return
		}
		op, cancel := context.WithTimeout(ctx, 5*time.Second)
		switch b.Work {
		case workAbort:
			p.owner.ReleaseAAASession(op, b.ID)
		case workReauth:
			err := aa(op, p.assoc, b.ID, b.NAI, b.APN, b.PGW)
			if err == nil {
				p.finish(b, "")
			} else if errors.Is(err, gateway.ErrAccessDenied) || errors.Is(err, invalidAnswer) {
				p.finish(b, workAbort)
			}
		case workClose:
			if err := terminate(op, p.assoc, b.ID, b.NAI, b.Cause); err == nil {
				p.finish(b, workForget)
			}
		}
		cancel()
	}
}
func (p *Peer) finish(before binding, work string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if current, ok := p.ledger.rows[before.ID]; ok && current == before {
		current.Work = work
		p.save(current)
	}
}

func (p *Peer) Bindings() int { p.mu.Lock(); defer p.mu.Unlock(); return len(p.ledger.rows) }

// WithDrained holds the stopped private journal's ownership lock while
// preparing a rollback to a release which cannot finish outstanding STRs.
func WithDrained(c config.S6bPeer, path string, limit int64, identity []byte, fn func() error) error {
	key, err := bindingKey(c.BindingKeyFile)
	if err != nil {
		return err
	}
	l, err := openLedger(c, path, limit, identity, key, nil, true)
	if err != nil {
		return err
	}
	defer l.journal.Close()
	if len(l.rows) != 0 {
		return errors.New("s6b: drain all registered PDNs and wait for their termination acknowledgements before rollback")
	}
	return fn()
}
