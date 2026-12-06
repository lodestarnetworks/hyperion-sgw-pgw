package gx

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// Keep the complete last policy binding until the terminal CCA is confirmed.
// The tagged outer record prevents an older reader from replacing an already
// transmitted CCR-T with another Diameter transaction.
type terminalCredit struct {
	Base json.RawMessage
	End  *uint32
}

func (b binding) encodeTerminal() ([]byte, error) {
	end := b.Terminal
	b.Terminal = nil
	base, err := b.encode()
	if err != nil {
		return nil, err
	}
	return json.Marshal(extendedBinding{Terminal: &terminalCredit{Base: base, End: end}})
}

func (p *Peer) hasTerminal() bool {
	for _, b := range p.bindings {
		if b.Terminal != nil {
			return true
		}
	}
	return false
}

func (p *Peer) sendOrdinaryTermination(ctx context.Context, id string) bool {
	// A disconnected transport cannot transmit a new request. If it disconnects
	// after recording intent, retry conservatively with T set.
	if !p.Ready() {
		return false
	}
	p.mu.Lock()
	b, exists := p.bindings[id]
	if _, busy := p.jobs[id]; !exists || !p.closing[id] || busy || b.Release != nil {
		p.mu.Unlock()
		return true
	}
	if b.Number == math.MaxUint32 {
		p.mu.Unlock()
		return false
	}
	m := creditRequest(p.cfg, b.ID, b.APN, creditTerminate, b.Number+1)
	if b.Terminal != nil {
		m.Header.EndToEndID = *b.Terminal
		m.Header.CommandFlags |= diam.RetransmittedFlag
	} else {
		end := m.Header.EndToEndID
		b.Terminal = &end
		if err := p.write(b); err != nil {
			p.mu.Unlock()
			return false
		}
	}
	p.jobs[id] = true
	p.mu.Unlock()

	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.exchange(op, m)
	cancel()
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.jobs, id)
	if err != nil {
		return false
	}
	if checkCCA(reply, b.ID, creditTerminate, b.Number+1) != nil {
		return true
	}
	b.Delete = true
	return p.write(b) == nil
}

func (e extendedBinding) readTerminal() (binding, bool, error) {
	r := e.Terminal
	if e.Policy != nil || e.Batch != nil || e.Termination != nil || e.Loss != nil || e.AMBR != nil || e.Subscribed != nil || r.End == nil {
		return binding{}, true, errors.New("gx: invalid ordinary termination journal envelope")
	}
	var inner extendedBinding
	if json.Unmarshal(r.Base, &inner) != nil || inner.Terminal != nil {
		return binding{}, true, errors.New("gx: invalid terminal policy binding")
	}
	b, _, err := readBinding(r.Base)
	if err != nil {
		return binding{}, true, err
	}
	if b.Number == math.MaxUint32 || b.Release != nil || b.Work != nil || b.Rate != nil || b.Loss != nil && b.Loss.Decision == gateway.LossPending {
		return binding{}, true, errors.New("gx: incompatible terminal policy work")
	}
	b.Terminal = r.End
	return b, true, nil
}
