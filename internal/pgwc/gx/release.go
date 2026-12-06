package gx

import (
	"context"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

// TS 29.212 4.5.9 and 5.3.44. Causes 3 and 4 apply only on Sd.
const sessionReleaseCause = 1045

type releaseWork struct {
	Cause          uint8
	End, CreditEnd uint32
	Sent           bool
	Expires        int64 // Nonzero only after the CCR-T was answered.
}

func (w *releaseWork) valid() bool {
	return w != nil && w.Cause <= 2 && w.Expires >= 0 && (w.Expires == 0 || w.Sent)
}

func releaseCause(m *diam.Message) (uint8, bool, uint32) {
	found := false
	var cause uint8
	for _, a := range m.AVP {
		if a == nil || a.Code != sessionReleaseCause || a.VendorID != vendor {
			continue
		}
		v := uintValue([]*diam.AVP{a}, sessionReleaseCause, vendor)
		if found || v < 0 || v > 2 {
			return 0, true, diam.InvalidAVPValue
		}
		cause, found = uint8(v), true
	}
	if found {
		for _, a := range m.AVP {
			if a == nil || !(a.Code == sessionReleaseCause && a.VendorID == vendor || rarEnvelopeField(a)) {
				return 0, true, diam.AVPUnsupported
			}
		}
	}
	return cause, found, diam.Success
}

// ReleasePending is read during PGW-U reconciliation before the Gx worker
// starts. A restarted worker must never reinstall withdrawn PCC rules.
func (p *Peer) ReleasePending(id string) bool {
	if !p.cfg.SessionRelease || id == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bindings[id].Release != nil
}

func (p *Peer) queueRelease(id string, end uint32, cause uint8) (uint32, func()) {
	live, serving := p.lookup(id)
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.bindings[id]
	if !ok {
		return diam.UnknownSessionID, nil
	}
	if w := b.Release; w != nil {
		if w.End == end {
			if w.Cause != cause {
				return diam.InvalidAVPValue, nil
			}
			return diam.Success, nil
		}
		return diam.UnknownSessionID, nil
	}
	if p.closing[id] {
		return diam.UnknownSessionID, nil
	}
	now := time.Now().Unix()
	if slices.ContainsFunc(b.Receipts, func(r rarReceipt) bool { return r.End == end && r.Expires > now }) || b.Work != nil && b.Work.End == end || b.Rate != nil && b.Rate.RAR && b.Rate.End == end {
		return diam.InvalidAVPValue, nil
	}
	if _, busy := p.jobs[id]; busy || !p.admitRARAfterLoss(&b) || len(p.jobs) >= 2*cap(p.rules) {
		return diam.TooBusy, nil
	}
	if !serving || live.GxSessionID != id || live.APN != b.APN || live.State != session.StateActive {
		return diam.UnknownSessionID, nil
	}
	b.Release = &releaseWork{Cause: cause, End: end, CreditEnd: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
	if err := p.write(b); err != nil {
		return diam.UnableToComply, nil
	}
	p.jobs[id] = true
	return diam.Success, func() { p.mu.Lock(); p.jobs[id] = false; p.mu.Unlock(); p.signal() }
}

func (p *Peer) processRelease(ctx context.Context, b binding) bool {
	w := *b.Release
	if live, ok := p.lookup(b.ID); ok {
		if live.GxSessionID != b.ID || live.APN != b.APN || p.releasePDN(ctx, live.ID, b.ID) != nil {
			return false
		}
	}
	// TS 29.212 4.5.7. A missing CCA-T must not allocate another CC request
	// number or end-to-end identifier, including across a PGW-C restart.
	m := creditRequest(p.cfg, b.ID, b.APN, creditTerminate, b.Number+1)
	singleAVP(m.AVP, avp.TerminationCause, 0).Data = datatype.Enumerated(4) // RFC 6733, DIAMETER_ADMINISTRATIVE.
	m.Header.EndToEndID = w.CreditEnd
	if w.Sent {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	} else {
		w.Sent = true
		b.Release = &w
		p.mu.Lock()
		err := p.write(b)
		p.mu.Unlock()
		if err != nil {
			return false
		}
	}
	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	reply, err := p.exchange(op, m)
	if err != nil || checkCCA(reply, b.ID, creditTerminate, b.Number+1) != nil {
		return false
	}
	done := w
	done.Expires = time.Now().Add(4 * time.Minute).Unix()
	b.Release = &done
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.write(b); err != nil {
		return false
	}
	p.closing[b.ID] = true
	p.publishBindingCounts()
	return true
}
