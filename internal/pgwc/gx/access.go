package gx

import (
	"bytes"
	"context"
	"math"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// RAT and UE time zone changes (B5; TS 29.212 clause 5.3.7: Event-Triggers
// RAT_CHANGE and UE_TIME_ZONE_CHANGE). When the PCRF arms them in a CCA and
// gx.report_access_changes is on, a RAT type or UE time zone that the SGW
// relays on S5 (Modify Bearer, Change Notification; TS 23.401 clause 5.3.4.1)
// and that differs from what the PCRF last heard is sent in a CCR-U with the
// matching Event-Trigger and RAT-Type or 3GPP-MS-TimeZone. As for location
// reports, a change is staged in memory, coalesced, and becomes journalled
// work with a reserved CC-Request-Number before it is sent.
type accessWork struct {
	RAT      uint8  `json:",omitempty"` // GTP RAT type (TS 29.274 clause 8.17); 0 unchanged
	TimeZone []byte `json:",omitempty"` // nil unchanged
	End      uint32
	Sent     bool  `json:",omitempty"`
	Attempts uint8 `json:",omitempty"`
}

type accessChange struct {
	rat      uint8
	timeZone []byte
}

const maxAccessAttempts = 5

// ReportAccess stages a RAT type (0: none seen) and UE time zone (nil: none
// seen) observed on S5 for Gx session id. It never waits for the PCRF.
func (p *Peer) ReportAccess(id string, rat uint8, timeZone []byte) error {
	if !p.cfg.ReportAccessChanges || rat == 0 && timeZone == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	if !exists || b.Report&accessMask == 0 || p.closing[id] || b.Release != nil || b.Terminal != nil {
		return nil
	}
	known := b
	if b.Access != nil {
		// Compare with what the report in progress will tell the PCRF.
		if b.Access.RAT != 0 {
			known.RAT = b.Access.RAT
		}
		if b.Access.TimeZone != nil {
			known.TimeZone = b.Access.TimeZone
		}
	}
	// The newest observation wins: a value back to what the PCRF knows
	// cancels a staged change of it.
	change := p.stagedAccess[id]
	if rat != 0 {
		change.rat = 0
		if _, ok := gxRAT(rat); ok && b.Report&reportRAT != 0 && rat != known.RAT {
			change.rat = rat
		}
	}
	if timeZone != nil {
		change.timeZone = nil
		if len(timeZone) == 2 && b.Report&reportTZ != 0 && !bytes.Equal(timeZone, known.TimeZone) {
			change.timeZone = bytes.Clone(timeZone)
		}
	}
	if change.rat == 0 && change.timeZone == nil {
		delete(p.stagedAccess, id)
		return nil
	}
	if p.stagedAccess == nil {
		p.stagedAccess = make(map[string]accessChange)
	}
	p.stagedAccess[id] = change
	if _, busy := p.jobs[id]; !busy {
		p.jobs[id] = false
		p.signal()
	}
	return nil
}

// accessPending reports staged or journalled access work. The caller holds p.mu.
func (p *Peer) accessPending(id string) bool {
	_, staged := p.stagedAccess[id]
	return staged || p.bindings[id].Access != nil
}

// AccessReports counts access-change CCR-Us answered by the PCRF.
func (p *Peer) AccessReports() uint64 { return p.accessReports.Load() }

func (p *Peer) processAccess(ctx context.Context, b binding) bool {
	p.mu.Lock()
	current, ok := p.bindings[b.ID]
	staged, hasStaged := p.stagedAccess[b.ID]
	delete(p.stagedAccess, b.ID)
	if !ok {
		p.mu.Unlock()
		return true
	}
	if p.closing[b.ID] || current.Release != nil || current.Terminal != nil || current.Report&accessMask == 0 {
		if current.Access == nil {
			p.mu.Unlock()
			return true
		}
		current.Access = nil
		err := p.write(current)
		p.mu.Unlock()
		return err == nil
	}
	if current.Access == nil {
		if !hasStaged {
			p.mu.Unlock()
			return true
		}
		current.Access = &accessWork{RAT: staged.rat, TimeZone: staged.timeZone, End: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
	} else if hasStaged {
		// Observed after this report was journalled: next round.
		p.stagedAccess[b.ID] = staged
	}
	w := *current.Access
	retransmit := w.Sent
	if !retransmit {
		if current.Number >= math.MaxUint32-1 {
			current.Access = nil
			err := p.write(current)
			p.mu.Unlock()
			return err == nil
		}
		current.Number++
		w.Sent = true
		current.Access = &w
		if err := p.write(current); err != nil {
			p.mu.Unlock()
			return false
		}
	}
	number := current.Number
	m := creditRequest(p.cfg, current.ID, current.APN, creditUpdate, number)
	m.Header.EndToEndID = w.End
	if retransmit {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	}
	if rat, ok := gxRAT(w.RAT); ok && w.RAT != 0 {
		m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(ratChange))
		m.NewAVP(avp.RATType, avp.Vbit, vendor, datatype.Enumerated(rat))
	}
	if len(w.TimeZone) == 2 {
		m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(ueTimeZoneChange))
		m.NewAVP(avp.TGPPMSTimeZone, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(w.TimeZone))
	}
	p.mu.Unlock()

	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.update(op, m)
	cancel()
	var rc, issuer int64
	if err == nil && creditAnswerMatches(reply, b.ID, creditUpdate, number) {
		rc, issuer, err = creditResult(reply)
	} else if err == nil {
		err = errUnmatchedAnswer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	current, ok = p.bindings[b.ID]
	if !ok || current.Access == nil || current.Access.End != w.End {
		return !p.accessPending(b.ID)
	}
	// As for location reports: a success may re-arm triggers and carry an
	// APN-AMBR change, which is taken on; any other policy in it cannot be
	// enforced here, so the report is repeated rather than claimed.
	settled := false
	if err == nil && issuer == 0 && rc == diam.Success {
		stripped, rearmed := withoutLocationTriggers(reply, enabledTriggers(p.cfg))
		attempt := current
		if rearmed != nil {
			attempt.Report = *rearmed
		}
		if p.closing[b.ID] || p.consumeRateAnswer(&attempt, stripped) {
			current, settled = attempt, true
			p.accessReports.Add(1)
		}
	} else if err == nil {
		settled = true // refused, or the PCRF lost the session: repeating cannot help
	}
	if !settled {
		next := *current.Access
		next.Attempts++
		if next.Attempts < maxAccessAttempts && ctx.Err() == nil {
			current.Access = &next
			_ = p.write(current)
			return false
		}
	}
	// Whatever the PCRF answered, it now has these values or refused them;
	// a later change starts a new report.
	if w.RAT != 0 {
		current.RAT = w.RAT
	}
	if w.TimeZone != nil {
		current.TimeZone = w.TimeZone
	}
	current.Access = nil
	if err := p.write(current); err != nil {
		return false
	}
	return !p.accessPending(b.ID)
}
