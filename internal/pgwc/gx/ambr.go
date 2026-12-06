package gx

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

const (
	rateApply                  = "apply"
	rateRestorePlane           = "restore_plane"
	rateRestoreBoth            = "restore_access_and_plane"
	rateReport                 = "report_retained_rate"
	apnAMBRModificationFailure = 29
)

type rateWork struct {
	Update, Before             gateway.APNRate // A zero direction in Update means leave that direction unchanged.
	Stage                      string
	RAR, Attempted, ReportSent bool
	End, ReportEnd             uint32
}

func (w *rateWork) valid() bool {
	if w == nil || !validDirection(w.Before.Uplink) || !validDirection(w.Before.Downlink) ||
		(w.Update.Uplink == 0 && w.Update.Downlink == 0) || w.Update.Uplink != 0 && !validDirection(w.Update.Uplink) || w.Update.Downlink != 0 && !validDirection(w.Update.Downlink) {
		return false
	}
	if w.Stage != rateApply && !w.Attempted || w.ReportSent && w.Stage != rateReport {
		return false
	}
	switch w.Stage {
	case rateApply, rateRestorePlane, rateRestoreBoth, rateReport:
		return true
	}
	return false
}
func validDirection(bps uint64) bool { return bps > 0 && bps%1000 == 0 && bps/1000 <= math.MaxUint32 }
func (w *rateWork) target() gateway.APNRate {
	r := w.Before
	if w.Update.Uplink != 0 {
		r.Uplink = w.Update.Uplink
	}
	if w.Update.Downlink != 0 {
		r.Downlink = w.Update.Downlink
	}
	return r
}
func rateDigest(r gateway.APNRate) []byte {
	data := []byte("Gx unconditional APN-AMBR v1")
	data = binary.BigEndian.AppendUint64(data, r.Uplink)
	data = binary.BigEndian.AppendUint64(data, r.Downlink)
	sum := sha256.Sum256(data)
	return sum[:]
}

func containsRate(m *diam.Message) bool {
	for _, a := range m.AVP {
		if a != nil && a.Code == avp.QoSInformation && a.VendorID == vendor {
			return true
		}
	}
	return false
}

// TS 29.212 4.5.5.7 allows UL and DL together or individually. Enforce
// unconditional policy only. Reject a mixed rule, timed or conditional grant.
func parseRate(m *diam.Message, answer bool) (gateway.APNRate, uint32) {
	var update gateway.APNRate
	var group *diam.GroupedAVP
	var envelope diam.Message
	for _, a := range m.AVP {
		if a == nil || a.Data == nil {
			return update, diam.InvalidAVPValue
		}
		if a.Code == avp.QoSInformation && a.VendorID == vendor {
			var ok bool
			if group != nil {
				return update, diam.InvalidAVPValue
			}
			if group, ok = a.Data.(*diam.GroupedAVP); !ok {
				return update, diam.InvalidAVPValue
			}
		} else if answer {
			envelope.AVP = append(envelope.AVP, a)
		} else if !rarEnvelopeField(a) {
			return update, diam.AVPUnsupported
		}
	}
	if answer && !reportAcknowledged(&envelope) {
		return update, diam.AVPUnsupported
	}
	if group == nil || len(group.AVP) == 0 || !allPolicyFields(group.AVP, 1040, 1041, 2848, 2849) {
		return update, diam.InvalidAVPValue
	}
	direction := func(base, ext uint32) (uint64, bool) {
		has := slices.ContainsFunc(group.AVP, func(a *diam.AVP) bool { return a.Code == base || a.Code == ext })
		if !has {
			return 0, true
		}
		rate, ok := authorizedRate(group.AVP, base, ext)
		return rate, ok && validDirection(rate)
	}
	var ul, dl bool
	update.Uplink, ul = direction(1041, 2849)
	update.Downlink, dl = direction(1040, 2848)
	if !ul || !dl {
		return update, diam.InvalidAVPValue
	}
	return update, diam.Success
}

func (p *Peer) ReplayAPNRate(id string) (gateway.APNRate, bool) {
	if !p.cfg.UpdateAPNAMBR || id == "" {
		return gateway.APNRate{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	w := p.bindings[id].Rate
	if w == nil {
		return gateway.APNRate{}, false
	}
	if w.Stage == rateApply {
		return w.target(), true
	}
	return w.Before, true
}
func newRateWork(update gateway.APNRate, live session.Session) *rateWork {
	return &rateWork{Update: update, Before: gateway.SessionAPNRate(live), Stage: rateApply, ReportEnd: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
}
func (p *Peer) queueRate(id string, m *diam.Message) (uint32, func()) {
	if !p.cfg.UpdateAPNAMBR {
		return diam.AVPUnsupported, nil
	}
	update, code := parseRate(m, false)
	if code != diam.Success {
		return code, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.bindings[id]
	if !ok || p.closing[id] || b.Release != nil {
		return diam.UnknownSessionID, nil
	}
	now := time.Now().Unix()
	end := m.Header.EndToEndID
	if code := b.duplicate(end, rateDigest(update), now); code != 0 {
		return code, nil
	}
	if _, busy := p.jobs[id]; busy || !p.admitRARAfterLoss(&b) || len(p.jobs) >= 2*cap(p.rules) {
		return diam.TooBusy, nil
	}
	// Read the retained rate after the prior job has committed and left this queue.
	live, found := p.lookup(id)
	if !found || live.GxSessionID != id || live.APN != b.APN || live.State != session.StateActive {
		return diam.UnknownSessionID, nil
	}
	w := newRateWork(update, live)
	if !w.valid() || b.Number >= math.MaxUint32-1 {
		return diam.UnableToComply, nil
	}
	b.Receipts = slices.DeleteFunc(slices.Clone(b.Receipts), func(r rarReceipt) bool { return r.Expires <= now })
	if len(b.Receipts) >= maxReceipts {
		return diam.TooBusy, nil
	}
	w.RAR = true
	w.End = end
	b.Rate = w
	if p.write(b) != nil {
		return diam.UnableToComply, nil
	}
	p.jobs[id] = true
	return diam.Success, func() { p.mu.Lock(); p.jobs[id] = false; p.mu.Unlock(); p.signal() }
}

// CCA-U can acknowledge an existing CCR-U and provision the next APN limit.
// Commit both actions in one Gx WAL record before retiring the original work.
func (p *Peer) consumeRateAnswer(b *binding, reply *diam.Message) bool {
	if p.cfg.ReportBearerLoss {
		live, found := p.lookup(b.ID)
		if !found || live.GxSessionID != b.ID || live.APN != b.APN {
			live = session.Session{}
		}
		var ok bool
		reply, ok = withoutRepeatedGrant(reply, live, p.cfg.UpdateAPNAMBR)
		if !ok {
			return false
		}
	}
	if !containsRate(reply) {
		return reportAcknowledged(reply)
	}
	if !p.cfg.UpdateAPNAMBR || b.Number >= math.MaxUint32-1 {
		return false
	}
	update, code := parseRate(reply, true)
	if code != diam.Success {
		return false
	}
	live, ok := p.lookup(b.ID)
	if !ok || live.GxSessionID != b.ID || live.APN != b.APN {
		return false
	}
	w := newRateWork(update, live)
	if !w.valid() {
		return false
	}
	b.Rate = w
	return true
}
func finishRate(b *binding, w *rateWork) {
	if w.RAR {
		b.Receipts = append(slices.Clone(b.Receipts), rarReceipt{End: w.End, Digest: rateDigest(w.Update), Expires: time.Now().Add(4 * time.Minute).Unix()})
	}
	b.Rate = nil
}

func (p *Peer) processRate(ctx context.Context, b binding) bool {
	w := *b.Rate
	save := func() bool { snap := w; b.Rate = &snap; p.mu.Lock(); defer p.mu.Unlock(); return p.write(b) == nil }
	live, exists := p.lookup(b.ID)
	if !exists || live.State != session.StateActive || live.GxSessionID != b.ID || live.APN != b.APN {
		finishRate(&b, &w)
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.write(b) == nil
	}
	if w.Stage != rateReport {
		if w.Stage == rateApply {
			prior := w.Attempted
			if !prior {
				w.Attempted = true
				if !save() {
					return false
				}
			}
			result := gateway.APNRateApplied
			if gateway.SessionAPNRate(live) != w.target() {
				result = p.setRate(ctx, live.ID, b.ID, w.target(), true)
			}
			if ctx.Err() != nil {
				return false
			}
			switch result {
			case gateway.APNRateApplied, gateway.APNRateGone:
				finishRate(&b, &w)
				p.mu.Lock()
				defer p.mu.Unlock()
				return p.write(b) == nil
			case gateway.APNRateRetry:
				return false
			case gateway.APNRatePlaneFailure, gateway.APNRateAccessDenied:
				w.Stage = rateRestorePlane
				if prior {
					w.Stage = rateRestoreBoth
				}
			default:
				w.Stage = rateRestoreBoth
			}
			if !save() {
				return false
			}
		}
		result := p.setRate(ctx, live.ID, b.ID, w.Before, w.Stage == rateRestoreBoth)
		if result == gateway.APNRateGone {
			return false
		}
		if result != gateway.APNRateApplied || ctx.Err() != nil {
			return false
		}
		w.Stage = rateReport
		b.Number++
		if !save() {
			return false
		}
	}
	// TS 29.212 4.5.5.7: report only the rate actually retained, after
	// compensation is confirmed. Preserve the same CCR-U over a restart.
	m := creditRequest(p.cfg, b.ID, b.APN, creditUpdate, b.Number)
	m.Header.EndToEndID = w.ReportEnd
	if w.ReportSent {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	} else {
		w.ReportSent = true
		if !save() {
			return false
		}
	}
	m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(apnAMBRModificationFailure))
	fields := appendRate(nil, 1041, 2849, w.Before.Uplink)
	fields = appendRate(fields, 1040, 2848, w.Before.Downlink)
	m.NewAVP(avp.QoSInformation, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: fields})
	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	reply, err := p.update(op, m)
	if err != nil || !creditAnswerMatches(reply, b.ID, creditUpdate, b.Number) {
		return false
	}
	rc, issuer, err := creditResult(reply)
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil || issuer != 0 || rc != diam.Success && !(p.gone(b.ID) && rc == diam.UnknownSessionID) {
		return false
	}
	finishRate(&b, &w)
	if rc == diam.Success && !p.closing[b.ID] && !p.consumeRateAnswer(&b, reply) {
		return false
	}
	return p.write(b) == nil
}
