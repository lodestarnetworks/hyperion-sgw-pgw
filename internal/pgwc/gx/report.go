package gx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
)

// TS 29.212 sections 4.5.12 and 5.3. Report the rule that actually failed.
const (
	chargingRuleReport             = 1018
	pccRuleStatus                  = 1019
	ruleFailureCode                = 1031
	resourceAllocationNotification = 1063
	successfulResourceAllocation   = 22
	resourceAllocationFailure      = 10
	maxRuleBytes                   = 16 << 10
)

// RFC 6733 sections 3 and 5.5.4: retain duplicate answers over the
// end-to-end ID uniqueness window without admitting an unbounded replay cache.
const maxReceipts = 32

type rarReceipt struct {
	End     uint32
	Digest  []byte
	Expires int64
}

type ruleWork struct {
	Operation               []byte // Only the validated rule, including its flow filters.
	Name                    []byte
	Notify                  bool
	End                     uint32 // End-to-end identifier of the authenticated RAR.
	ReportEnd               uint32 // Stable across retransmissions of the same CCR-U.
	Applied, Active, Failed bool
}

func (b binding) advanced() bool {
	return b.Loss != nil || b.Number != 0 || b.Rate != nil || b.Release != nil || b.Work != nil || len(b.Receipts) != 0 ||
		b.Report != 0 || len(b.Reported) != 0 || b.Location != nil || b.Initial != nil || b.Access != nil
}

// Older readers reject an envelope without an ID. This includes compacted
// snapshots, preventing an old PGW from terminating this session with number 1.
type extendedBinding struct {
	Amendment   *ownedAmendment     `json:"owned_qos_amendment,omitempty"`
	Terminal    *terminalCredit     `json:"ordinary_termination,omitempty"`
	Subscribed  *subscribedEnvelope `json:"subscribed_rate_progress,omitempty"`
	Loss        *binding            `json:"bearer_loss_progress,omitempty"`
	AMBR        *binding            `json:"apn_ambr_progress,omitempty"`
	Termination *binding            `json:"session_termination,omitempty"`
	Policy      *binding            `json:"rule_progress,omitempty"`
	Batch       *binding            `json:"rule_batch_progress,omitempty"`
}

func (b binding) encode() ([]byte, error) {
	if b.owner != nil {
		return b.encodeAmendment()
	}
	if b.Terminal != nil {
		return b.encodeTerminal()
	}
	if b.hasSubscribed() {
		return b.encodeSubscribed()
	}
	return b.encodeBase()
}

func (b binding) encodeBase() ([]byte, error) {
	if b.Loss != nil {
		return json.Marshal(extendedBinding{Loss: &b})
	}
	if b.Rate != nil {
		return json.Marshal(extendedBinding{AMBR: &b})
	}
	if b.Release != nil {
		return json.Marshal(extendedBinding{Termination: &b})
	}
	if len(b.More) != 0 {
		return json.Marshal(extendedBinding{Batch: &b})
	}
	if b.advanced() {
		return json.Marshal(extendedBinding{Policy: &b})
	}
	return json.Marshal(b)
}

func readBinding(data []byte) (binding, bool, error) {
	var v extendedBinding
	if err := json.Unmarshal(data, &v); err != nil {
		return binding{}, false, err
	}
	if v.Amendment != nil {
		return v.readAmendment()
	}
	if v.Terminal != nil {
		return v.readTerminal()
	}
	if v.Subscribed != nil {
		if v.Loss != nil || v.AMBR != nil || v.Termination != nil || v.Policy != nil || v.Batch != nil {
			return binding{}, true, errors.New("gx: mixed subscribed-rate journal versions")
		}
		return v.Subscribed.decode()
	}
	return readBaseBinding(data, v)
}

func readBaseBinding(data []byte, v extendedBinding) (binding, bool, error) {
	if v.Loss != nil {
		b := v.Loss
		if v.Policy != nil || v.AMBR != nil || v.Termination != nil || v.Batch != nil || b.Rate != nil || b.Release != nil || len(b.More) != 0 || b.Work != nil || !validRARReceipts(b.Receipts) || b.Number == 0 || b.Number == math.MaxUint32 || !b.Loss.valid() {
			return binding{}, true, errors.New("gx: invalid resource loss")
		}
		return *b, true, nil
	}
	if v.AMBR != nil {
		b := v.AMBR
		if v.Policy != nil || v.Batch != nil || v.Termination != nil || b.Work != nil || len(b.More) != 0 || b.Release != nil || !b.Rate.valid() || b.Rate.Stage == rateReport && b.Number == 0 || b.Rate.RAR && len(b.Receipts) >= maxReceipts {
			return binding{}, true, errors.New("gx: invalid APN-AMBR work")
		}
		v.Policy = b
	} else if (v.Policy != nil && v.Policy.Rate != nil) || (v.Batch != nil && v.Batch.Rate != nil) || (v.Termination != nil && v.Termination.Rate != nil) {
		return binding{}, true, errors.New("gx: rate without version envelope")
	}
	if v.Termination != nil {
		b := v.Termination
		if v.Policy != nil || v.Batch != nil || b.Work != nil || len(b.More) != 0 || !b.Release.valid() {
			return binding{}, true, errors.New("gx: invalid session termination record")
		}
		v.Policy = b
	} else if (v.Batch != nil && v.Batch.Release != nil) || (v.Policy != nil && v.Policy.Release != nil) {
		return binding{}, true, errors.New("gx: termination without version envelope")
	}
	if v.Batch != nil {
		if v.Policy != nil || v.Batch.Work == nil || len(v.Batch.More) == 0 || len(v.Batch.More) >= maxRulesPerRAR {
			return binding{}, true, errors.New("gx: invalid rule batch")
		}
		v.Policy = v.Batch
	} else if v.Policy != nil && len(v.Policy.More) != 0 {
		return binding{}, true, errors.New("gx: batch without version envelope")
	}
	if v.Policy != nil {
		b := *v.Policy
		if b.Loss != nil || !b.advanced() || b.Number == math.MaxUint32 || !validRARReceipts(b.Receipts) {
			return binding{}, true, errors.New("gx: invalid rule progress")
		}
		rules := b.ruleList()
		var total int
		seen := make(map[string]bool, len(rules))
		pending := false
		for _, w := range rules {
			total += len(w.Operation)
			if len(w.Name) == 0 || len(w.Name) > 255 || len(w.Operation) == 0 || total > maxRuleBytes || seen[string(w.Name)] || (pending && w.Applied) || (!w.Applied && (w.Failed || w.Active)) {
				return binding{}, true, errors.New("gx: invalid stored rule progress")
			}
			seen[string(w.Name)] = true
			pending = !w.Applied
			m, err := w.message(b.ID)
			if err != nil {
				return binding{}, true, err
			}
			_, parsed, code := splitRuleRequest(m)
			if code != diam.Success || len(parsed) != 1 || !bytes.Equal(parsed[0].Name, w.Name) {
				return binding{}, true, errors.New("gx: stored rule name or operation mismatch")
			}
		}

		return b, true, nil
	}
	var b binding
	err := json.Unmarshal(data, &b)
	if b.advanced() || len(b.More) != 0 {
		err = errors.New("gx: invalid legacy binding")
	}
	return b, false, err
}

func validRARReceipts(receipts []rarReceipt) bool {
	return len(receipts) <= maxReceipts && !slices.ContainsFunc(receipts, func(r rarReceipt) bool { return len(r.Digest) != sha256.Size || r.Expires <= 0 })
}

func (w *ruleWork) message(id string) (*diam.Message, error) {
	operation, err := diam.DecodeAVP(w.Operation, application, dict.Default)
	if err != nil {
		return nil, err
	}
	m := diam.NewRequest(diam.ReAuth, application, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	m.AddAVP(operation)
	return m, nil
}

func ruleDigest(raw []byte, notify bool) []byte {
	h := sha256.New()
	if notify {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	h.Write(raw)
	return h.Sum(nil)
}

func (p *Peer) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Peer) queueRAR(id string, m *diam.Message) (uint32, func()) {
	if cause, found, code := releaseCause(m); found {
		if !p.cfg.SessionRelease {
			return diam.AVPUnsupported, nil
		}
		if code != diam.Success {
			return code, nil
		}
		return p.queueRelease(id, m.Header.EndToEndID, cause)
	}
	if containsRate(m) {
		return p.queueRate(id, m)
	}
	envelope, rules, code := splitRuleRequest(m)
	if code != diam.Success {
		return code, nil
	}
	digest := requestDigest(rules)
	p.mu.Lock()
	b, exists := p.bindings[id]
	if !exists || p.closing[id] || b.Release != nil {
		p.mu.Unlock()
		return diam.UnknownSessionID, nil
	}
	cached := b.duplicate(m.Header.EndToEndID, digest, time.Now().Unix())
	p.mu.Unlock()
	if cached != 0 {
		return cached, nil
	}
	var owner gateway.DedicatedQoSOwner
	for _, w := range rules {
		operation, err := diam.DecodeAVP(w.Operation, application, dict.Default)
		if err != nil {
			return diam.InvalidAVPValue, nil
		}
		candidate := *envelope
		candidate.AVP = append(slices.Clone(envelope.AVP), operation)
		code = p.validate(context.Background(), id, &candidate, &owner)
		if code != diam.Success {
			return code, nil
		}
	}
	if owner.Session != 0 && len(rules) != 1 {
		return diam.InvalidAVPValue, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists = p.bindings[id]
	if !exists || p.closing[id] || b.Release != nil {
		return diam.UnknownSessionID, nil
	}
	now := time.Now().Unix()
	if code := b.duplicate(m.Header.EndToEndID, digest, now); code != 0 {
		return code, nil
	}
	if b.Work != nil || !p.admitRARAfterLoss(&b) {
		return diam.TooBusy, nil
	}
	receipts := slices.DeleteFunc(slices.Clone(b.Receipts), func(r rarReceipt) bool { return r.Expires <= now })
	if len(receipts) >= maxReceipts || len(p.jobs) >= 2*cap(p.rules) {
		return diam.TooBusy, nil
	}
	b.Receipts = receipts
	if _, busy := p.jobs[id]; busy {
		return diam.TooBusy, nil
	}
	if b.Number >= math.MaxUint32-1 {
		return diam.UnableToComply, nil
	}
	rules[0].End = m.Header.EndToEndID
	rules[0].ReportEnd = diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID
	if owner.Session != 0 {
		b.owner = &owner
	}
	b.Work, b.More = &rules[0], rules[1:]
	if err := p.write(b); err != nil {
		return diam.UnableToComply, nil
	}
	p.jobs[id] = true
	return diam.Success, func() {
		p.mu.Lock()
		p.jobs[id] = false
		p.mu.Unlock()
		p.signal()
	}
}

func (p *Peer) processJobs(ctx context.Context, wg *sync.WaitGroup) {
	p.mu.Lock()
	defer p.mu.Unlock()
	running := 0
	for _, active := range p.jobs {
		if active {
			running++
		}
	}
	for id, busy := range p.jobs {
		if running >= cap(p.rules) {
			break
		}
		if busy {
			continue
		}
		b := p.bindings[id]
		p.jobs[id] = true
		running++
		wg.Add(1)
		go func() {
			defer wg.Done()
			var done bool
			if b.Loss != nil {
				done = p.processLoss(ctx, b)
			} else if b.Initial != nil {
				done = p.processInitialRules(ctx, b)
			} else if b.Rate == nil && b.Release == nil && b.Work == nil && p.accessPending(b.ID) {
				done = p.processAccess(ctx, b)
			} else if b.Rate != nil {
				done = p.processRate(ctx, b)
			} else if b.Release != nil {
				done = p.processRelease(ctx, b)
			} else if b.Work == nil {
				done = p.processLocation(ctx, b)
			} else {
				done = p.processRule(ctx, b)
			}
			p.mu.Lock()
			if done && p.bindings[b.ID].Rate == nil && !p.locationPending(b.ID) && !p.accessPending(b.ID) {
				delete(p.jobs, b.ID)
			} else {
				p.jobs[b.ID] = false
			}
			p.mu.Unlock()
			if done {
				p.signal()
			}
		}()
	}
}

func (p *Peer) processRule(ctx context.Context, b binding) bool {
	rules := b.ruleList()
	retransmit := rules[len(rules)-1].Applied
	if !retransmit {
		for i := range rules {
			w := &rules[i]
			if w.Applied {
				continue
			}
			m, err := w.message(b.ID)
			if err != nil {
				return false
			}
			var result uint32
			if b.owner != nil {
				result = p.applyAmendment(ctx, b, m)
				if result == diam.TooBusy {
					return false
				}
			} else {
				result = p.handler(ctx, b.ID, m)
			}
			if ctx.Err() != nil {
				return false
			}
			current, _ := p.lookup(b.ID)
			key := ruleID(b.ID, w.Name)
			if current.DefaultRule.Owner == key {
				if result == diam.TooBusy || current.DefaultRule.Pending {
					return false
				}
				w.Active = !current.DefaultRule.Closed
			}
			for _, bearer := range current.DedicatedBearers {
				if bearer.PolicyID == key {
					w.Active = true
					break
				}
			}
			w.Applied, w.Failed = true, result != diam.Success
			// A committed prefix must never be applied again after restart.
			// Copy it before publishing since workers and duplicate RARs run concurrently.
			snapshot := slices.Clone(rules)
			b.Work, b.More = &snapshot[0], snapshot[1:]
			if i == len(rules)-1 {
				b.Receipts = append(slices.Clone(b.Receipts), rarReceipt{End: rules[0].End, Digest: requestDigest(rules), Expires: time.Now().Add(4 * time.Minute).Unix()})
				if slices.ContainsFunc(rules, func(r ruleWork) bool { return r.Failed || r.Notify }) {
					b.Number++
				} else {
					b.owner, b.Work, b.More = nil, nil, nil
				}
			}
			p.mu.Lock()
			err = p.write(b)
			p.mu.Unlock()
			if err != nil {
				return false
			}
		}
		if b.Work == nil {
			return true
		}
	}
	// TS 29.212 4.5.12: each affected rule carries its own actual status.
	m := creditRequest(p.cfg, b.ID, b.APN, creditUpdate, b.Number)
	m.Header.EndToEndID = rules[0].ReportEnd
	if retransmit {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	}
	success := false
	for _, w := range rules {
		if !w.Notify && !w.Failed {
			continue
		}
		report := []*diam.AVP{diam.NewAVP(avp.ChargingRuleName, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(w.Name))}
		state := 1
		if w.Active {
			state = 0
		}
		report = append(report, diam.NewAVP(pccRuleStatus, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(state)))
		if w.Failed {
			report = append(report, diam.NewAVP(ruleFailureCode, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(resourceAllocationFailure)))
		} else {
			success = true
		}
		m.NewAVP(chargingRuleReport, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: report})
	}
	if success {
		m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(successfulResourceAllocation))
	}
	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.update(op, m)
	cancel()
	if err != nil || !creditAnswerMatches(reply, b.ID, creditUpdate, b.Number) {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	rc, issuer, resultErr := creditResult(reply)
	if resultErr != nil || issuer != 0 {
		return false
	}
	if rc == diam.Success {
		if !p.closing[b.ID] && !p.consumeRateAnswer(&b, reply) {
			return false
		}
	} else if rc != diam.UnknownSessionID || !p.gone(b.ID) {
		return false
	}
	b.owner, b.Work, b.More = nil, nil, nil
	return p.write(b) == nil
}

// An acknowledgment with new PCC rules or mandatory policy requires enforcement.
// Keep the report pending instead of silently claiming that policy took effect.
func reportAcknowledged(m *diam.Message) bool {
	for _, a := range m.AVP {
		if a.VendorID == 0 {
			switch a.Code {
			case avp.SessionID, avp.AuthApplicationID, avp.CCRequestType, avp.CCRequestNumber, avp.ResultCode, avp.OriginHost, avp.OriginRealm, avp.OriginStateID, avp.ProxyInfo, avp.RouteRecord:
				continue
			}
		}
		if a.Flags&avp.Mbit != 0 || a.VendorID == vendor && (a.Code == avp.ChargingRuleInstall || a.Code == avp.ChargingRuleRemove || a.Code == avp.QoSInformation || a.Code == avp.EventTrigger || a.Code == sessionReleaseCause) {
			return false
		}
	}
	return true
}
