package gx

import (
	"bytes"
	"context"
	"math"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type lossWork struct {
	Request  gateway.BearerLoss
	End      uint32
	Sent     bool
	Decision gateway.LossDecision
}

func (w *lossWork) valid() bool {
	if w == nil {
		return false
	}
	r := w.Request
	return r.PDN != 0 && r.EBI >= 5 && r.EBI <= 15 && r.UserTEID != 0 && r.Peer.Addr().Is4() && r.Peer.Port() != 0 && r.Sequence >= 0x800000 && r.Sequence <= 0xffffff && len(r.Name) > 0 && len(r.Name) <= 255 && w.Decision <= gateway.LossRefused && (w.Sent || w.Decision == gateway.LossPending)
}
func sameLoss(a, b gateway.BearerLoss) bool {
	return a.PDN == b.PDN && a.EBI == b.EBI && a.UserTEID == b.UserTEID && a.Peer == b.Peer && a.Sequence == b.Sequence && bytes.Equal(a.Name, b.Name)
}
func lossOwner(s session.Session, id string, r gateway.BearerLoss) bool {
	c := s.BearerCommand
	b := s.DedicatedBearers[r.EBI]
	return s.GxSessionID == id && s.ID == r.PDN && s.State == session.StateActive && c != nil && c.Dynamic && !c.Confirmed && c.UserTEID == r.UserTEID && c.EBI == r.EBI && c.Sequence == r.Sequence && c.Peer == r.Peer && b.PGWUser.TEID == r.UserTEID && b.PolicyID == ruleID(id, r.Name) && bytes.Equal(r.Name, b.GxRuleName)
}

// ReserveBearerLoss serializes the local command WAL append with RAR
// admission. A pending allocation report must settle before the QER can
// close, including when PGW-C restarts immediately after the append.
func (p *Peer) ReserveBearerLoss(id string, reserve func() error) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	_, busy := p.jobs[id]
	if !exists || p.closing[id] || busy || b.Subscribed != nil || p.servingSubscribedPending(id) || b.Work != nil || b.Rate != nil || b.Release != nil || b.Loss != nil && b.Loss.Decision == gateway.LossPending {
		return false, nil
	}
	return true, reserve()
}

// Called under p.mu immediately before new RAR work is committed. Duplicate
// RARs have already had the opportunity to use their existing receipt.
func (p *Peer) admitRARAfterLoss(b *binding) bool {
	if b.Subscribed != nil || p.servingSubscribedPending(b.ID) {
		return false
	}
	return p.admitAfterLoss(b)
}

func (p *Peer) admitAfterLoss(b *binding) bool {
	if !p.cfg.ReportBearerLoss {
		return true
	}
	if b.Loss != nil && b.Loss.Decision == gateway.LossPending {
		return false
	}
	live, ok := p.lookup(b.ID)
	if ok && live.BearerCommand != nil && live.BearerCommand.Dynamic {
		return false
	}
	b.Loss = nil
	return true
}

// ReportBearerLoss queues exactly one durable CCR-U after the native PCEF
// confirms its dedicated QER closed. The journal binds retries to the
// installed rule and original S5 transaction, independent of any replacement.
func (p *Peer) ReportBearerLoss(ctx context.Context, id string, r gateway.BearerLoss) gateway.LossDecision {
	p.mu.Lock()
	lookup := p.lookup
	p.mu.Unlock()
	if !p.cfg.ReportBearerLoss || lookup == nil {
		return gateway.LossPending
	}
	s, ok := lookup(id)
	if !ok || !lossOwner(s, id, r) {
		return gateway.LossPending
	}
	p.mu.Lock()
	b, ok := p.bindings[id]
	if !ok || p.closing[id] || b.APN != s.APN {
		p.mu.Unlock()
		return gateway.LossPending
	}
	if b.Loss != nil && sameLoss(b.Loss.Request, r) && b.Loss.Decision != gateway.LossPending {
		decision := b.Loss.Decision
		p.mu.Unlock()
		return decision
	}
	if b.Loss == nil || !sameLoss(b.Loss.Request, r) {
		_, busy := p.jobs[id]
		if busy || b.Subscribed != nil || p.servingSubscribedPending(id) || b.Work != nil || b.Rate != nil || b.Release != nil || b.Loss != nil && b.Loss.Decision == gateway.LossPending || b.Number >= math.MaxUint32-1 || len(p.jobs) >= 2*cap(p.rules) {
			p.mu.Unlock()
			return gateway.LossPending
		}
		r.Name = slices.Clone(r.Name)
		w := &lossWork{Request: r, End: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
		if !w.valid() {
			p.mu.Unlock()
			return gateway.LossPending
		}
		b.Number++
		b.Loss = w
		if err := p.write(b); err != nil {
			p.mu.Unlock()
			return gateway.LossPending
		}
		p.jobs[id] = false
		p.signal()
	}
	wait := p.lossWait[id]
	if wait == nil {
		wait = make(chan struct{})
		p.lossWait[id] = wait
	}
	p.mu.Unlock()
	select {
	case <-ctx.Done():
		return gateway.LossPending
	case <-wait:
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if w := p.bindings[id].Loss; w != nil && sameLoss(w.Request, r) {
		return w.Decision
	}
	return gateway.LossPending
}

func (p *Peer) processLoss(ctx context.Context, b binding) bool {
	w := *b.Loss
	retry := w.Sent
	if !retry {
		w.Sent = true
		attempted := w
		b.Loss = &attempted
		p.mu.Lock()
		err := p.write(b)
		p.mu.Unlock()
		if err != nil {
			return false
		}
	}
	m := creditRequest(p.cfg, b.ID, b.APN, creditUpdate, b.Number)
	m.Header.EndToEndID = w.End
	if retry {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	}
	// TS 29.212 4.5.6: a terminated dedicated bearer is INACTIVE (1)
	// with RESOURCE_ALLOCATION_FAILURE (10), not a temporary loss event.
	m.NewAVP(chargingRuleReport, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.ChargingRuleName, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(w.Request.Name)),
		diam.NewAVP(pccRuleStatus, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(1)),
		diam.NewAVP(ruleFailureCode, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(resourceAllocationFailure)),
	}})
	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.update(op, m)
	cancel()
	if err != nil || !creditAnswerMatches(reply, b.ID, creditUpdate, b.Number) {
		return false
	}
	code, issuer, err := creditResult(reply)
	if err != nil || issuer != 0 || code < 2000 || code >= 3000 && code < 5000 {
		return false
	}
	w.Decision = gateway.LossRefused
	live, found := p.lookup(b.ID)
	if !found || live.APN != b.APN || !lossOwner(live, b.ID, w.Request) {
		live = session.Session{}
	}
	if code == diam.Success && lossAnswerAllows(reply, w.Request.Name, live) {
		w.Decision = gateway.LossApproved
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b.Loss = &w
	if err := p.write(b); err != nil {
		return false
	}
	if done := p.lossWait[b.ID]; done != nil {
		close(done)
		delete(p.lossWait, b.ID)
	}
	return true
}

// A PCRF may explicitly remove the reported rule. Other rule operations,
// quotas, or mandatory policy need separate enforcement before release.
func lossAnswerAllows(reply *diam.Message, name []byte, live session.Session) bool {
	out, ok := withoutRepeatedGrant(reply, live, false)
	if !ok {
		return false
	}
	envelope := *out
	envelope.AVP = nil
	removed := false
	for _, a := range out.AVP {
		if a == nil || a.Data == nil {
			return false
		}
		if a.VendorID == vendor && a.Code == avp.ChargingRuleRemove {
			group, ok := a.Data.(*diam.GroupedAVP)
			if removed || !ok || len(group.AVP) != 1 || !bytes.Equal(singleValue(group.AVP, avp.ChargingRuleName, vendor), name) {
				return false
			}
			removed = true
		} else {
			envelope.AVP = append(envelope.AVP, a)
		}
	}
	return reportAcknowledged(&envelope)
}

// A changed aggregate can pass to an existing APN-AMBR executor when enabled.
// Other repeated default policy must be complete and equivalent.
func withoutRepeatedGrant(reply *diam.Message, live session.Session, allowRateChange bool) (*diam.Message, bool) {
	out := *reply
	out.AVP = nil
	seen := make(map[uint32]bool, 3)
	for _, a := range reply.AVP {
		if a == nil || a.Data == nil {
			return nil, false
		}
		if a.VendorID == vendor && (a.Code == 1049 || a.Code == avp.QoSInformation || a.Code == avp.SupportedFeatures) {
			if seen[a.Code] {
				return nil, false
			}
			seen[a.Code] = true
			if unchangedDefaultGrant(a, live) {
				continue
			}
			if a.Code != avp.QoSInformation || !allowRateChange {
				return nil, false
			}
		}
		out.AVP = append(out.AVP, a)
	}
	return &out, true
}

// TS 29.212 §§5.3.16 and 5.3.48. Accept repeated policy on a CCA-U only
// when the complete decoded values match this PDN's effective access grant.
func unchangedDefaultGrant(a *diam.AVP, s session.Session) bool {
	if a.Code == avp.SupportedFeatures {
		// The PCEF offered no optional feature lists on this association.
		group, err := diam.DecodeGroupedFromBytes(a.Data.Serialize(), application, dict.Default)
		return a.Flags&avp.Mbit == 0 && err == nil && len(group.AVP) == 3 &&
			uintValue(group.AVP, avp.VendorID, 0) == int64(vendor) &&
			uintValue(group.AVP, avp.FeatureListID, vendor) > 0 && uintValue(group.AVP, avp.FeatureList, vendor) >= 0
	}
	group, ok := a.Data.(*diam.GroupedAVP)
	if !ok || s.ID == 0 || s.State != session.StateActive {
		return false
	}
	fields := group.AVP
	if a.Code == 1049 {
		if !s.GxDefaultPreemption.Recorded || s.QCI < 5 || s.QCI > 9 || len(fields) != 2 ||
			!allPolicyFields(fields, avp.QoSClassIdentifier, avp.AllocationRetentionPriority) {
			return false
		}
		arp := children(fields, avp.AllocationRetentionPriority)
		qos, valid := parsePolicyQoS(fields)
		return valid && allPolicyFields(arp, avp.PriorityLevel, avp.PreemptionCapability, avp.PreemptionVulnerability) &&
			qos.QCI == s.QCI && qos.ARP == s.ARP && qos.PreemptionCapable == s.GxDefaultPreemption.Capable && qos.PreemptionVulnerable == s.GxDefaultPreemption.Vulnerable
	}
	if !allPolicyFields(fields, 1040, 1041, 2848, 2849) {
		return false
	}
	ul, okUL := authorizedRate(fields, 1041, 2849)
	dl, okDL := authorizedRate(fields, 1040, 2848)
	return okUL && okDL && ul == s.APNAMBRUplinkBPS && dl == s.APNAMBRDownlinkBPS
}
