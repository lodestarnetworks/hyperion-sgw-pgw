package gx

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// PCC rules a CCA-I installs that this PCEF cannot apply at attach (B5). TS
// 29.212 clause 4.5.12: when installing or activating PCC rules fails in
// pull mode (rules provided in a CCA), the PCEF sends a new CCR with a
// Charging-Rule-Report per affected rule, PCC-Rule-Status INACTIVE and the
// Rule-Failure-Code (clause 5.3.38). With gx.report_initial_rule_failures
// the PDN connection is accepted and:
//   - a predefined rule name or rule base name, unknown to this PCEF, is
//     reported UNKNOWN_RULE_NAME;
//   - a dynamic rule (Charging-Rule-Definition) is reported NO_BEARER_BOUND:
//     this PCEF creates dedicated bearers only for rules installed after the
//     PDN connection exists (RAR).
//
// The report is journalled on the binding before the PDN connection is
// answered, and its CC-Request-Number is reserved before it is sent, so a
// restart retransmits rather than renumbers. Mapped predefined default rules
// (gx.predefined_default_rules) keep their own strict check.
const (
	ruleFailureUnknownName  = 1  // UNKNOWN_RULE_NAME
	ruleFailureNoBearer     = 15 // NO_BEARER_BOUND
	pccRuleInactive         = 1
	maxInitialRuleReports   = 32
	maxInitialReportRetries = 5
)

type initialRule struct {
	Name []byte
	Base bool  `json:",omitempty"` // Charging-Rule-Base-Name
	Code uint8 // Rule-Failure-Code
}

type initialRules struct {
	Rules    []initialRule
	End      uint32
	Sent     bool  `json:",omitempty"`
	Attempts uint8 `json:",omitempty"`
}

// initialRuleFailures lists the rules a CCA-I installs, each with the
// reason this PCEF cannot apply it.
func initialRuleFailures(m *diam.Message) ([]initialRule, error) {
	var out []initialRule
	add := func(name []byte, base bool, code uint8) error {
		if len(name) == 0 || len(name) > 255 {
			return errors.New("gx: invalid PCC rule name in CCA-I")
		}
		if !slices.ContainsFunc(out, func(r initialRule) bool { return r.Base == base && bytes.Equal(r.Name, name) }) {
			out = append(out, initialRule{Name: bytes.Clone(name), Base: base, Code: code})
		}
		return nil
	}
	for _, a := range m.AVP {
		if a == nil || a.VendorID != vendor || a.Code != avp.ChargingRuleInstall {
			continue
		}
		group, ok := a.Data.(*diam.GroupedAVP)
		if !ok {
			return nil, errors.New("gx: malformed Charging-Rule-Install in CCA-I")
		}
		for _, member := range group.AVP {
			if member == nil || member.VendorID != vendor || member.Data == nil {
				continue
			}
			var err error
			switch member.Code {
			case avp.ChargingRuleName:
				err = add(member.Data.Serialize(), false, ruleFailureUnknownName)
			case avp.ChargingRuleBaseName:
				err = add(member.Data.Serialize(), true, ruleFailureUnknownName)
			case avp.ChargingRuleDefinition:
				definition, ok := member.Data.(*diam.GroupedAVP)
				if !ok {
					return nil, errors.New("gx: malformed Charging-Rule-Definition in CCA-I")
				}
				err = add(singleValue(definition.AVP, avp.ChargingRuleName, vendor), false, ruleFailureNoBearer)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if len(out) > maxInitialRuleReports {
		return nil, errors.New("gx: too many PCC rules in CCA-I")
	}
	return out, nil
}

// InitialRuleFailures counts PCC rules from CCA-Is reported INACTIVE.
func (p *Peer) InitialRuleFailures() uint64 { return p.initialRuleFailures.Load() }

// recordInitialRules journals the report for binding id, when the CCA-I
// installed rules and the switch is on.
func (p *Peer) recordInitialRules(id string, reply *diam.Message) error {
	if !p.cfg.ReportInitialRuleFailures {
		return nil
	}
	rules, err := initialRuleFailures(reply)
	if err != nil || len(rules) == 0 {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, ok := p.bindings[id]
	if !ok {
		return errors.New("gx: binding vanished during authorization")
	}
	b.Initial = &initialRules{Rules: rules, End: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
	if err := p.write(b); err != nil {
		return err
	}
	p.initialRuleFailures.Add(uint64(len(rules)))
	if _, busy := p.jobs[id]; !busy {
		p.jobs[id] = false
	}
	p.signal()
	return nil
}

// processInitialRules sends the journalled report and reports whether the
// binding has no initial report left.
func (p *Peer) processInitialRules(ctx context.Context, b binding) bool {
	p.mu.Lock()
	current, ok := p.bindings[b.ID]
	if !ok || current.Initial == nil {
		p.mu.Unlock()
		return true
	}
	if p.closing[b.ID] || current.Release != nil || current.Terminal != nil || current.Number >= math.MaxUint32-1 {
		current.Initial = nil
		err := p.write(current)
		p.mu.Unlock()
		return err == nil
	}
	w := *current.Initial
	retransmit := w.Sent
	if !retransmit {
		current.Number++
		w.Sent = true
		current.Initial = &w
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
	for _, rule := range w.Rules {
		name := diam.NewAVP(avp.ChargingRuleName, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(rule.Name))
		if rule.Base {
			name = diam.NewAVP(avp.ChargingRuleBaseName, avp.Vbit|avp.Mbit, vendor, datatype.UTF8String(rule.Name))
		}
		m.NewAVP(chargingRuleReport, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{name,
			diam.NewAVP(pccRuleStatus, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(pccRuleInactive)),
			diam.NewAVP(ruleFailureCode, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(rule.Code)),
		}})
	}
	p.mu.Unlock()

	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.update(op, m)
	cancel()
	answered := err == nil && creditAnswerMatches(reply, b.ID, creditUpdate, number)
	if answered {
		_, _, err = creditResult(reply)
		answered = err == nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	current, ok = p.bindings[b.ID]
	if !ok || current.Initial == nil || current.Initial.End != w.End {
		return true
	}
	if !answered {
		next := *current.Initial
		next.Attempts++
		if next.Attempts < maxInitialReportRetries && ctx.Err() == nil {
			current.Initial = &next
			_ = p.write(current)
			return false
		}
	}
	// Any answer settles the report: the PCRF has the rules' status, or it
	// refused it and repeating cannot help.
	current.Initial = nil
	return p.write(current) == nil
}
