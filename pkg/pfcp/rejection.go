package pfcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

// Rule types and identifier widths are defined by TS 29.244 section 8.2.80.
type RuleType uint8

const (
	RulePDR RuleType = iota
	RuleFAR
	RuleQER
	RuleURR
	RuleBAR
)

type FailedRuleID struct {
	Type RuleType
	ID   uint32
}

func (r FailedRuleID) ie() (IE, bool) {
	value := []byte{byte(r.Type)}
	switch r.Type {
	case RulePDR:
		if r.ID > 0xffff {
			return IE{}, false
		}
		value = binary.BigEndian.AppendUint16(value, uint16(r.ID))
	case RuleFAR, RuleQER, RuleURR:
		value = binary.BigEndian.AppendUint32(value, r.ID)
	case RuleBAR:
		if r.ID > 0xff {
			return IE{}, false
		}
		value = append(value, byte(r.ID))
	default:
		return IE{}, false
	}
	return IE{Type: IEFailedRuleID, Value: value}, true
}

func (ie IE) FailedRuleID() (FailedRuleID, error) {
	if ie.Type != IEFailedRuleID || len(ie.Value) < 2 {
		return FailedRuleID{}, ErrMalformedIE
	}
	r := FailedRuleID{Type: RuleType(ie.Value[0] & 0x1f)}
	switch {
	case r.Type == RulePDR && len(ie.Value) >= 3:
		r.ID = uint32(binary.BigEndian.Uint16(ie.Value[1:]))
	case (r.Type == RuleFAR || r.Type == RuleQER || r.Type == RuleURR) && len(ie.Value) >= 5:
		r.ID = binary.BigEndian.Uint32(ie.Value[1:])
	case r.Type == RuleBAR:
		r.ID = uint32(ie.Value[1])
	default:
		return FailedRuleID{}, ErrMalformedIE
	}
	return r, nil
}

// ruleError retains the rule being operated on as well as its underlying error.
type ruleError struct {
	rule        FailedRuleID
	offendingIE uint16
	err         error
}

func (e *ruleError) Error() string { return e.err.Error() }
func (e *ruleError) Unwrap() error { return e.err }

func RuleErrorf(typ RuleType, id uint32, format string, args ...any) error {
	return RuleIEErrorf(typ, id, 0, format, args...)
}

// RuleIEErrorf records the specific IE that prevents installing a known rule.
func RuleIEErrorf(typ RuleType, id uint32, offendingIE uint16, format string, args ...any) error {
	return &ruleError{rule: FailedRuleID{Type: typ, ID: id}, offendingIE: offendingIE, err: fmt.Errorf(format, args...)}
}

func (m *Message) appendRuleFailure(failure *ruleError, encoded IE) *Message {
	if failure.offendingIE != 0 {
		m.WithOffendingIE(failure.offendingIE)
	}
	m.IEs = append(m.IEs, encoded)
	return m
}

func (m *Message) WithFailedRule(err error) *Message {
	var failure *ruleError
	if errors.As(err, &failure) {
		if ie, ok := failure.rule.ie(); ok {
			return m.appendRuleFailure(failure, ie)
		}
	}
	return m
}

// WithRequestedRule filters errors from whole-session validation. A stale
// reference in an unchanged PDR must not name that PDR as the failed update.
func (m *Message) WithRequestedRule(err error, ies []IE) *Message {
	var failure *ruleError
	if !errors.As(err, &failure) {
		return m
	}
	type ruleIEs struct{ create, update, id uint16 }
	types := [...]ruleIEs{
		RulePDR: {IECreatePDR, IEUpdatePDR, IEPDRID},
		RuleFAR: {IECreateFAR, IEUpdateFAR, IEFARID},
		RuleQER: {IECreateQER, IEUpdateQER, IEQERID},
		RuleURR: {IECreateURR, IEUpdateURR, IEURRID},
		RuleBAR: {IECreateBAR, IEUpdateBAR, IEBARID},
	}
	encoded, ok := failure.rule.ie()
	if !ok {
		return m
	}
	typ := types[failure.rule.Type]
	for _, ie := range ies {
		if ie.Type != typ.create && ie.Type != typ.update {
			continue
		}
		children, err := ie.Children()
		id, found := FindIE(children, typ.id)
		if err == nil && found && bytes.Equal(id.Value, encoded.Value[1:]) {
			return m.appendRuleFailure(failure, encoded)
		}
	}
	return m
}

// WithOffendingIE identifies the missing or faulty IE (TS 29.244 section 8.2.22).
func (m *Message) WithOffendingIE(typ uint16) *Message {
	m.IEs = append(m.IEs, IE{Type: IEOffendingIE, Value: binary.BigEndian.AppendUint16(nil, typ)})
	return m
}

// RejectionDetails are optional. Older peers only send a Cause.
type RejectionDetails struct {
	OffendingIE uint16
	FailedRule  *FailedRuleID
}

func (m Message) RejectionDetails() RejectionDetails {
	var details RejectionDetails
	if ie, ok := m.Find(IEOffendingIE); ok && len(ie.Value) == 2 {
		details.OffendingIE = binary.BigEndian.Uint16(ie.Value)
	}
	if ie, ok := m.Find(IEFailedRuleID); ok {
		if rule, err := ie.FailedRuleID(); err == nil {
			details.FailedRule = &rule
		}
	}
	return details
}

func (d RejectionDetails) String() string {
	var text string
	if d.OffendingIE != 0 {
		text = fmt.Sprintf(", offending IE %d", d.OffendingIE)
	}
	if d.FailedRule != nil {
		names := [...]string{"PDR", "FAR", "QER", "URR", "BAR"}
		if int(d.FailedRule.Type) < len(names) {
			text += fmt.Sprintf(", failed %s %d", names[d.FailedRule.Type], d.FailedRule.ID)
		}
	}
	return text
}
