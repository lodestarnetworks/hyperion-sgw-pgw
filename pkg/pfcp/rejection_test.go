package pfcp

import (
	"bytes"
	"errors"
	"testing"
)

func TestRejectionDetailsWireWidths(t *testing.T) {
	for _, tc := range []struct {
		rule FailedRuleID
		wire []byte
	}{
		{FailedRuleID{RulePDR, 0x1234}, []byte{0, 0x12, 0x34}},
		{FailedRuleID{RuleFAR, 0x12345678}, []byte{1, 0x12, 0x34, 0x56, 0x78}},
		{FailedRuleID{RuleQER, 0x12345678}, []byte{2, 0x12, 0x34, 0x56, 0x78}},
		{FailedRuleID{RuleURR, 0x12345678}, []byte{3, 0x12, 0x34, 0x56, 0x78}},
		{FailedRuleID{RuleBAR, 0x12}, []byte{4, 0x12}},
	} {
		cause := errors.New("rule reference unavailable")
		err := RuleErrorf(tc.rule.Type, tc.rule.ID, "configure: %w", cause)
		m := (&Message{}).WithFailedRule(err)
		ie, ok := m.Find(114)
		if !errors.Is(err, cause) || !ok || !bytes.Equal(ie.Value, tc.wire) {
			t.Fatalf("rule %+v: IE %+v, err %v", tc.rule, ie, err)
		}
		if got := m.RejectionDetails().FailedRule; got == nil || *got != tc.rule {
			t.Fatalf("decoded rule = %+v, want %+v", got, tc.rule)
		}
	}
	plain := (&Message{}).WithFailedRule(errors.New("state unavailable"))
	if got := plain.RejectionDetails().String(); got != "" {
		t.Fatalf("unattributed rejection diagnostics = %q", got)
	}
}

func TestRequestedRuleMatchesOnlySubmittedCreateOrUpdate(t *testing.T) {
	failure := RuleErrorf(RulePDR, 12, "PDR references a missing FAR")
	id, _ := NewPDRIDIE(12)
	other, _ := NewPDRIDIE(14)
	for _, tc := range []struct {
		op   uint16
		id   IE
		want bool
	}{{IECreatePDR, id, true}, {IEUpdatePDR, id, true}, {IECreatePDR, other, false}, {IERemovePDR, id, false}} {
		group, err := NewGroupedIE(tc.op, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		m := (&Message{}).WithRequestedRule(failure, []IE{group})
		if _, ok := m.Find(IEFailedRuleID); ok != tc.want {
			t.Fatalf("group %d, id %v, included = %t", tc.op, tc.id.Value, ok)
		}
	}
}
