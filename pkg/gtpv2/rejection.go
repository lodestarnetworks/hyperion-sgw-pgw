package gtpv2

import (
	"errors"
	"fmt"
)

// IEReference identifies an IE without retaining its contents.
type IEReference struct{ Type, Instance uint8 }

type ieProblem struct {
	ref   IEReference
	cause error
}

func (e *ieProblem) Error() string {
	return fmt.Sprintf("IE %d instance %d: %v", e.ref.Type, e.ref.Instance, e.cause)
}
func (e *ieProblem) Unwrap() error { return e.cause }

func (ie IE) ValueError(err error) error {
	return &ieProblem{IEReference{ie.Type, ie.Instance}, err}
}

// MissingRequiredIE identifies the first absent field of an already rejected request.
func MissingRequiredIE(ies []IE, required ...IEReference) error {
	for _, ref := range required {
		if _, ok := FindIE(ies, ref.Type, ref.Instance); !ok {
			return &ieProblem{ref, ErrMissingIE}
		}
	}
	return ErrMissingIE
}

// IdentifyOffendingIE adds the type and instance to an already built rejection.
// TS 29.274, 8.4 specifies a zero length and spare field for the offending IE.
func (m *Message) IdentifyOffendingIE(err error) {
	var problem *ieProblem
	if !errors.As(err, &problem) {
		return
	}
	for i := range m.IEs {
		ie := &m.IEs[i]
		if ie.Type != IECause || ie.Instance != 0 || len(ie.Value) != 2 {
			continue
		}
		switch ie.Value[0] {
		case CauseConditionalIEMissing, CauseMandatoryIEMissing, CauseMandatoryIEIncorrect, CauseInvalidLength:
			ie.Value = append(ie.Value, problem.ref.Type, 0, 0, problem.ref.Instance&0xf)
		}
		return
	}
}
