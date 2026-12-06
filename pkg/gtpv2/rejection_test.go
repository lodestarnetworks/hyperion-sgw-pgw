package gtpv2

import (
	"bytes"
	"errors"
	"testing"
)

func TestCauseNamesOnlyTheOffendingIE(t *testing.T) {
	for _, tc := range []struct {
		cause uint8
		issue error
		ref   IEReference
	}{
		{CauseMandatoryIEMissing, MissingRequiredIE([]IE{{Type: IEEBI}}, IEReference{Type: IEEBI}, IEReference{Type: IEFTEID, Instance: 2}), IEReference{IEFTEID, 2}},
		{CauseMandatoryIEIncorrect, IE{Type: IEBearerQoS}.ValueError(ErrMalformedIE), IEReference{IEBearerQoS, 0}},
	} {
		m := Message{Header: Header{MessageType: MessageCreateSessionResponse, HasTEID: true}, IEs: []IE{NewCauseIE(tc.cause, 0)}}
		m.IdentifyOffendingIE(tc.issue)
		wire, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := ParseMessage(wire)
		if err != nil || len(decoded.IEs) != 1 || !bytes.Equal(decoded.IEs[0].Value, []byte{tc.cause, 0, tc.ref.Type, 0, 0, tc.ref.Instance}) {
			t.Fatal(decoded, err)
		}
		if tc.cause == CauseMandatoryIEMissing && !errors.Is(tc.issue, ErrMissingIE) {
			t.Fatal("missing classification lost")
		}
	}
}
