package gtpv2

import (
	"encoding/binary"
	"fmt"
	"time"
)

// GTP-C overload control (TS 29.274 clause 12.3). An overloaded node reports
// an Overload Control Information IE; its peers then reduce the initial
// messages they send it by the reduction metric, for the period of validity.
const (
	IEEPCTimer       uint8 = 156
	IEMetric         uint8 = 182
	IESequenceNumber uint8 = 183
)

// OverloadControl is the content of an Overload Control Information IE
// (TS 29.274 clause 8.111): its sequence number, reduction metric (percent)
// and period of validity.
type OverloadControl struct {
	Sequence  uint32
	Reduction uint8
	Validity  time.Duration
}

// OverloadControl decodes an Overload Control Information IE of any instance.
// An APN list, present only from a PGW, is ignored.
func (ie IE) OverloadControl() (OverloadControl, error) {
	var out OverloadControl
	if ie.Type != IEOverloadControlInformation {
		return out, fmt.Errorf("%w: not an Overload Control Information IE", ErrMalformedIE)
	}
	children, err := ParseIEs(ie.Value)
	if err != nil {
		return out, err
	}
	sequence, ok1 := FindIE(children, IESequenceNumber, 0)
	metric, ok2 := FindIE(children, IEMetric, 0)
	timer, ok3 := FindIE(children, IEEPCTimer, 0)
	if !ok1 || !ok2 || !ok3 || len(sequence.Value) != 4 || len(metric.Value) != 1 || metric.Value[0] > 100 || len(timer.Value) != 1 {
		return out, fmt.Errorf("%w: incomplete Overload Control Information", ErrMalformedIE)
	}
	validity, ok := EPCTimer(timer.Value[0])
	if !ok {
		return out, fmt.Errorf("%w: invalid period of validity", ErrMalformedIE)
	}
	return OverloadControl{Sequence: binary.BigEndian.Uint32(sequence.Value), Reduction: metric.Value[0], Validity: validity}, nil
}

// EPCTimer decodes an EPC Timer value (TS 29.274 clause 8.87). An infinite or
// deactivated timer is reported as the longest representable period.
func EPCTimer(value byte) (time.Duration, bool) {
	units := map[byte]time.Duration{0: 2 * time.Second, 1: time.Minute, 2: 10 * time.Minute, 3: time.Hour, 4: 10 * time.Hour, 5: time.Minute, 6: time.Minute}
	unit, count := value>>5, time.Duration(value&0x1f)
	if unit == 7 {
		return 31 * 10 * time.Hour, true
	}
	step, ok := units[unit]
	return step * count, ok
}

// NewOverloadControlIE encodes Overload Control Information. The period of
// validity is rounded down to whole seconds in units of two seconds, up to
// 62 s, and to minutes above that.
func NewOverloadControlIE(instance uint8, oc OverloadControl) (IE, error) {
	if oc.Reduction > 100 || oc.Validity < 0 {
		return IE{}, fmt.Errorf("%w: invalid overload control", ErrMalformedIE)
	}
	timer := byte(oc.Validity / (2 * time.Second))
	if oc.Validity > 62*time.Second {
		timer = 1<<5 | byte(min(31, oc.Validity/time.Minute))
	}
	children := []IE{
		{Type: IESequenceNumber, Value: binary.BigEndian.AppendUint32(nil, oc.Sequence)},
		{Type: IEMetric, Value: []byte{oc.Reduction}},
		{Type: IEEPCTimer, Value: []byte{timer}},
	}
	size := 0
	for _, child := range children {
		size += 4 + len(child.Value)
	}
	value := make([]byte, size)
	putIEs(value, children)
	return IE{Type: IEOverloadControlInformation, Instance: instance, Value: value}, nil
}
