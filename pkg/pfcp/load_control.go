package pfcp

import (
	"encoding/binary"
	"fmt"
	"time"
)

// PFCP load and overload control (TS 29.244 clauses 6.2.3 and 6.2.4). A UP
// function piggybacks Load Control Information (LCI) and, while overloaded,
// Overload Control Information (OCI) on PFCP Session Establishment,
// Modification and Deletion Responses and Session Report Requests. It does so
// only towards a CP function that announced the LOAD or OVRL feature in its
// CP Function Features.
const (
	IELoadControlInformation     uint16 = 51  // table 7.5.3.3-1
	IESequenceNumber             uint16 = 52  // clause 8.2.33
	IEMetric                     uint16 = 53  // clause 8.2.34
	IEOverloadControlInformation uint16 = 54  // table 7.5.3.4-1
	IETimer                      uint16 = 55  // clause 8.2.35
	IEOCIFlags                   uint16 = 110 // clause 8.2.76
)

// CP Function Features octet 5 (TS 29.244 clause 8.2.58, table 8.2.58-1).
const (
	CPFeatureLoad     uint8 = 1 << 0 // LOAD: Load Control is supported by the CP function
	CPFeatureOverload uint8 = 1 << 1 // OVRL: Overload Control is supported by the CP function
)

// LoadControl is the Load Control Information of a UP function: a sequence
// number that grows whenever the information changes and the load in
// percent (TS 29.244 clause 6.2.3.3.2).
type LoadControl struct {
	Sequence uint32
	Metric   uint8
}

// OverloadControl is the Overload Control Information of a UP function: the
// percentage of its signalling the CP function should shed, for how long,
// and whether it belongs to the UP function's Node ID (TS 29.244 clause
// 6.2.4.3.2).
type OverloadControl struct {
	Sequence  uint32
	Reduction uint8
	Validity  time.Duration
	// AssociateWithNode is the AOCI flag (clause 8.2.76).
	AssociateWithNode bool
}

// NewCPFunctionFeaturesIE encodes CP Function Features with octet 5 (TS
// 29.244 clause 8.2.58).
func NewCPFunctionFeaturesIE(octet5 uint8) IE {
	return IE{Type: IECPFunctionFeatures, Value: []byte{octet5}}
}

// CPFunctionFeatures returns octet 5 of CP Function Features.
func (ie IE) CPFunctionFeatures() (uint8, error) {
	if ie.Type != IECPFunctionFeatures || len(ie.Value) < 1 {
		return 0, fmt.Errorf("%w: invalid CP Function Features", ErrMalformedIE)
	}
	return ie.Value[0], nil
}

func newSequenceNumberIE(sequence uint32) IE {
	return IE{Type: IESequenceNumber, Value: binary.BigEndian.AppendUint32(nil, sequence)}
}

// newMetricIE encodes a percentage; values above 100 are invalid (clause 8.2.34).
func newMetricIE(metric uint8) (IE, error) {
	if metric > 100 {
		return IE{}, fmt.Errorf("%w: metric %d exceeds 100", ErrMalformedIE, metric)
	}
	return IE{Type: IEMetric, Value: []byte{metric}}, nil
}

// NewLoadControlIE encodes Load Control Information (table 7.5.3.3-1).
func NewLoadControlIE(l LoadControl) (IE, error) {
	metric, err := newMetricIE(l.Metric)
	if err != nil {
		return IE{}, err
	}
	return NewGroupedIE(IELoadControlInformation, newSequenceNumberIE(l.Sequence), metric)
}

// LoadControl decodes Load Control Information. Both members are mandatory;
// a metric above 100 counts as 0 (clause 8.2.34).
func (ie IE) LoadControl() (LoadControl, error) {
	children, err := ie.groupOf(IELoadControlInformation)
	if err != nil {
		return LoadControl{}, err
	}
	sequence, err := singleSequence(children)
	if err != nil {
		return LoadControl{}, err
	}
	metric, err := singleMetric(children)
	if err != nil {
		return LoadControl{}, err
	}
	return LoadControl{Sequence: sequence, Metric: metric}, nil
}

// NewOverloadControlIE encodes Overload Control Information (table 7.5.3.4-1).
// The OCI Flags IE is included only when a flag is set.
func NewOverloadControlIE(o OverloadControl) (IE, error) {
	metric, err := newMetricIE(o.Reduction)
	if err != nil {
		return IE{}, err
	}
	timer, err := NewTimerIE(o.Validity)
	if err != nil {
		return IE{}, err
	}
	children := []IE{newSequenceNumberIE(o.Sequence), metric, timer}
	if o.AssociateWithNode {
		children = append(children, IE{Type: IEOCIFlags, Value: []byte{1}})
	}
	return NewGroupedIE(IEOverloadControlInformation, children...)
}

// OverloadControl decodes Overload Control Information.
func (ie IE) OverloadControl() (OverloadControl, error) {
	children, err := ie.groupOf(IEOverloadControlInformation)
	if err != nil {
		return OverloadControl{}, err
	}
	sequence, err := singleSequence(children)
	if err != nil {
		return OverloadControl{}, err
	}
	reduction, err := singleMetric(children)
	if err != nil {
		return OverloadControl{}, err
	}
	timers := FindAllIEs(children, IETimer)
	if len(timers) != 1 {
		return OverloadControl{}, fmt.Errorf("%w: overload control needs one Period of Validity", ErrMalformedIE)
	}
	validity, err := timers[0].Timer()
	if err != nil {
		return OverloadControl{}, err
	}
	out := OverloadControl{Sequence: sequence, Reduction: reduction, Validity: validity}
	if flags := FindAllIEs(children, IEOCIFlags); len(flags) > 1 {
		return OverloadControl{}, fmt.Errorf("%w: repeated OCI Flags", ErrMalformedIE)
	} else if len(flags) == 1 {
		if len(flags[0].Value) < 1 {
			return OverloadControl{}, fmt.Errorf("%w: empty OCI Flags", ErrMalformedIE)
		}
		out.AssociateWithNode = flags[0].Value[0]&1 != 0
	}
	return out, nil
}

// Timer units of clause 8.2.35, table 8.2.35.1 (bits 8 to 6 of octet 5).
var timerUnits = []struct {
	code uint8
	unit time.Duration
}{
	{0, 2 * time.Second}, {1, time.Minute}, {2, 10 * time.Minute}, {3, time.Hour}, {4, 10 * time.Hour},
}

const timerInfinite = 7

// NewTimerIE encodes d with the finest unit that represents it exactly
// within the five-bit value, rounding up otherwise (clause 8.2.35). A
// negative duration encodes an infinite timer.
func NewTimerIE(d time.Duration) (IE, error) {
	if d < 0 {
		return IE{Type: IETimer, Value: []byte{timerInfinite << 5}}, nil
	}
	for _, u := range timerUnits {
		value := (d + u.unit - 1) / u.unit
		if value <= 31 {
			return IE{Type: IETimer, Value: []byte{u.code<<5 | uint8(value)}}, nil
		}
	}
	return IE{}, fmt.Errorf("%w: timer %s exceeds 310 hours", ErrMalformedIE, d)
}

// Timer decodes a Timer IE. An infinite timer is returned as -1. Units the
// table does not define count as one minute (clause 8.2.35).
func (ie IE) Timer() (time.Duration, error) {
	if ie.Type != IETimer || len(ie.Value) < 1 {
		return 0, fmt.Errorf("%w: invalid Timer", ErrMalformedIE)
	}
	code, value := ie.Value[0]>>5, time.Duration(ie.Value[0]&0x1f)
	if code == timerInfinite {
		return -1, nil
	}
	for _, u := range timerUnits {
		if u.code == code {
			return value * u.unit, nil
		}
	}
	return value * time.Minute, nil
}

func (ie IE) groupOf(typ uint16) ([]IE, error) {
	if ie.Type != typ {
		return nil, fmt.Errorf("%w: IE type %d is not %d", ErrMalformedIE, ie.Type, typ)
	}
	return ie.Children()
}

func singleSequence(children []IE) (uint32, error) {
	found := FindAllIEs(children, IESequenceNumber)
	if len(found) != 1 || len(found[0].Value) < 4 {
		return 0, fmt.Errorf("%w: control information needs one Sequence Number", ErrMalformedIE)
	}
	return binary.BigEndian.Uint32(found[0].Value), nil
}

func singleMetric(children []IE) (uint8, error) {
	found := FindAllIEs(children, IEMetric)
	if len(found) != 1 || len(found[0].Value) < 1 {
		return 0, fmt.Errorf("%w: control information needs one Metric", ErrMalformedIE)
	}
	if found[0].Value[0] > 100 {
		return 0, nil
	}
	return found[0].Value[0], nil
}
