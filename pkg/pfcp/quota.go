package pfcp

import (
	"encoding/binary"
	"fmt"
)

// Online charging (TS 29.244 clause 5.2.2) IEs. The URR carries the quota an
// OCS granted over Gy; the UP function stops forwarding when it is used up and
// reports the usage, and the CP function reports it on to the OCS.
const (
	IETimeThreshold                  uint16 = 32 // clause 8.2.14
	IEVolumeQuota                    uint16 = 73 // clause 8.2.50
	IETimeQuota                      uint16 = 74 // clause 8.2.51
	IEQueryURR                       uint16 = 77 // clause 7.5.4.10
	IEUsageReportSessionModification uint16 = 78 // clause 7.5.5.2
	IEUsageReportSessionDeletion     uint16 = 79 // clause 7.5.7.2
)

// Reporting Triggers octet 6 (TS 29.244 clause 8.2.19) and Usage Report
// Trigger octet 6 (clause 8.2.41): bit 1 VOLQU, bit 2 TIMQU.
const (
	ReportingTriggerVolumeQuota   uint32 = 1 << 8
	ReportingTriggerTimeQuota     uint32 = 1 << 9
	UsageReportTriggerVolumeQuota uint32 = 1 << 8
	UsageReportTriggerTimeQuota   uint32 = 1 << 9
)

// VolumeQuota has the Volume Threshold layout (TS 29.244 clause 8.2.50).
// Unlike a threshold, a zero quota is valid: the OCS granted nothing, so the
// UP function forwards nothing.
type VolumeQuota struct {
	HasTotal    bool
	HasUplink   bool
	HasDownlink bool
	Total       uint64
	Uplink      uint64
	Downlink    uint64
}

func NewVolumeQuotaIE(quota VolumeQuota) (IE, error) {
	flags := uint8(0)
	length := 1
	fields := []struct {
		present bool
		value   uint64
	}{{quota.HasTotal, quota.Total}, {quota.HasUplink, quota.Uplink}, {quota.HasDownlink, quota.Downlink}}
	for bit, field := range fields {
		if field.present {
			flags |= 1 << bit
			length += 8
		}
	}
	if flags == 0 {
		return IE{}, fmt.Errorf("%w: empty Volume Quota IE", ErrMalformedIE)
	}
	value := make([]byte, length)
	value[0] = flags
	offset := 1
	for _, field := range fields {
		if field.present {
			binary.BigEndian.PutUint64(value[offset:offset+8], field.value)
			offset += 8
		}
	}
	return IE{Type: IEVolumeQuota, Value: value}, nil
}

func (ie IE) VolumeQuota() (VolumeQuota, error) {
	if ie.Type != IEVolumeQuota || len(ie.Value) < 1 || ie.Value[0]&0x07 == 0 {
		return VolumeQuota{}, fmt.Errorf("%w: invalid Volume Quota IE", ErrMalformedIE)
	}
	flags := ie.Value[0]
	// Spare bits are ignored on receipt (clause 8.1.1).
	want := 1
	for bit := range 3 {
		if flags&(1<<bit) != 0 {
			want += 8
		}
	}
	if len(ie.Value) < want {
		return VolumeQuota{}, fmt.Errorf("%w: truncated Volume Quota", ErrMalformedIE)
	}
	out := VolumeQuota{HasTotal: flags&1 != 0, HasUplink: flags&2 != 0, HasDownlink: flags&4 != 0}
	offset := 1
	for _, field := range []struct {
		present bool
		dst     *uint64
	}{{out.HasTotal, &out.Total}, {out.HasUplink, &out.Uplink}, {out.HasDownlink, &out.Downlink}} {
		if field.present {
			*field.dst = binary.BigEndian.Uint64(ie.Value[offset : offset+8])
			offset += 8
		}
	}
	return out, nil
}

// NewTimeQuotaIE encodes a duration quota in seconds (clause 8.2.51). Zero
// is valid and means no time was granted.
func NewTimeQuotaIE(seconds uint32) IE {
	return newSecondsIE(IETimeQuota, seconds)
}

func (ie IE) TimeQuota() (uint32, error) { return ie.seconds(IETimeQuota) }

// NewTimeThresholdIE encodes a duration threshold in seconds (clause
// 8.2.14). A zero threshold would report immediately and is refused.
func NewTimeThresholdIE(seconds uint32) (IE, error) {
	if seconds == 0 {
		return IE{}, fmt.Errorf("%w: zero Time Threshold", ErrMalformedIE)
	}
	return newSecondsIE(IETimeThreshold, seconds), nil
}

func (ie IE) TimeThreshold() (uint32, error) {
	seconds, err := ie.seconds(IETimeThreshold)
	if err == nil && seconds == 0 {
		err = fmt.Errorf("%w: zero Time Threshold", ErrMalformedIE)
	}
	return seconds, err
}

func newSecondsIE(typ uint16, seconds uint32) IE {
	value := make([]byte, 4)
	binary.BigEndian.PutUint32(value, seconds)
	return IE{Type: typ, Value: value}
}

func (ie IE) seconds(typ uint16) (uint32, error) {
	if ie.Type != typ || len(ie.Value) < 4 {
		return 0, fmt.Errorf("%w: invalid IE %d", ErrMalformedIE, typ)
	}
	return binary.BigEndian.Uint32(ie.Value[:4]), nil
}

// NewQueryURRIE asks the UP function for an immediate usage report of one
// URR in a Session Modification Request (clause 7.5.4.10).
func NewQueryURRIE(urrID uint32) (IE, error) {
	id, err := NewUint32IE(IEURRID, urrID)
	if err != nil {
		return IE{}, err
	}
	return NewGroupedIE(IEQueryURR, id)
}

// UsageReportContainer reports whether typ is one of the three Usage Report
// IEs: in a Session Report Request (80), a Session Modification Response (78)
// or a Session Deletion Response (79). They share their content.
func UsageReportContainer(typ uint16) bool {
	return typ == IEUsageReportSessionReport || typ == IEUsageReportSessionModification || typ == IEUsageReportSessionDeletion
}
