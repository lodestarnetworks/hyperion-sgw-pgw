package gtpv2

import "fmt"

// PriorityDSCP maps GTPv2 Message Priority (TS 29.274 section 5.4) to the
// IP transport operator's six-bit code point. Unmapped priorities retain
// the signalling socket's default DS field.
type PriorityDSCP map[uint8]uint8

func (m PriorityDSCP) Validate() error {
	for priority, dscp := range m {
		if priority > 15 || dscp > 63 {
			return fmt.Errorf("invalid GTP message priority %d or DSCP %d", priority, dscp)
		}
	}
	return nil
}
