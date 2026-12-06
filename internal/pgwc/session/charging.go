package session

// EffectiveChargingID preserves the identifier originally advertised on S5
// for legacy allocations and uses the journal-assigned value for newer ones.
func EffectiveChargingID(assigned, userTEID uint32) uint32 {
	if assigned != 0 {
		return assigned
	}
	return userTEID
}

func (s Session) EffectiveChargingID() uint32 {
	return EffectiveChargingID(s.ChargingID, s.PGWUser.TEID)
}

func (b Bearer) EffectiveChargingID() uint32 {
	return EffectiveChargingID(b.ChargingID, b.PGWUser.TEID)
}

func (s Session) hasAssignedChargingIDs() bool {
	if s.ChargingID != 0 {
		return true
	}
	for _, bearer := range s.DedicatedBearers {
		if bearer.ChargingID != 0 {
			return true
		}
	}
	return false
}

func HasAssignedChargingIDs(sessions []Session) bool {
	for _, s := range sessions {
		if s.hasAssignedChargingIDs() {
			return true
		}
	}
	return false
}

func chargingIDsUnchanged(previous, next Session) bool {
	if previous.ChargingID != next.ChargingID {
		return false
	}
	for ebi, bearer := range previous.DedicatedBearers {
		if current, ok := next.DedicatedBearers[ebi]; ok && current.ChargingID != bearer.ChargingID {
			return false
		}
	}
	return true
}
