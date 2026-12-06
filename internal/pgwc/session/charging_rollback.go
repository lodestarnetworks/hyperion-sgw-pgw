package session

import (
	"errors"
	"reflect"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// WriteLegacyChargingWAL exports all revisions and boot counters once all
// assigned charging IDs and owned default gate rules have drained.
func WriteLegacyChargingWAL(from, to string, limit int64, identity []byte) (int, error) {
	return writePreviousWAL(from, to, limit, identity, false, false, false)
}

// WritePreMarkerWAL retains charging identifiers and default rules understood
// by the immediate predecessor. All outstanding transfer intents must settle.
func WritePreMarkerWAL(from, to string, limit int64, identity []byte) (int, error) {
	return writePreviousWAL(from, to, limit, identity, true, false, false)
}

// WritePreCommandWAL preserves the predecessor's marker, charging and policy fields.
func WritePreCommandWAL(from, to string, limit int64, identity []byte) (int, error) {
	return writePreviousWAL(from, to, limit, identity, true, true, false)
}

// WriteIPv6PreCommandWAL projects G6 state for 0917b41 on the unchanged S5-C
// binding. It preserves all IPv6 control endpoints throughout the history.
func WriteIPv6PreCommandWAL(from, to string, limit int64, identity []byte) (int, error) {
	return writePreviousWAL(from, to, limit, identity, true, true, true)
}

func writePreviousWAL(from, to string, limit int64, identity []byte, keepPolicy, keepSwitch, ipv6Control bool) (int, error) {
	w, live, err := openWAL(from, limit, identity, 0, true)
	if err != nil {
		return 0, err
	}
	defer w.Close()
	for i, s := range live {
		if err := requireRateRollback(s, time.Now()); err != nil {
			return 0, err
		}
		stripRateCommand(&live[i])
		if s.BearerCommand != nil {
			return 0, errors.New("finish the original dedicated delete command or drain its PDN before rollback")
		}
		live[i].LastCommands = nil
		live[i].SGWCommandSender = gtpv2.FTEID{}
		if live[i].Switch != nil {
			live[i].Switch.SGWCommandSender = gtpv2.FTEID{}
		}
		stripGxLossContext(&live[i])
		if !keepSwitch && s.Switch != nil {
			return 0, errors.New("resolve pending SGW downlink switch before rollback")
		}
		if !keepPolicy && s.DefaultRule.Owner != "" {
			return 0, errors.New("drain sessions with predefined default rules before rollback")
		}
	}
	if !keepPolicy && HasAssignedChargingIDs(live) {
		return 0, errors.New("drain bearers with assigned charging identifiers before rollback")
	}
	stats := w.Stats()
	counter := w.RecoveryCounter()
	project := func(raw []byte) ([]byte, error) {
		record, err := decodeWALRecord(raw)
		if err != nil {
			return nil, err
		}
		s := record.Session
		if !ipv6Control && (s.SGWControl.IP.Is6() || s.PGWControl.IP.Is6() || s.Switch != nil && s.Switch.Control.IP.Is6()) {
			return nil, errors.New("IPv4 reader cannot replay IPv6 control history; use a coordinated drained control-state export")
		}
		commands := s.BearerCommand != nil || len(s.LastCommands) != 0 || s.SGWCommandSender != (gtpv2.FTEID{}) || s.Switch != nil && s.Switch.SGWCommandSender != (gtpv2.FTEID{})
		dropSwitch := !keepSwitch && record.Session.Switch != nil
		dropPolicy := !keepPolicy && (record.Session.hasAssignedChargingIDs() || record.Session.DefaultRule.Owner != "")
		hasRate := stripRateCommand(&record.Session)
		hasNames := stripGxLossContext(&record.Session)
		if !hasRate && !hasNames && !commands && !dropSwitch && !dropPolicy {
			return raw, nil
		}
		if !keepSwitch {
			record.Session.Switch = nil
		}
		record.Session.BearerCommand = nil
		record.Session.LastCommands = nil
		record.Session.SGWCommandSender = gtpv2.FTEID{}
		if record.Session.Switch != nil {
			record.Session.Switch.SGWCommandSender = gtpv2.FTEID{}
		}
		if keepPolicy {
			return encodeWALRecord(record.Operation, record.Session)
		}
		record.Session.DefaultRule = DefaultRule{}
		record.Session.ChargingID = 0
		for ebi, b := range record.Session.DedicatedBearers {
			b.ChargingID = 0
			record.Session.DedicatedBearers[ebi] = b
		}
		return encodeWALRecord(record.Operation, record.Session)
	}
	err = w.journal.ExportRecovered(to, project, func(staged string) error {
		copy, recovered, err := openWAL(staged, limit, identity, 0, true)
		if err != nil {
			return err
		}
		defer copy.Close()
		if copy.Stats().Records != stats.Records || copy.RecoveryCounter() != counter || !reflect.DeepEqual(live, recovered) {
			return errors.New("projected journal has inconsistent records, boot counter or live sessions")
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(live), nil
}

func stripGxLossContext(s *Session) bool {
	changed := s.GxDefaultPreemption.Recorded
	s.GxDefaultPreemption = DefaultPreemption{}
	for ebi, b := range s.DedicatedBearers {
		if len(b.GxRuleName) != 0 {
			b.GxRuleName = nil
			s.DedicatedBearers[ebi] = b
			changed = true
		}
	}
	return changed
}
