package gateway

import (
	"bytes"
	"errors"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// G5 stores normalized control responses only. A whitelist excludes subscriber
// identifiers, location and vendor payloads from the durable journal.
func (r g5Receipt) validateWire() error {
	hasGrant := len(r.Grant) != 0
	rejectedTrigger := len(r.RejectedTrigger) != 0
	if hasGrant && rejectedTrigger || (hasGrant || rejectedTrigger) != (r.TriggerHash != ([32]byte{})) || rejectedTrigger && r.Phase != g5Terminal {
		return errors.New("incomplete G5 trigger fingerprint")
	}
	if hasGrant {
		m, err := g5Decode(r.Grant, r.Binding.MME.TEID, r.S11Key.Seq)
		if err != nil {
			return err
		}
		if m.Header.MessageType != gtpv2.MessageUpdateBearerRequest ||
			len(m.IEs) != 2 {
			return errors.New("invalid normalized G5 grant")
		}
		ambr, ok := m.Find(gtpv2.IEAMBR, 0)
		if !ok {
			return errors.New("missing G5 grant AMBR")
		}
		if _, _, err = ambr.AMBR(); err != nil {
			return errors.New("invalid G5 grant AMBR")
		}
		if err = g5Group(m, r.Binding.EBI, false); err != nil {
			return err
		}
	}
	switch r.Phase {
	case g5Pending:
		if hasGrant || len(r.Result) != 0 {
			return errG5Conflict
		}
	case g5Triggered:
		if !hasGrant || len(r.Result) != 0 {
			return errG5Conflict
		}
	case g5Orphaned:
		if len(r.Result) != 0 {
			return errG5Conflict
		}
	case g5Terminal:
		seq, teid, typ := r.S11Key.Seq, r.Binding.MME.TEID, uint8(65)
		if hasGrant {
			seq, teid, typ = r.S5Key.Seq, r.Binding.PGW.TEID, gtpv2.MessageUpdateBearerResponse
		}
		if err := r.validateResult(r.Result, teid, seq, typ, !hasGrant); err != nil {
			return err
		}
		if rejectedTrigger {
			return r.validateResult(r.RejectedTrigger, r.Binding.PGW.TEID, r.S5Key.Seq, gtpv2.MessageUpdateBearerResponse, true)
		}
	default:
		return errG5Conflict
	}
	return nil
}

func (r g5Receipt) validateResult(wire []byte, teid, seq uint32, typ uint8, requireFailure bool) error {
	m, err := g5Decode(wire, teid, seq)
	if err != nil {
		return err
	}
	if m.Header.MessageType != typ || len(m.IEs) < 1 || len(m.IEs) > 2 {
		return errors.New("invalid normalized G5 terminal response")
	}
	c, ok := m.Find(gtpv2.IECause, 0)
	if !ok || !g5ValidCause(c) {
		return errors.New("invalid G5 command result cause")
	}
	cause, _ := c.Cause()
	if cause.Value < 64 && (requireFailure || cause.Value != gtpv2.CauseRequestAccepted) {
		return errors.New("unsupported normalized G5 result cause")
	}
	requireGroup := typ == gtpv2.MessageUpdateBearerResponse && cause.Value == gtpv2.CauseRequestAccepted
	if len(m.IEs) == 2 || requireGroup {
		if err := g5Group(m, r.Binding.EBI, requireGroup); err != nil {
			return err
		}
	}
	return nil
}

func g5Decode(wire []byte, teid, seq uint32) (gtpv2.Message, error) {
	if len(wire) == 0 || len(wire) > g5WireCap {
		return gtpv2.Message{}, errors.New("invalid G5 response length")
	}
	m, err := gtpv2.ParseMessage(wire)
	if err != nil || !m.Header.HasTEID || m.Header.TEID != teid || m.Header.SequenceNumber != seq {
		return gtpv2.Message{}, errors.New("G5 response does not match its control transaction")
	}
	canonical, err := m.MarshalBinary()
	if err != nil || !bytes.Equal(canonical, wire) {
		return gtpv2.Message{}, errors.New("noncanonical G5 response header")
	}
	return m, nil
}

// A stored Cause is the ordinary two-octet result, or the six-octet cause
// with an offending IE type/length/instance. Other opaque bytes are excluded.
func g5ValidCause(c gtpv2.IE) bool {
	if c.Type != gtpv2.IECause || c.Instance != 0 || len(c.Value) != 2 && len(c.Value) != 6 {
		return false
	}
	return c.Value[1]&0xf8 == 0 && (len(c.Value) == 2 || c.Value[3] == 0 && c.Value[4] == 0 && c.Value[5]&0xf0 == 0)
}

func g5Group(m gtpv2.Message, ebi uint8, needAccept bool) error {
	group, ok := m.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return errors.New("missing normalized G5 bearer context")
	}
	ies, err := group.Children()
	if err != nil || len(ies) == 0 || len(ies) > 2 {
		return errors.New("invalid normalized G5 bearer context")
	}
	e, ok := gtpv2.FindIE(ies, gtpv2.IEEBI, 0)
	if !ok || len(e.Value) != 1 || e.Value[0] != ebi {
		return errors.New("G5 result does not own the default EBI")
	}
	if m.Header.MessageType == gtpv2.MessageUpdateBearerRequest && len(ies) != 1 {
		return errors.New("unexpected G5 grant policy")
	}
	if len(ies) == 2 || needAccept {
		c, ok := gtpv2.FindIE(ies, gtpv2.IECause, 0)
		if !ok || !g5ValidCause(c) {
			return errors.New("invalid G5 bearer response cause")
		}
		cause, _ := c.Cause()
		if needAccept && cause.Value != gtpv2.CauseRequestAccepted {
			return errors.New("unconfirmed G5 bearer acceptance")
		}
	}
	return nil
}
