package gx

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// Location change reporting (TS 23.401 clause 5.9.2; Event-Trigger, TS 29.212
// clause 5.3.7). When the PCRF subscribes to a location Event-Trigger in the
// CCA-I, the PGW asks the MME to report location changes (Change Reporting
// Action in the Create Session Response) and sends each reported location to
// the PCRF in a CCR-U.
const (
	ratChange          = 2
	userLocationChange = 13
	noEventTriggers    = 14
	ueTimeZoneChange   = 25
	taiChange          = 26
	ecgiChange         = 27
)

// Armed triggers, kept in the binding: location (report_location) and RAT and
// UE time zone (report_access_changes, access.go).
const (
	reportULC uint8 = 1 << iota
	reportTAI
	reportECGI
	reportRAT
	reportTZ

	locationMask = reportULC | reportTAI | reportECGI
	accessMask   = reportRAT | reportTZ
)

// enabledTriggers are the triggers this PGW-C honours under cfg.
func enabledTriggers(cfg config.GxPeer) uint8 {
	var mask uint8
	if cfg.ReportLocation {
		mask |= locationMask
	}
	if cfg.ReportAccessChanges {
		mask |= accessMask
	}
	return mask
}

// locationWork is the location report in progress. Sent records that its
// request number is reserved in the journal, so a restart retransmits rather
// than renumbers. A report whose answer cannot be consumed is abandoned after
// maxLocationAttempts, so it never holds the session's RARs back for long.
type locationWork struct {
	Value    []byte
	End      uint32
	Sent     bool  `json:",omitempty"`
	Attempts uint8 `json:",omitempty"`
}

const maxLocationAttempts = 5

var errUnmatchedAnswer = errors.New("gx: unexpected credit-control answer")

// locationTriggers reads the top-level Event-Trigger AVPs. It returns the
// armed location triggers and whether every trigger present is one this PGW
// can honour. NO_EVENT_TRIGGERS clears the set.
func locationTriggers(avps []*diam.AVP) (bits uint8, present, supported bool) {
	supported = true
	for _, a := range avps {
		if a.Code != avp.EventTrigger || a.VendorID != vendor {
			continue
		}
		present = true
		value, ok := a.Data.(datatype.Enumerated)
		if !ok {
			supported = false
			continue
		}
		switch value {
		case ratChange:
			bits |= reportRAT
		case ueTimeZoneChange:
			bits |= reportTZ
		case userLocationChange:
			bits |= reportULC
		case taiChange:
			bits |= reportTAI
		case ecgiChange:
			bits |= reportECGI
		case noEventTriggers:
			return 0, true, supported
		default:
			supported = false
		}
	}
	return bits, present, supported
}

// changeReportingAction maps armed triggers to the TS 29.274 clause 8.35 value
// the PGW sends the MME: 3 TAI, 4 ECGI or 6 TAI and ECGI.
func changeReportingAction(bits uint8) uint8 {
	switch {
	case bits&reportULC != 0, bits&(reportTAI|reportECGI) == reportTAI|reportECGI:
		return 6
	case bits&reportECGI != 0:
		return 4
	case bits&reportTAI != 0:
		return 3
	}
	return 0
}

// locationParts splits a TS 29.061 clause 16.4.7.2 geographic value into its
// TAI and ECGI.
func locationParts(value []byte) (tai, ecgi []byte) {
	if len(value) == 0 {
		return nil, nil
	}
	switch {
	case value[0] == 128 && len(value) == 6:
		return value[1:6], nil
	case value[0] == 129 && len(value) == 8:
		return nil, value[1:8]
	case value[0] == 130 && len(value) == 13:
		return value[1:6], value[6:13]
	}
	return nil, nil
}

// locationEvents lists the Event-Trigger values a report carries: USER_LOCATION_
// CHANGE whenever it is armed, and TAI_CHANGE or ECGI_CHANGE when armed and that
// part differs from the location last reported.
func locationEvents(bits uint8, previous, current []byte) []int {
	var events []int
	if bits&reportULC != 0 {
		events = append(events, userLocationChange)
	}
	oldTAI, oldECGI := locationParts(previous)
	newTAI, newECGI := locationParts(current)
	if bits&reportTAI != 0 && newTAI != nil && !bytes.Equal(oldTAI, newTAI) {
		events = append(events, taiChange)
	}
	if bits&reportECGI != 0 && newECGI != nil && !bytes.Equal(oldECGI, newECGI) {
		events = append(events, ecgiChange)
	}
	return events
}

// armLocation records the location triggers granted in the CCA-I.
func (p *Peer) armLocation(id string, bits uint8) error {
	if bits == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	if !exists {
		return nil
	}
	b.Report = bits
	return p.write(b)
}

// ReportLocation queues a CCR-U for a reported UE location, a TS 29.061
// geographic value, when the PCRF subscribed to location changes for the Gx
// session. It never waits for the PCRF and never writes the binding: another
// job may own it. The location is staged in memory, coalesced to the newest,
// and the session's next job turns it into journaled work.
func (p *Peer) ReportLocation(id string, location []byte) error {
	if !p.cfg.ReportLocation || len(location) == 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	if !exists || b.Report&locationMask == 0 || p.closing[id] || b.Release != nil || b.Terminal != nil {
		return nil
	}
	if p.locations == nil {
		p.locations = make(map[string][]byte)
	}
	p.locations[id] = bytes.Clone(location)
	if _, busy := p.jobs[id]; !busy {
		p.jobs[id] = false
		p.signal()
	}
	return nil
}

// locationPending reports staged or journaled location work. The caller holds
// p.mu.
func (p *Peer) locationPending(id string) bool {
	return p.bindings[id].Location != nil || p.locations[id] != nil
}

// processLocation sends one location report and reports whether the binding
// has no location work left.
func (p *Peer) processLocation(ctx context.Context, b binding) bool {
	p.mu.Lock()
	current, ok := p.bindings[b.ID]
	staged := p.locations[b.ID]
	delete(p.locations, b.ID)
	if !ok {
		p.mu.Unlock()
		return true
	}
	if p.closing[b.ID] || current.Release != nil || current.Terminal != nil || current.Report&locationMask == 0 {
		if current.Location == nil {
			p.mu.Unlock()
			return true
		}
		current.Location = nil
		err := p.write(current)
		p.mu.Unlock()
		return err == nil
	}
	if current.Location == nil {
		if staged == nil || bytes.Equal(current.Reported, staged) || len(locationEvents(current.Report, current.Reported, staged)) == 0 {
			p.mu.Unlock()
			return true
		}
		current.Location = &locationWork{Value: staged, End: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
	} else if staged != nil {
		// Reported after this one was queued: keep the newest for the next job.
		p.locations[b.ID] = staged
	}
	retransmit := current.Location.Sent
	if !retransmit {
		if current.Number >= math.MaxUint32-1 {
			current.Location = nil
			err := p.write(current)
			p.mu.Unlock()
			return err == nil
		}
		current.Number++
		sent := *current.Location
		sent.Sent = true
		current.Location = &sent
		if err := p.write(current); err != nil {
			p.mu.Unlock()
			return false
		}
	}
	w := *current.Location
	m := creditRequest(p.cfg, current.ID, current.APN, creditUpdate, current.Number)
	m.Header.EndToEndID = w.End
	if retransmit {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	}
	for _, event := range locationEvents(current.Report, current.Reported, w.Value) {
		m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(event))
	}
	m.NewAVP(avp.TGPPUserLocationInfo, avp.Vbit|avp.Mbit, vendor, datatype.OctetString(w.Value))
	number := current.Number
	p.mu.Unlock()

	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	reply, err := p.update(op, m)
	cancel()
	var rc, issuer int64
	if err == nil && creditAnswerMatches(reply, b.ID, creditUpdate, number) {
		rc, issuer, err = creditResult(reply)
	} else if err == nil {
		err = errUnmatchedAnswer
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	current, ok = p.bindings[b.ID]
	if !ok || current.Location == nil || current.Location.End != w.End {
		return !p.locationPending(b.ID)
	}
	consumed := false
	if err == nil && issuer == 0 && rc == diam.Success {
		reply, rearmed := withoutLocationTriggers(reply, enabledTriggers(p.cfg))
		attempt := current
		if rearmed != nil {
			attempt.Report = *rearmed
		}
		if p.closing[b.ID] || p.consumeRateAnswer(&attempt, reply) {
			current, consumed = attempt, true
		}
	} else if err == nil && issuer == 0 && rc == diam.UnknownSessionID && p.gone(b.ID) {
		consumed = true
	} else if err == nil {
		// The PCRF refused this report. Repeating it cannot succeed; a later
		// location starts a new one.
		consumed = true
	}
	if !consumed {
		next := *current.Location
		next.Attempts++
		if next.Attempts < maxLocationAttempts {
			current.Location = &next
			_ = p.write(current)
			return false
		}
	}
	current.Reported = slices.Clone(w.Value)
	current.Location = nil
	if err := p.write(current); err != nil {
		return false
	}
	return !p.locationPending(b.ID)
}

// withoutLocationTriggers removes Event-Trigger AVPs from a CCA-U answering a
// report and returns the triggers they arm, when every one of them is a
// trigger this PGW honours (enabled). The answer then only acknowledges,
// unless it also carries policy.
func withoutLocationTriggers(m *diam.Message, enabled uint8) (*diam.Message, *uint8) {
	if enabled == 0 {
		return m, nil
	}
	bits, present, supported := locationTriggers(m.AVP)
	if !present || !supported || bits&^enabled != 0 {
		return m, nil
	}
	out := *m
	out.AVP = slices.DeleteFunc(slices.Clone(m.AVP), func(a *diam.AVP) bool { return a.Code == avp.EventTrigger && a.VendorID == vendor })
	return &out, &bits
}
