package gateway

import (
	"bytes"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 23.401 clause 5.3.4.1 step 8 (Service Request) and clause 5.3.3.1 step 9
// (TAU without SGW change): the SGW sends Modify Bearer to the PGW only when
// the RAT type, the UE time zone or the serving network changed, or when the
// MME reports location information the PGW asked for. This SGW never moves a
// bearer's S5-U endpoint, so otherwise the relay tells the PGW nothing and
// only adds an S5 round trip, and a way to fail, to every idle-to-active
// transition.

// relayedValues is what this SGW last sent the PGW for one PDN connection.
type relayedValues struct {
	ratType, servingNetwork, ueTimeZone []byte
}

// relayTracker keeps relayedValues per session, in memory only: after a
// restart the first Modify Bearer of each PDN is relayed once, which is always
// correct, and the WAL format stays unchanged.
type relayTracker struct {
	mu     sync.Mutex
	values map[uint64]relayedValues
}

// record merges the reportable IEs of a message just relayed to the PGW and
// returns the number of tracked sessions.
func (t *relayTracker) record(id uint64, ies []gtpv2.IE) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.values == nil {
		t.values = make(map[uint64]relayedValues)
	}
	current := t.values[id]
	for _, ie := range ies {
		if ie.Instance != 0 {
			continue
		}
		switch ie.Type {
		case gtpv2.IERATType:
			current.ratType = bytes.Clone(ie.Value)
		case gtpv2.IEServingNetwork:
			current.servingNetwork = bytes.Clone(ie.Value)
		case gtpv2.IEUETimeZone:
			current.ueTimeZone = bytes.Clone(ie.Value)
		}
	}
	t.values[id] = current
	return len(t.values)
}

func (t *relayTracker) prune(alive func(uint64) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for id := range t.values {
		if !alive(id) {
			delete(t.values, id)
		}
	}
}

// needsRelay reports whether the PGW must see this Modify Bearer for session
// id. Unknown sessions (no Create Session seen since start) are relayed.
func (t *relayTracker) needsRelay(id uint64, request gtpv2.Message) bool {
	t.mu.Lock()
	last, known := t.values[id]
	t.mu.Unlock()
	if !known {
		return true
	}
	for _, ie := range request.IEs {
		switch {
		case ie.Type == gtpv2.IEBearerContext && ie.Instance == 0,
			ie.Type == gtpv2.IEFTEID && ie.Instance == 0, // the MME's S11 Sender F-TEID
			ie.Type == gtpv2.IEDelayValue && ie.Instance == 0,
			ie.Type == gtpv2.IERecovery, ie.Type == gtpv2.IEPrivateExtension, ie.Type == gtpv2.IEFQCSID,
			ie.Type == gtpv2.IEOverloadControlInformation, ie.Type == gtpv2.IELoadControlInformation:
			continue
		case ie.Type == gtpv2.IERATType && ie.Instance == 0:
			if !bytes.Equal(ie.Value, last.ratType) {
				return true
			}
		case ie.Type == gtpv2.IEServingNetwork && ie.Instance == 0:
			if !bytes.Equal(ie.Value, last.servingNetwork) {
				return true
			}
		case ie.Type == gtpv2.IEUETimeZone && ie.Instance == 0:
			if !bytes.Equal(ie.Value, last.ueTimeZone) {
				return true
			}
		default:
			// ULI (present only while the PGW asked for location reporting),
			// Indication flags and anything else may matter to the PGW.
			return true
		}
	}
	return false
}

// recordRelayed remembers what was relayed for a session and drops entries of
// deleted sessions once the tracker grows well past the live session count.
func (g *Gateway) recordRelayed(id uint64, ies []gtpv2.IE) {
	if tracked := g.relay.record(id, ies); tracked > 2*g.store.Count()+1024 {
		g.relay.prune(func(id uint64) bool {
			_, alive := g.store.Find(id)
			return alive
		})
	}
}
