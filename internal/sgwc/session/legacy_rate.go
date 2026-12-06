package session

import (
	"errors"
	"reflect"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

type LegacyRateCounts struct{ Corrected, Unchanged, Refused int }

var ErrLegacyRateUnproven = errors.New("unproven legacy default rate; affected PDNs require normal reattach")

// ChooseDefaultRates checks the PGW ownership and policy witness. Corrections
// by this exporter only clear proven aggregate copies on the default bearer.
type ChooseDefaultRates func(Session, Bearer) (correct bool, proven bool)

func plainInitialAccess(origin, active Session, def Bearer) bool {
	if active.Revision != 2 || active.State != StateActive || def.State != BearerActive || def.ENBUser.TEID == 0 || !def.ENBUser.IP.Is4() || len(active.Bearers) != 1 || active.Relocation != "" ||
		def.QCI < 5 || def.QCI > 9 || def.UplinkGBR != 0 || def.DownlinkGBR != 0 || def.UplinkMBR == 0 || def.DownlinkMBR == 0 ||
		origin.Revision != 1 || origin.State != StatePending || len(origin.Bearers) != 1 {
		return false
	}
	b := origin.Bearers[def.EBI]
	if !b.Default || b.State != BearerPending || b.ENBUser != (FTEID{}) {
		return false
	}
	// Release A's first successful S1 bearer binding changed only these
	// access fields plus the revision and modification time.
	origin = clone(origin)
	b.State, b.ENBUser = def.State, def.ENBUser
	origin.Bearers[def.EBI] = b
	origin.State, origin.Revision, origin.UpdatedAt = active.State, active.Revision, active.UpdatedAt
	return reflect.DeepEqual(origin, active)
}

func ExportReleaseADefaultRates(from, to string, limit int64, identity []byte, digest string, choose ChooseDefaultRates) (LegacyRateCounts, error) {
	var counts LegacyRateCounts
	if err := controlstate.RequireRollbackOwner(from); err != nil {
		return counts, err
	}
	type lifetime struct {
		origin                   Session
		createFrame, accessFrame uint64
	}
	origins := make(map[uint64]lifetime)
	var frame uint64
	observe := func(r walRecord) {
		frame++
		s := r.Session
		switch {
		case r.Operation == walOperationUpsert && s.Revision == 1:
			origins[s.ID] = lifetime{origin: s, createFrame: frame}
		case r.Operation == walOperationUpsert && s.Revision == 2:
			if l, ok := origins[s.ID]; ok {
				l.accessFrame = frame
				origins[s.ID] = l
			}
		case r.Operation != walOperationUpsert || s.Revision > 2:
			delete(origins, s.ID)
		}
	}
	w, live, err := openObservedWAL(from, limit, identity, 0, true, observe)
	if err != nil {
		return counts, err
	}
	defer w.Close()
	if err = w.journal.VerifyStoppedDigest(digest); err != nil {
		return counts, err
	}
	changes := make(map[uint64]uint8)
	for i, s := range live {
		var def Bearer
		for _, b := range s.Bearers {
			if b.Default {
				def = b
			}
		}
		change, ok := choose(s, def)
		switch {
		case !ok:
			counts.Refused++
		case !change:
			counts.Unchanged++
		case !plainInitialAccess(origins[s.ID].origin, s, def):
			counts.Refused++
		default:
			l := origins[s.ID]
			changes[l.createFrame], changes[l.accessFrame] = def.EBI, def.EBI
			want := clone(s)
			def.UplinkMBR, def.DownlinkMBR = 0, 0
			want.Bearers[def.EBI] = def
			live[i] = want
			counts.Corrected++
		}
	}
	if counts.Refused != 0 {
		counts.Corrected = 0
		return counts, ErrLegacyRateUnproven
	}
	epoch, records := w.RecoveryCounter(), w.Stats().Records
	frame = 0
	err = w.journal.ExportRecovered(to, func(raw []byte) ([]byte, error) {
		frame++
		ebi, selected := changes[frame]
		if !selected {
			return raw, nil
		}
		r, err := decodeWALRecord(raw)
		if err != nil {
			return nil, err
		}
		b := r.Session.Bearers[ebi]
		b.UplinkMBR, b.DownlinkMBR = 0, 0
		r.Session.Bearers[ebi] = b
		return encodeWALRecord(r.Operation, r.Session)
	}, func(stage string) error {
		v, rows, err := openWAL(stage, limit, identity, 0, true)
		if err != nil {
			return err
		}
		defer v.Close()
		if v.RecoveryCounter() != epoch || v.Stats().Records != records || !reflect.DeepEqual(rows, live) {
			return errors.New("default-rate projection did not preserve SGW ownership, recovery and history")
		}
		return nil
	})
	if err != nil {
		counts.Corrected = 0
	}
	return counts, err
}
