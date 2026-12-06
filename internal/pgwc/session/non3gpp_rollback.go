package session

import (
	"errors"
	"reflect"
)

// WritePreNon3GPPWAL exports a stopped PGW-C journal for a release without
// S2a, S2b and S6b, such as 02562ee and the 60fd4ba release in production.
// Those releases decode strictly: they reject the Access, PreviousAccess and
// AAASessionID fields, and a handover record that changes the default EBI.
// The export therefore holds only the live PDN connections, as a compaction
// would, under the same identity and boot epoch, so no handover history is
// left in it. Every S2a and S2b PDN connection must be released or handed
// back to E-UTRAN first, and every handover's old leg released. An E-UTRAN
// PDN connection loses its S6b session: the older release has no S6b, so
// the 3GPP AAA server keeps that PGW registration until the UE attaches
// again. Never modify the source journal in place.
func WritePreNon3GPPWAL(from, to string, limit int64, identity []byte) (int, error) {
	w, live, err := openWAL(from, limit, identity, 0, true)
	if err != nil {
		return 0, err
	}
	defer w.Close()
	projected := make([]Session, 0, len(live))
	snapshot := make([][]byte, 0, len(live))
	for _, s := range live {
		if s.Access.NonThreeGPP() {
			return 0, errors.New("release or hand back every S2a and S2b PDN connection before rollback")
		}
		if s.PreviousAccess != nil {
			return 0, errors.New("wait until every handover has released its old access leg before rollback")
		}
		s.AAASessionID = ""
		raw, err := encodeWALRecord(walOperationSnapshot, s)
		if err != nil {
			return 0, err
		}
		projected = append(projected, s)
		snapshot = append(snapshot, raw)
	}
	counter := w.RecoveryCounter()
	err = w.journal.ExportSnapshot(to, identity, snapshot, func(staged string) error {
		copy, recovered, err := openWAL(staged, limit, identity, 0, true)
		if err != nil {
			return err
		}
		defer copy.Close()
		if copy.RecoveryCounter() != counter || copy.Stats().DataRecords != uint64(len(snapshot)) || !reflect.DeepEqual(recovered, projected) {
			return errors.New("projected journal has inconsistent sessions or boot counter")
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return len(projected), nil
}
