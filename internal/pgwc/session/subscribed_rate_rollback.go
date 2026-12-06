package session

import (
	"errors"
	"reflect"
	"time"
)

func requireRateRollback(s Session, now time.Time) error {
	if s.RateCommand != nil {
		return errors.New("complete the subscribed rate transaction or drain its PDN before rollback")
	}
	for _, c := range s.RecentRateCommands {
		if now.Before(c.Until) {
			return errors.New("wait for the subscribed rate duplicate interval before rollback")
		}
	}
	return nil
}

func stripRateCommand(s *Session) bool {
	found := s.RateCommand != nil || len(s.RecentRateCommands) != 0
	s.RateCommand = nil
	s.RecentRateCommands = nil
	return found
}

// WritePreSubscribedRateWAL preserves all fields understood by the 2d07
// predecessor, including live G6 receipts, dual-stack ownership, charging
// and the final applied rate. Never modify a source journal in place.
func WritePreSubscribedRateWAL(from, to string, limit int64, identity []byte) (int, error) {
	n := 0
	err := WithPreSubscribedRateProjection(from, limit, identity, func(rows []Session, write func(string) error) error {
		n = len(rows)
		return write(to)
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// WithPreSubscribedRateProjection holds the original owner throughout a
// multi-journal export. The callback sees the original current receipts for
// cross-checking the Gx binding before either projection can be published.
func WithPreSubscribedRateProjection(from string, limit int64, identity []byte, publish func([]Session, func(string) error) error) error {
	w, original, err := openWAL(from, limit, identity, 0, true)
	if err != nil {
		return err
	}
	defer w.Close()
	now := time.Now()
	live := append([]Session{}, original...)
	for i, s := range live {
		if err := requireRateRollback(s, now); err != nil {
			return err
		}
		stripRateCommand(&live[i])
	}
	epoch, records := w.RecoveryCounter(), w.Stats().Records
	return publish(original, func(to string) error {
		return w.journal.ExportRecovered(to, func(raw []byte) ([]byte, error) {
			rec, err := decodeWALRecord(raw)
			if err != nil {
				return nil, err
			}
			if !stripRateCommand(&rec.Session) {
				return raw, nil
			}
			return encodeWALRecord(rec.Operation, rec.Session)
		}, func(stage string) error {
			copy, seen, err := openWAL(stage, limit, identity, 0, true)
			if err != nil {
				return err
			}
			defer copy.Close()
			if copy.RecoveryCounter() != epoch || copy.Stats().Records != records || !reflect.DeepEqual(seen, live) {
				return errors.New("projected PGW-C journal has inconsistent history")
			}
			return nil
		})
	})
}
