package rules

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func voiceSession(id uint32, ul, dl uint64) Session {
	s := validRules()
	s.UPSEID = uint64(id)
	s.CPSEID = uint64(1000 + id)
	p := s.PDRs[1]
	p.LocalFTEID.TEID = id
	s.PDRs[1] = p
	q := s.QERs[1]
	q.QCI = 1
	q.ARP = 14
	q.MaxUplinkBitsPerSecond = ul
	q.MaxDownlinkBitsPerSecond = dl
	s.QERs[1] = q
	return s
}

func TestVoiceBudgetConcurrentAdmissionAndRecovery(t *testing.T) {
	s := NewStore()
	if err := s.SetVoiceBudget(256000, 384000); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var accepted atomic.Int32
	for i := 1; i <= 16; i++ {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			_, err := s.Create(voiceSession(id, 128000, 128000))
			switch {
			case err == nil:
				accepted.Add(1)
			case !errors.Is(err, ErrCapacity):
				t.Error(err)
			}
		}(uint32(i))
	}
	wg.Wait()
	if accepted.Load() != 2 || s.voiceUsed != [2]uint64{256000, 256000} {
		t.Fatalf("admission %d, accounting %v", accepted.Load(), s.voiceUsed)
	}
	current := s.Snapshot()[0]
	// A rejected asymmetrical update must not change either reservation.
	_, err := s.Update(current.UPSEID, current.Revision, func(c *Session) error {
		q := c.QERs[1]
		q.MaxUplinkBitsPerSecond = 64000
		q.MaxDownlinkBitsPerSecond = 300000
		c.QERs[1] = q
		return nil
	})
	if !errors.Is(err, ErrCapacity) || s.voiceUsed != [2]uint64{256000, 256000} {
		t.Fatalf("partial mutation: %v %v", err, s.voiceUsed)
	}
	// Idempotent control restart replay, then replace just one reservation.
	if _, err := s.Reconcile(current.CPSEID, current); err != nil {
		t.Fatal(err)
	}
	q := current.QERs[1]
	q.MaxUplinkBitsPerSecond = 64000
	current.QERs[1] = q
	replaced, err := s.Reconcile(current.CPSEID, current)
	if err != nil {
		t.Fatal(err)
	}
	if s.voiceUsed != [2]uint64{192000, 256000} {
		t.Fatal(s.voiceUsed)
	}
	if _, err := s.Create(voiceSession(50, 64000, 128000)); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(replaced.UPSEID, replaced.Revision); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(voiceSession(51, 64000, 128000)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(voiceSession(52, 0, 128000)); !errors.Is(err, ErrInvalidSession) {
		t.Fatal(err)
	}
}
