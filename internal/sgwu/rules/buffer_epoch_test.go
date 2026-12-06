package rules

import (
	"net/netip"
	"testing"
)

func TestBufferEpochSurvivesOnlyEquivalentPolicies(t *testing.T) {
	s := NewStore()
	cfg := validRules()
	cfg.PDRs[2] = PDR{ID: 2, SourceInterface: SourceCore, LocalFTEID: FTEID{TEID: 333, IP: netip.MustParseAddr("127.0.0.12")}, FARID: 2, QERIDs: []uint32{7, 8}}
	cfg.QERs[7] = QER{ID: 7, DownlinkGateOpen: true}
	cfg.QERs[8] = QER{ID: 8, DownlinkGateOpen: true}
	far := FAR{ID: 2, ApplyAction: ActionBuffer | ActionNotifyControlPlane, DestinationInterface: DestinationAccess}
	cfg.FARs[2] = far
	current, err := s.Create(cfg)
	if err != nil {
		t.Fatal(err)
	}
	get := func() uint64 {
		t.Helper()
		r, ok := s.LookupByPDR(current.UPSEID, 2)
		if !ok {
			t.Fatal("missing downlink PDR")
		}
		return r.BufferEpoch
	}
	change := func(mutate func(*Session)) {
		t.Helper()
		current, err = s.Update(current.UPSEID, current.Revision, func(session *Session) error { mutate(session); return nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	first := get()
	if first == 0 {
		t.Fatal("buffering rule had no epoch")
	}
	change(func(*Session) {})
	change(func(session *Session) { q := session.QERs[1]; q.MaxUplinkBitsPerSecond = 4000; session.QERs[1] = q })
	if get() != first {
		t.Fatal("probe or sibling changed buffering epoch")
	}
	change(func(session *Session) { session.FARs[2] = FAR{ID: 2, ApplyAction: ActionDrop} })
	if get() != 0 {
		t.Fatal("drop rule still eligible")
	}
	change(func(session *Session) { session.FARs[2] = far })
	if get() == 0 || get() == first {
		t.Fatal("old buffering episode reused")
	}
	var called bool
	s.WithBufferingPDR(current.UPSEID, 2, 0, first, func() { called = true })
	if called {
		t.Fatal("superseded episode allowed to write")
	}
	s.WithBufferingPDR(current.UPSEID, 2, 0, get(), func() { called = true })
	if !called {
		t.Fatal("current buffered episode refused")
	}
	change(func(session *Session) {
		q := session.QERs[8]
		q.DownlinkGateOpen = false
		session.QERs[8] = q
	})
	if get() != 0 {
		t.Fatal("closed secondary QER retained a buffered notification")
	}
	if err = s.Delete(current.UPSEID, current.Revision); err != nil {
		t.Fatal(err)
	}
	if current, err = s.Create(cfg); err != nil {
		t.Fatal(err)
	}
	if get() == first {
		t.Fatal("recreated session reused old buffering episode")
	}
}
