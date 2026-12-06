package session

import (
	"errors"
	"net/netip"
	"path/filepath"
	"reflect"
	"testing"
)

// wlanSession is an IMS PDN connection over S2b: its access peer is an ePDG.
func wlanSession(seed uint32) Session {
	s := testSession(seed)
	s.Access = AccessS2b
	s.APN = "ims"
	s.SGWControl = FTEID{TEID: 1500 + seed, IP: netip.MustParseAddr("10.210.0.10")}
	s.SGWUser = FTEID{TEID: 3500 + seed, IP: netip.MustParseAddr("10.210.0.11")}
	s.AAASessionID = "pgw.test;1;2;s6b"
	return s
}

func TestBearerIndexKeepsAccessesApart(t *testing.T) {
	store := NewStore()
	lte := testSession(1)
	wifi := wlanSession(1)
	wifi.UEIPv4 = netip.MustParseAddr("10.91.0.2")
	wifi.PGWControl.TEID, wifi.PGWUser.TEID, wifi.PFCPControlSEID = 9001, 9002, 9003
	// TS 29.274 clause 7.2.1: the MME and the ePDG assign EBIs independently,
	// so both PDN connections may use EBI 5.
	createdLTE, err := store.Create(lte)
	if err != nil {
		t.Fatal(err)
	}
	createdWiFi, err := store.Create(wifi)
	if err != nil {
		t.Fatalf("S2b PDN with the same EBI as an S5 PDN: %v", err)
	}
	if got, ok := store.FindBySubscriberAndEBI(lte.SubscriberKey, 5); !ok || got.ID != createdLTE.ID {
		t.Fatalf("S5 EBI 5 = %+v, %v", got, ok)
	}
	if got, ok := store.FindByAccessBearer(lte.SubscriberKey, AccessS2b, 5); !ok || got.ID != createdWiFi.ID {
		t.Fatalf("S2b EBI 5 = %+v, %v", got, ok)
	}
	if _, ok := store.FindByAccessBearer(lte.SubscriberKey, AccessS2a, 5); ok {
		t.Fatal("S2a EBI 5 found without an S2a PDN")
	}
	if err := store.Delete(createdWiFi.ID, createdWiFi.Revision); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.FindByAccessBearer(lte.SubscriberKey, AccessS2b, 5); ok {
		t.Fatal("deleted S2b PDN still indexed")
	}
	if _, ok := store.FindBySubscriberAndEBI(lte.SubscriberKey, 5); !ok {
		t.Fatal("deleting the S2b PDN removed the S5 bearer index")
	}
}

func TestHandoverMovesThePDNAndKeepsItsIdentity(t *testing.T) {
	store := NewStore()
	lte := testSession(2)
	lte.DedicatedBearers = map[uint8]Bearer{6: testDedicatedBearer(6)}
	created, err := store.Create(lte)
	if err != nil {
		t.Fatal(err)
	}
	// An ordinary update may not change the access or the EBI.
	if _, err := store.Update(created.ID, created.Revision, func(n *Session) error { n.Access = AccessS2b; return nil }); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("access changed by Update: %v", err)
	}
	if _, err := store.Update(created.ID, created.Revision, func(n *Session) error { n.EBI = 7; return nil }); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("EBI changed by Update: %v", err)
	}
	ePDG := FTEID{TEID: 0x77, IP: netip.MustParseAddr("10.210.0.10")}
	moved, err := store.Handover(created.ID, created.Revision, func(n *Session) error {
		n.PreviousAccess = &AccessLeg{Access: n.Access, Control: n.SGWControl, EBI: n.EBI}
		n.Access, n.EBI = AccessS2b, 9
		n.SGWControl, n.SGWUser = ePDG, FTEID{TEID: 0x78, IP: netip.MustParseAddr("10.210.0.11")}
		n.DedicatedBearers = map[uint8]Bearer{}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if moved.UEIPv4 != created.UEIPv4 || moved.PGWControl != created.PGWControl || moved.PGWUser != created.PGWUser || moved.PFCPUserSEID != created.PFCPUserSEID {
		t.Fatalf("handover changed the PDN identity: %+v", moved)
	}
	if got, ok := store.FindByAccessBearer(lte.SubscriberKey, AccessS2b, 9); !ok || got.ID != created.ID {
		t.Fatal("moved PDN not indexed under its S2b EBI")
	}
	for _, ebi := range []uint8{5, 6} {
		if _, ok := store.FindBySubscriberAndEBI(lte.SubscriberKey, ebi); ok {
			t.Fatalf("left S5 EBI %d still indexed", ebi)
		}
	}
	if got, ok := store.FindByControlTEID(created.PGWControl.TEID); !ok || got.SGWControl != ePDG || got.PreviousAccess == nil || got.PreviousAccess.Control != created.SGWControl {
		t.Fatalf("moved PDN = %+v, %v", got, ok)
	}
	// A handover must change the access, and keeps the UE address.
	if _, err := store.Handover(moved.ID, moved.Revision, func(n *Session) error { n.EBI = 10; return nil }); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("handover within one access: %v", err)
	}
	if _, err := store.Handover(moved.ID, moved.Revision, func(n *Session) error {
		n.Access, n.PreviousAccess = AccessS5, nil
		n.UEIPv4 = netip.MustParseAddr("10.90.0.99")
		return nil
	}); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("handover changed the UE address: %v", err)
	}
}

func TestAccessValidation(t *testing.T) {
	for name, mutate := range map[string]func(*Session){
		"unknown access":             func(s *Session) { s.Access = "s2c" },
		"S5 command state on S2b":    func(s *Session) { s.SGWCommandSender.TEID = 1 },
		"previous leg on own access": func(s *Session) { s.PreviousAccess = &AccessLeg{Access: AccessS2b, Control: s.SGWControl, EBI: 5} },
		"previous leg without TEID": func(s *Session) {
			s.PreviousAccess = &AccessLeg{Control: FTEID{IP: netip.MustParseAddr("10.200.0.10")}, EBI: 5}
		},
		"unprintable S6b session": func(s *Session) { s.AAASessionID = "pgw test" },
	} {
		s := wlanSession(3)
		mutate(&s)
		if _, err := NewStore().Create(s); !errors.Is(err, ErrInvalidSession) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestNon3GPPStateReplaysFromTheWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pgwc.wal")
	identity := []byte("pgwc=wlan-test")
	log, _, err := OpenWAL(path, 1<<20, identity, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, log)
	wifi, err := store.Create(wlanSession(4))
	if err != nil {
		t.Fatal(err)
	}
	lte, err := store.Create(testSession(5))
	if err != nil {
		t.Fatal(err)
	}
	// The LTE PDN moves to WLAN and the WLAN PDN to LTE.
	if _, err := store.Handover(lte.ID, lte.Revision, func(n *Session) error {
		n.PreviousAccess = &AccessLeg{Control: n.SGWControl, EBI: n.EBI}
		n.AAASessionID = "pgw.test;9;8"
		n.Access, n.EBI = AccessS2b, 6
		n.SGWControl = FTEID{TEID: 0x99, IP: netip.MustParseAddr("10.210.0.10")}
		n.SGWUser = FTEID{TEID: 0x9a, IP: netip.MustParseAddr("10.210.0.11")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Handover(wifi.ID, wifi.Revision, func(n *Session) error {
		n.PreviousAccess = &AccessLeg{Access: AccessS2b, Control: n.SGWControl, EBI: n.EBI}
		n.Access, n.EBI = AccessS5, 7
		n.SGWControl = FTEID{TEID: 0x55, IP: netip.MustParseAddr("10.200.0.10")}
		n.SGWUser = FTEID{TEID: 0x56, IP: netip.MustParseAddr("10.200.0.11")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := store.Snapshot()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, recovered, err := OpenWAL(path, 1<<20, identity, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if !reflect.DeepEqual(recovered, want) {
		t.Fatalf("replayed sessions differ:\n got %+v\nwant %+v", recovered, want)
	}
	restored := NewStore()
	if err := restored.Restore(recovered); err != nil {
		t.Fatal(err)
	}
	if got, ok := restored.FindByAAASessionID("pgw.test;9;8"); !ok || got.ID != lte.ID {
		t.Fatal("S6b binding from handover missing after WAL replay")
	}
	if got, ok := restored.FindByAccessBearer(want[1].SubscriberKey, AccessS2b, 6); !ok || got.ID != lte.ID || got.PreviousAccess == nil {
		t.Fatalf("restored S2b PDN = %+v, %v", got, ok)
	}
	if got, ok := restored.FindBySubscriberAndEBI(want[0].SubscriberKey, 7); !ok || got.ID != wifi.ID || got.AAASessionID == "" {
		t.Fatalf("restored S5 PDN = %+v, %v", got, ok)
	}
}
