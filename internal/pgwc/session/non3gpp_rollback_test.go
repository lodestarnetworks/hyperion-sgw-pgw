package session

import (
	"encoding/json"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

func TestPreNon3GPPExportDropsWLANHistory(t *testing.T) {
	dir := t.TempDir()
	path, to := filepath.Join(dir, "pgwc.wal"), filepath.Join(dir, "rollback.wal")
	identity := []byte("pgwc=non3gpp-rollback")
	w, _, err := OpenWAL(path, 1<<20, identity, 40)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, w)
	registered := testSession(6)
	registered.AAASessionID = "pgw.test;6;6;s6b"
	if _, err := store.Create(registered); err != nil {
		t.Fatal(err)
	}
	wifi, err := store.Create(wlanSession(7))
	if err != nil {
		t.Fatal(err)
	}
	// A PDN connection that went to WLAN and came back: its history has
	// records an older release rejects.
	roamer, err := store.Create(testSession(8))
	if err != nil {
		t.Fatal(err)
	}
	away, err := store.Handover(roamer.ID, roamer.Revision, func(n *Session) error {
		n.PreviousAccess = &AccessLeg{Control: n.SGWControl, EBI: n.EBI}
		n.Access, n.EBI = AccessS2b, 9
		n.SGWControl = FTEID{TEID: 0x99, IP: netip.MustParseAddr("10.210.0.10")}
		n.SGWUser = FTEID{TEID: 0x9a, IP: netip.MustParseAddr("10.210.0.11")}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	back, err := store.Handover(away.ID, away.Revision, func(n *Session) error {
		n.PreviousAccess = &AccessLeg{Access: AccessS2b, Control: n.SGWControl, EBI: n.EBI}
		n.Access, n.EBI = AccessS5, 5
		n.SGWControl, n.SGWUser = roamer.SGWControl, roamer.SGWUser
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := WritePreNon3GPPWAL(path, to, 1<<20, identity); err == nil || !strings.Contains(err.Error(), "S2b") {
		t.Fatalf("exported a live S2b PDN: %v", err)
	}

	w, live, err := OpenWAL(path, 1<<20, identity, 40)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	store = NewStoreWithPersister(10, w)
	if err := store.Restore(live); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(wifi.ID, wifi.Revision); err != nil {
		t.Fatal(err)
	}
	w.Close()
	if _, err := WritePreNon3GPPWAL(path, to, 1<<20, identity); err == nil || !strings.Contains(err.Error(), "old access leg") {
		t.Fatalf("exported a pending old-leg release: %v", err)
	}

	w, live, err = OpenWAL(path, 1<<20, identity, 40)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	store = NewStoreWithPersister(10, w)
	if err := store.Restore(live); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Update(back.ID, back.Revision, func(n *Session) error { n.PreviousAccess = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	want := store.Snapshot()
	w.Close()
	source, _, err := OpenWAL(path, 1<<20, identity, 40)
	if err != nil {
		t.Fatal(err)
	}
	counter := source.RecoveryCounter() // what the next start would advertise
	source.Close()
	n, err := WritePreNon3GPPWAL(path, to, 1<<20, identity)
	if err != nil || n != 2 {
		t.Fatalf("export = %d, %v", n, err)
	}
	for i := range want {
		want[i].AAASessionID = ""
	}

	// What an older strict reader sees: snapshot records of the live PDN
	// connections only, none carrying a field it does not know.
	records := 0
	check, err := controlstate.OpenReplay(controlstate.Config{Path: to, Magic: pgwcWALMagic, Identity: identity, ExistingOnly: true, StrictTail: true, MaxBytes: 1 << 20, MaxRecordBytes: controlstate.DefaultMaxRecord},
		func(_ uint64, raw []byte) error {
			records++
			var record struct {
				Operation string
				Session   map[string]json.RawMessage
			}
			if err := json.Unmarshal(raw, &record); err != nil {
				return err
			}
			if record.Operation != walOperationSnapshot {
				t.Errorf("record operation %q", record.Operation)
			}
			for _, field := range []string{"Access", "PreviousAccess", "AAASessionID"} {
				if _, found := record.Session[field]; found {
					t.Errorf("exported record carries %s", field)
				}
			}
			return nil
		})
	if err != nil {
		t.Fatal(err)
	}
	if records != 2 || check.RecoveryCounter() != counter {
		t.Fatalf("records=%d counter=%d want %d", records, check.RecoveryCounter(), counter)
	}
	check.Close()
	exported, recovered, err := OpenWAL(to, 1<<20, identity, 40)
	if err != nil {
		t.Fatal(err)
	}
	defer exported.Close()
	if !reflect.DeepEqual(recovered, want) {
		t.Fatalf("exported sessions:\n got %+v\nwant %+v", recovered, want)
	}
	if _, err := WritePreNon3GPPWAL(path, to, 1<<20, identity); err == nil {
		t.Fatal("export replaced an existing file")
	}
}
