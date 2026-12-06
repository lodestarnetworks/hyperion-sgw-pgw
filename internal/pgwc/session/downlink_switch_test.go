package session

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestDownlinkSwitchRecoveryAndPreviousFormatExport(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "pgwc.wal")
	dest := filepath.Join(dir, "old.wal")
	identity := []byte("synthetic-pgw-switch")
	w, _, err := OpenWAL(path, 1<<20, identity, 7)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	st := NewStoreWithPersister(10, w)
	initial, err := st.Create(testSession(5))
	if err != nil {
		t.Fatal(err)
	}
	target := FTEID{TEID: 813, IP: netip.MustParseAddr("127.50.0.31")}
	remote := FTEID{TEID: 921, IP: netip.MustParseAddr("127.50.0.32")}
	staged, err := st.Update(initial.ID, initial.Revision, func(s *Session) error {
		s.Switch = &DownlinkSwitch{Control: target, Bearers: map[uint8]FTEID{s.EBI: remote}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	delete(staged.Switch.Bearers, staged.EBI)
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteLegacyChargingWAL(path, dest, 1<<20, identity); err == nil {
		t.Fatal("export accepted outstanding path switch")
	}
	w, rows, err := OpenWAL(path, 1<<20, identity, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Switch == nil || rows[0].Switch.Bearers[initial.EBI] != remote || rows[0].SGWControl != initial.SGWControl {
		t.Fatal("lost isolated target or replaced source before PFCP confirmation")
	}
	st = NewStoreWithPersister(10, w)
	if err = st.Restore(rows); err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	if len(st.IDsForSGW(target.IP)) != 1 || len(st.IDsForSGW(initial.SGWControl.IP)) != 1 {
		t.Fatal("restart of either SGW must find the in-flight PDN")
	}
	_, err = st.Update(initial.ID, rows[0].Revision, func(s *Session) error {
		s.SGWControl = s.Switch.Control
		s.SGWUser = s.Switch.Bearers[s.EBI]
		s.Switch = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteLegacyChargingWAL(path, dest, 1<<20, identity); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dest)
	if err != nil || bytes.Contains(data, []byte(`"Switch"`)) {
		t.Fatal("historical intent still present in earlier format", err)
	}
	old, rows, err := OpenWAL(dest, 1<<20, identity, 7)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if len(rows) != 1 || rows[0].SGWControl != target || rows[0].SGWUser != remote || rows[0].Switch != nil {
		t.Fatal("export lost the committed new tunnels")
	}
}

func TestPreMarkerExportRetainsActivePolicyAndOpaqueOlderHistory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	src, out := filepath.Join(dir, "active"), filepath.Join(dir, "previous")
	identity := []byte("charging-stays")
	w, _, err := OpenWAL(src, 1<<20, identity, 19)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	st := NewStoreWithPersister(5, w)
	seed := testSession(5)
	seed.ChargingID = 718
	seed.GxSessionID = "synthetic-policy-session"
	seed.DefaultRule = DefaultRule{Owner: "hold", Closed: true}
	row, err := st.Create(seed)
	if err != nil {
		t.Fatal(err)
	}
	target := FTEID{TEID: 818, IP: netip.MustParseAddr("127.38.22.17")}
	remote := FTEID{TEID: 994, IP: netip.MustParseAddr("127.38.22.18")}
	row, err = st.Update(row.ID, row.Revision, func(n *Session) error {
		n.Switch = &DownlinkSwitch{Control: target, Bearers: map[uint8]FTEID{n.EBI: remote}, Restore: SwitchRestoreClosed}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePreMarkerWAL(src, out, 1<<20, identity); err == nil {
		t.Fatal("export accepted unresolved relocation")
	}
	w, rows, err := OpenWAL(src, 1<<20, identity, 19)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Switch.Restore != SwitchRestoreClosed {
		t.Fatal("lost durable closed reconstruction phase")
	}
	if err := w.Start(); err != nil {
		t.Fatal(err)
	}
	st = NewStoreWithPersister(5, w)
	if err := st.Restore(rows); err != nil {
		t.Fatal(err)
	}
	_, err = st.Update(row.ID, row.Revision, func(n *Session) error { n.SGWControl = target; n.SGWUser = remote; n.Switch = nil; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := WritePreMarkerWAL(src, out, 1<<20, identity); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	if err != nil || bytes.Contains(raw, []byte(`"Switch"`)) {
		t.Fatal("predecessor history retained an unsupported field")
	}
	old, rows, err := OpenWAL(out, 1<<20, identity, 19)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if len(rows) != 1 || rows[0].SGWUser != remote || rows[0].ChargingID != 718 || rows[0].DefaultRule != seed.DefaultRule {
		t.Fatal("pre-marker export lost active policy or target")
	}
}
