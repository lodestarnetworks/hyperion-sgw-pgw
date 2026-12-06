package recoverystate

import (
	"net/netip"
	"path/filepath"
	"testing"
)

func TestMixedControlPeerEpochAndNotificationRestart(t *testing.T) {
	d := t.TempDir()
	id := []byte("lab owner")
	file := filepath.Join(d, "peers")
	st, err := Open(file, 1<<20, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Start(); err != nil {
		t.Fatal(err)
	}
	if err = st.Commit("s5|[fd20:5::2]:30000", 8); err != nil {
		t.Fatal(err)
	}
	if err = st.Commit("s11|192.0.2.11:2123", 9); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	st, err = Open(file, 1<<20, id)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if snap := st.Snapshot(); snap["s5|[fd20:5::2]:2123"] != 8 || snap["s11|192.0.2.11:2123"] != 9 {
		t.Fatal("lost mixed peer epochs")
	}
	file = filepath.Join(d, "prn")
	pr, err := OpenNotifications(file, 1<<20, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = pr.Start(); err != nil {
		t.Fatal(err)
	}
	n := Notification{PGW: netip.MustParseAddr("fd20:5::2"), Counter: 8, Active: true, MMEs: map[netip.Addr]Recipient{netip.MustParseAddr("192.0.2.11"): {Sequence: 12, Recovery: 9, PDNs: 2}}}
	if err = pr.Commit(n); err != nil {
		t.Fatal(err)
	}
	if err = pr.Close(); err != nil {
		t.Fatal(err)
	}
	if err = CheckNotificationRollback(file, 1<<20, id); err == nil {
		t.Fatal("discarded live mixed-family PGW restart")
	}
}
