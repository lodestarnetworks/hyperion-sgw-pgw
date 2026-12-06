package peerstate

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestIPv6PeerRecoveryRetainsMarkUntilFinished(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "epochs")
	id := []byte("lab owner")
	p := netip.MustParseAddr("fd20:5::1")
	st, err := Open(file, 1<<20, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Start(); err != nil {
		t.Fatal(err)
	}
	if err = st.Commit(p, Epoch{Counter: 3}); err != nil {
		t.Fatal(err)
	}
	if err = st.Commit(p, Epoch{Counter: 4, Marking: true}); err != nil {
		t.Fatal(err)
	}
	if err = st.Close(); err != nil {
		t.Fatal(err)
	}
	if err = CheckDrained(file, 1<<20, id); err == nil {
		t.Fatal("unresolved restart accepted")
	}
	st, err = Open(file, 1<<20, id)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.Start(); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if got := st.Snapshot()[p]; got.Counter != 4 || !got.Marking {
		t.Fatal("lost pending restart")
	}
	if err = st.Commit(p, Epoch{Counter: 4}); err != nil {
		t.Fatal(err)
	}
}
