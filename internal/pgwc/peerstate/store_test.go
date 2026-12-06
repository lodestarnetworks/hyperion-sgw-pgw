package peerstate

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestPeerMarkCompactionAndOfflineGuard(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "s5-peers")
	identity := Identity([]byte("closed S5 owner"))
	if err := CheckDrained(file, 4096, identity); err == nil {
		t.Fatal("missing journal accepted")
	}
	j, err := Open(file, 4096, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err = j.Start(); err != nil {
		t.Fatal(err)
	}
	p, q := netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")
	if err = j.Commit(q, Epoch{Counter: 9}); err != nil {
		t.Fatal(err)
	}
	if err = j.Commit(p, Epoch{Counter: 254}); err != nil {
		t.Fatal(err)
	}
	for i := range 80 {
		c := uint8(255 + i)
		if err = j.Commit(p, Epoch{Counter: c, Marking: true}); err != nil {
			t.Fatal(err)
		}
		if i != 79 {
			if err = j.Commit(p, Epoch{Counter: c}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = CheckDrained(file, 4096, identity); err == nil {
		t.Fatal("rollback accepted open mark")
	}
	after, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("offline check mutated journal", err)
	}
	j, err = Open(file, 4096, identity)
	if err != nil {
		t.Fatal(err)
	}
	state := j.Snapshot()
	if len(state) != 2 || state[p] != (Epoch{Counter: 78, Marking: true}) || state[q] != (Epoch{Counter: 9}) {
		t.Fatal("compacted peer epochs changed", state)
	}
	if err = j.Start(); err != nil {
		t.Fatal(err)
	}
	if err = j.Commit(p, Epoch{Counter: 78}); err != nil {
		t.Fatal(err)
	}
	if err = j.Close(); err != nil {
		t.Fatal(err)
	}
	if err = CheckDrained(file, 4096, identity); err != nil {
		t.Fatal(err)
	}
}
