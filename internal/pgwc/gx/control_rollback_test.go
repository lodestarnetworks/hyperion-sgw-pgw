package gx

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"os"
	"path/filepath"
	"testing"
)

func TestControlTransportRollbackRefusesOutstandingPolicy(t *testing.T) {
	dir := t.TempDir()
	src, to := filepath.Join(dir, "source"), filepath.Join(dir, "previous")
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: "127.0.0.2:3868"}
	a, b := []byte("owner/IPv6"), []byte("owner/IPv4")
	p, err := Open(cfg, src, 1<<20, 10, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	line := binding{ID: "pgw.test;0000000000000000000000000000000a", APN: "ims"}
	if err = p.write(line); err != nil {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ExportDrainedPolicy(cfg, src, to, 1<<20, 10, a, b); err == nil {
		t.Fatal("outstanding policy binding admitted")
	}
	if _, err = os.Stat(to); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("output created for an unresolved binding")
	}
	p, err = Open(cfg, src, 1<<20, 10, a, nil)
	if err != nil {
		t.Fatal(err)
	}
	line.Delete = true
	if err = p.write(line); err != nil {
		t.Fatal(err)
	}
	if err = p.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ExportDrainedPolicy(cfg, src, to, 1<<20, 10, a, b); err != nil {
		t.Fatal(err)
	}
	p, err = Open(cfg, to, 1<<20, 10, b, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if len(p.bindings) != 0 || p.journal.Stats().DataRecords != 2 {
		t.Fatal("lost completed policy history")
	}
}
