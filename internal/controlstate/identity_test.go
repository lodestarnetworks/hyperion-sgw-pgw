package controlstate

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCheckIdentityBesideTheOwner(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "control.wal")
	config := testConfig(path)
	if found, err := CheckIdentity(path, config.Magic, config.Identity); found || err != nil {
		t.Fatalf("missing journal: found=%v err=%v, want no state and no error", found, err)
	}
	owner, _, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Append([]byte("record")); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// The owner still holds its locks: the check must not need them.
	if found, err := CheckIdentity(path, config.Magic, config.Identity); !found || err != nil {
		t.Fatalf("same identity: found=%v err=%v", found, err)
	}
	_, err = CheckIdentity(path, config.Magic, []byte("component=test;site=manchester"))
	if !errors.Is(err, ErrIdentityMismatch) || errors.Is(err, ErrCorrupt) {
		t.Fatalf("other identity: %v, want ErrIdentityMismatch", err)
	}
	if _, err := CheckIdentity(path, "LSNOTHER", config.Identity); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("other component: %v, want ErrCorrupt", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("the check changed the journal")
	}

	truncated := filepath.Join(dir, "truncated.wal")
	if err := os.WriteFile(truncated, before[:headerBytes-1], 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckIdentity(truncated, config.Magic, config.Identity); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("truncated header: %v, want ErrCorrupt", err)
	}
	empty := filepath.Join(dir, "empty.wal")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if found, err := CheckIdentity(empty, config.Magic, config.Identity); found || err != nil {
		t.Fatalf("empty journal: found=%v err=%v, want no state", found, err)
	}
	link := filepath.Join(dir, "link.wal")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckIdentity(link, config.Magic, config.Identity); err == nil {
		t.Fatal("followed a symbolic link")
	}
}
