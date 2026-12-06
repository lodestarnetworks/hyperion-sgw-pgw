package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckWorkerMTUFiles(t *testing.T) {
	cp, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile("../../configs/gateway-lab/pgw-u.yaml")
	if err != nil {
		t.Fatal(err)
	}
	run := func(c, u string) error {
		dir := t.TempDir()
		a, b := filepath.Join(dir, "c.yaml"), filepath.Join(dir, "u.yaml")
		if err := os.WriteFile(a, []byte(c), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(b, []byte(u), 0600); err != nil {
			t.Fatal(err)
		}
		return checkWorkerMTUFiles(a, b)
	}
	if err := run(string(cp), string(up)); err != nil {
		t.Fatal(err)
	}
	if err := run(string(cp), string(up)+"\nkernel_gtp_mtu: 1336\n"); err == nil || !strings.Contains(err.Error(), "advertises IPv4 MTU") {
		t.Fatalf("incompatible worker: %v", err)
	}
	if err := run(strings.Replace(string(cp), "ipv4_link_mtu: 1400", "gtpu_path_mtu: {ipv4: 1396}", 1), string(up)); err == nil || !strings.Contains(err.Error(), "PGW-U link MTU") {
		t.Fatalf("worker ignores controller path: %v", err)
	}
}
