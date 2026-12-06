package main

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"gopkg.in/yaml.v3"
)

func TestManagedRateRollbackPairPublication(t *testing.T) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	dir := t.TempDir()
	must(os.Chmod(dir, 0700))
	path, dest := filepath.Join(dir, "state.wal"), filepath.Join(dir, "previous")
	raw, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	must(err)
	var yamlConfig map[string]any
	must(yaml.Unmarshal(raw, &yamlConfig))
	yamlConfig["state_file"] = path
	save := func(name string) string {
		raw, e := yaml.Marshal(yamlConfig)
		must(e)
		f := filepath.Join(dir, name)
		must(os.WriteFile(f, raw, 0600))
		return f
	}
	static := save("static.yaml")
	yamlConfig["gx"] = map[string]any{"origin_host": "pgw.test", "origin_realm": "test", "peer_host": "pcrf.test", "peer_realm": "test", "peer_address": "127.0.0.2:3868", "bind_ip": "127.0.0.1", "async_rule_reports": true, "update_apn_ambr": true}
	managed := save("managed.yaml")
	cfg, err := config.LoadPGWC(managed)
	must(err)
	id, err := pgwcStateIdentity(cfg)
	must(err)
	w, _, err := session.OpenWAL(path, 1<<20, id, 40)
	must(err)
	must(w.Start())
	p, err := gx.Open(*cfg.Gx, path+".gx", 1<<20, 2, id, nil)
	must(err)
	assertRefused := func() {
		t.Helper()
		if e := exportManagedRatePair(managed, dest); e == nil {
			t.Fatal("accepted incomplete or active pair")
		}
		if _, e := os.Stat(dest); !os.IsNotExist(e) {
			t.Fatal("partially published")
		}
	}
	assertRefused()
	must(w.Close())
	assertRefused()
	must(p.Close())
	if err := exportPreSubscribedRate(managed, dest); err == nil {
		t.Fatal("managed configuration accepted the single-WAL command")
	}
	if err := exportPreSubscribedRate(static, dest); err == nil {
		t.Fatal("static-config override bypassed Gx companion")
	}
	digest := func(path string) [32]byte { b, e := os.ReadFile(path); must(e); return sha256.Sum256(b) }
	before, beforeGx := digest(path), digest(path+".gx")
	// ExistingOnly may create a lock at open. Missing original companion
	// ownership must fail before that can occur.
	must(os.Rename(path+".gx.lock", path+".gx.lock.saved"))
	assertRefused()
	if _, e := os.Stat(path + ".gx.lock"); !os.IsNotExist(e) {
		t.Fatal("created a missing source owner lock")
	}
	must(os.Rename(path+".gx.lock.saved", path+".gx.lock"))
	must(exportManagedRatePair(managed, dest))
	if digest(path) != before || digest(path+".gx") != beforeGx || digest(filepath.Join(dest, "state.wal")) != before || digest(filepath.Join(dest, "state.wal.gx")) != beforeGx {
		t.Fatal("changed existing state")
	}
	if err := exportManagedRatePair(managed, dest); err == nil {
		t.Fatal("overwrote previously published pair")
	}
}

func TestPreWLANExportWithStoppedServiceConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	wal, dest := filepath.Join(dir, "source.wal"), filepath.Join(dir, "previous.wal")
	raw, err := os.ReadFile("../../configs/gateway-lab/pgw-c.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err = yaml.Unmarshal(raw, &settings); err != nil {
		t.Fatal(err)
	}
	settings["state_file"] = wal
	raw, err = yaml.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(dir, "gateway.yaml")
	if err = os.WriteFile(conf, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadPGWC(conf)
	if err != nil {
		t.Fatal(err)
	}
	id, err := pgwcStateIdentity(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w, _, err := session.OpenWAL(wal, 1<<20, id, 4)
	if err != nil {
		t.Fatal(err)
	}
	if err = w.Start(); err != nil {
		t.Fatal(err)
	}
	if _, err := exportPreWLAN(conf, dest); err == nil {
		t.Fatal("exported a running owner's journal")
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	n, err := exportPreWLAN(conf, dest)
	if err != nil || n != 0 {
		t.Fatalf("drained export returned %d, %v", n, err)
	}
	if _, err = exportPreWLAN(conf, dest); err == nil {
		t.Fatal("replaced existing destination")
	}
}
