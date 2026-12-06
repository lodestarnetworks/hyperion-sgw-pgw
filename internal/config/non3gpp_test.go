package config

import (
	"bytes"
	"strings"
	"testing"
)

func TestPGWCAllowedEPDG(t *testing.T) {
	raw := mustRead(t, "../../configs/gateway-lab/pgw-c.yaml")
	base, err := LoadPGWC(writeConfig(t, "base.yaml", raw))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadPGWC(writeConfig(t, "epdg.yaml", "allowed_epdg: [10.200.20.5, 10.200.20.6]\n"+raw))
	if err != nil || len(cfg.AllowedEPDG) != 2 {
		t.Fatalf("ePDG peers %v, %v", cfg.AllowedEPDG, err)
	}
	// Enabling S2b must not change the state identity: the journal of a
	// running PGW-C stays valid (no fresh start, unlike F7's PCO fields).
	before, _ := PGWCStateIdentity(base)
	after, _ := PGWCStateIdentity(cfg)
	if !bytes.Equal(before, after) {
		t.Fatal("allowed_epdg changed the PGW-C state identity")
	}
	for name, line := range map[string]string{
		"ePDG is also the SGW":   "allowed_epdg: [10.200.20.1]",
		"ePDG listed twice":      "allowed_epdg: [10.200.20.5, 10.200.20.5]",
		"public ePDG address":    "allowed_epdg: [192.0.2.5]",
		"ePDG outside S5 family": "allowed_epdg: [fd00::5]",
		"not an address":         "allowed_epdg: [epdg.example]",
	} {
		if _, err := LoadPGWC(writeConfig(t, strings.ReplaceAll(name, " ", "-")+".yaml", line+"\n"+raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPGWUAllowedEPDGU(t *testing.T) {
	raw := mustRead(t, "../../configs/gateway-lab/pgw-u.yaml")
	cfg, err := LoadPGWU(writeConfig(t, "epdgu.yaml", "allowed_epdgu: [10.200.21.5]\n"+raw))
	if err != nil {
		t.Fatal(err)
	}
	peers, err := cfg.AccessPeers()
	if err != nil || len(peers) != len(cfg.AllowedSGWU)+1 || peers[len(peers)-1].String() != "10.200.21.5" {
		t.Fatalf("access peers %v, %v", peers, err)
	}
	for name, line := range map[string]string{
		"ePDG is also an SGW-U": "allowed_epdgu: [" + cfg.AllowedSGWU[0] + "]",
		"public ePDG address":   "allowed_epdgu: [192.0.2.5]",
		"not an address":        "allowed_epdgu: [epdg.example]",
	} {
		if _, err := LoadPGWU(writeConfig(t, strings.ReplaceAll(name, " ", "-")+".yaml", line+"\n"+raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTWANPeers(t *testing.T) {
	pgwc := mustRead(t, "../../configs/gateway-lab/pgw-c.yaml")
	cfg, err := LoadPGWC(writeConfig(t, "twan.yaml", "allowed_twan: [10.200.20.7]\nallowed_epdg: [10.200.20.5]\n"+pgwc))
	if err != nil || len(cfg.AllowedTWAN) != 1 {
		t.Fatalf("TWAN peers %v, %v", cfg.AllowedTWAN, err)
	}
	if _, err := LoadPGWC(writeConfig(t, "twan-epdg.yaml", "allowed_twan: [10.200.20.5]\nallowed_epdg: [10.200.20.5]\n"+pgwc)); err == nil {
		t.Fatal("one address as both ePDG and TWAN")
	}
	pgwu := mustRead(t, "../../configs/gateway-lab/pgw-u.yaml")
	u, err := LoadPGWU(writeConfig(t, "twanu.yaml", "allowed_twanu: [10.200.21.7]\n"+pgwu))
	if err != nil {
		t.Fatal(err)
	}
	if peers, err := u.AccessPeers(); err != nil || peers[len(peers)-1].String() != "10.200.21.7" {
		t.Fatalf("access peers %v, %v", peers, err)
	}
}
