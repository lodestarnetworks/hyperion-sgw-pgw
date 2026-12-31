package main

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func installedSettings(t *testing.T, m machine, change func(*options)) settings {
	t.Helper()
	o := options{apn: "internet", nat: true, dns: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}}
	if change != nil {
		change(&o)
	}
	p, _, err := newPlan(m, o)
	if err != nil {
		t.Fatal(err)
	}
	return writeAndLoad(t, p)
}

func TestCardHasEverythingAPersonEnters(t *testing.T) {
	home := testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24 dynamic"))
	cloud := testMachine(t, "10.128.0.5", nil, link("ens4", ethernet, 1460, "10.128.0.5/32"))
	public := testMachine(t, "203.0.113.7", nil, link("eth0", ethernet, 1500, "203.0.113.7/24"))
	for _, tc := range []struct {
		name       string
		s          settings
		now        machine
		want, lack []string
	}{
		{"home network", installedSettings(t, home, func(o *options) {
			o.mmes = []netip.Addr{netip.MustParseAddr("192.168.1.20")}
			o.enodebs = []string{"10.9.0.0/24"}
		}), home, []string{
			"192.168.1.10, UDP port 2123", `10.77.0.40, for APN "internet"`, "10.77.0.2, if the MME runs on this machine", "192.168.1.20\n",
			"192.168.1.10, UDP port 2152", "192.168.1.0/24\n", "10.9.0.0/24\n", "SCTP port 36412", "10.78.0.0/16", "1.1.1.1, 8.8.8.8",
			"1000 Mbit/s down", "USER@192.168.1.10", "secret", "assigned by DHCP",
			"MME address            192.168.1.10, if the MME runs on this machine", "eNodeB software uses 10.77.0.4", "192.168.1.10 for S1 signalling",
			"lodestarnetworks/hyperion-mme", "lodestarnetworks/hyperion-hss",
		}, []string{"10.77.0.3", "10.77.0.4\n", "no longer has"}},
		{"after an address change", installedSettings(t, home, nil), testMachine(t, "192.168.1.77", nil, link("eth0", ethernet, 1500, "192.168.1.77/24")),
			[]string{"no longer has the address 192.168.1.10"}, []string{"assigned by DHCP"}},
		{"cloud server", installedSettings(t, cloud, nil), cloud,
			[]string{"10.128.0.5, UDP port 2152", "Allowed eNodeBs        none yet\n"}, nil},
		{"public server", installedSettings(t, public, func(o *options) { o.nat = false }), public,
			[]string{"10.77.0.30, UDP port 2123", "Only software on this machine", "needs a route for", "USER@203.0.113.7"},
			[]string{"203.0.113.7, ", "allow-enodeb", "no longer has"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out strings.Builder
			card(&out, tc.s, tc.now, "secret")
			for _, want := range tc.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("lacks %q", want)
				}
			}
			for _, lack := range tc.lack {
				if strings.Contains(out.String(), lack) {
					t.Errorf("has %q", lack)
				}
			}
			for line := range strings.Lines(out.String()) {
				if len(line) > 81 {
					t.Errorf("wider than 80 columns: %q", line)
				}
			}
			if t.Failed() {
				t.Log(out.String())
			}
		})
	}
}

func TestPasteSettingsAreValid(t *testing.T) {
	s := installedSettings(t, testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24")), nil)
	type server []struct{ Address string }
	var open5gs struct {
		MME struct {
			S1AP struct{ Server server }
			GTPC struct {
				Server server
				Client struct{ SGWC, SMF server }
			}
		}
	}
	if err := yaml.Unmarshal([]byte(open5gsSettings(s)), &open5gs); err != nil {
		t.Fatal(err)
	}
	g := open5gs.MME.GTPC
	if open5gs.MME.S1AP.Server[0].Address != "192.168.1.10" || g.Server[0].Address != "10.77.0.2" || g.Client.SGWC[0].Address != "192.168.1.10" || g.Client.SMF[0].Address != "10.77.0.40" {
		t.Errorf("Open5GS settings %+v", open5gs)
	}
	var vectorcore struct {
		S11 struct {
			Address string `yaml:"bind_address"`
		}
		Selection struct {
			DNS struct{ Enabled *bool }
			SGW struct {
				Address string `yaml:"sgw_address"`
			}
			PGW struct {
				Address string `yaml:"pgw_address"`
			}
		} `yaml:"gateway_selection"`
	}
	if err := yaml.Unmarshal([]byte(vectorcoreSettings(s)), &vectorcore); err != nil {
		t.Fatal(err)
	}
	v := vectorcore.Selection
	if vectorcore.S11.Address != "10.77.0.2" || v.DNS.Enabled == nil || *v.DNS.Enabled || v.SGW.Address != "192.168.1.10:2123" || v.PGW.Address != "10.77.0.40:2123" {
		t.Errorf("VectorCore settings %+v", vectorcore)
	}
	text := hyperionSettings(s)
	var hyperion struct {
		Network struct {
			S1  []string `json:"s1_addresses"`
			S11 string   `json:"s11_address"`
		}
		Gateways struct {
			SGW, PGW []struct {
				Address string
				APNs    []string
			}
		}
	}
	if err := json.Unmarshal([]byte(text[strings.Index(text, "\n{"):]), &hyperion); err != nil {
		t.Fatal(err)
	}
	// An APN here would have to change with the one of the gateway.
	if hyperion.Network.S1[0] != "192.168.1.10" || hyperion.Network.S11 != "10.77.0.2" || hyperion.Gateways.SGW[0].Address != "192.168.1.10" ||
		hyperion.Gateways.PGW[0].Address != "10.77.0.40" || len(hyperion.Gateways.PGW[0].APNs) != 0 {
		t.Errorf("Hyperion MME settings %+v", hyperion)
	}
}
