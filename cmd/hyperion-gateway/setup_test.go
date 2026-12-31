package main

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

// link is one interface in the format of "ip -4 -j addr show".
func link(name, flags string, mtu int, addresses ...string) string {
	var info []string
	for _, address := range addresses {
		raw, dynamic := strings.CutSuffix(address, " dynamic")
		prefix := netip.MustParsePrefix(raw)
		info = append(info, fmt.Sprintf(`{"family":"inet","local":%q,"prefixlen":%d,"dynamic":%t}`, prefix.Addr(), prefix.Bits(), dynamic))
	}
	return fmt.Sprintf(`{"ifname":%q,"flags":["%s"],"mtu":%d,"addr_info":[%s]}`, name, strings.ReplaceAll(flags, ",", `","`), mtu, strings.Join(info, ","))
}

const (
	ethernet = "BROADCAST,MULTICAST,UP,LOWER_UP"
	vpn      = "POINTOPOINT,NOARP,UP,LOWER_UP"
)

var loopback = link("lo", "LOOPBACK,UP,LOWER_UP", 65536, "127.0.0.1/8")

func testMachine(t *testing.T, outbound string, routes []string, links ...string) machine {
	t.Helper()
	table := []string{`{"dst":"default","gateway":"192.168.1.1","dev":"eth0"}`, `{"type":"local","dst":"10.77.0.2","dev":"lo"}`,
		`{"type":"blackhole","dst":"10.78.0.0/16"}`, `{"dst":"10.78.0.0/16","dev":"hyperion0"}`}
	for _, route := range routes {
		table = append(table, fmt.Sprintf(`{"dst":%q,"dev":"x"}`, route))
	}
	var source string
	if outbound != "" {
		source = fmt.Sprintf(`[{"dst":"1.1.1.1","prefsrc":%q}]`, outbound)
	}
	m, err := parseMachine([]byte("["+strings.Join(append(links, loopback), ",")+"]"), []byte("["+strings.Join(table, ",")+"]"), []byte(source))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPlanForDifferentMachines(t *testing.T) {
	defaults := options{apn: "internet", nat: true, dns: []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("8.8.8.8")}}
	home := func(t *testing.T) machine {
		return testMachine(t, "192.168.1.10", []string{"192.168.1.0/24"}, link("eth0", ethernet, 1500, "192.168.1.10/24 dynamic"))
	}
	for _, tc := range []struct {
		name     string
		machine  func(*testing.T) machine
		change   func(*options)
		s1u      string // empty: only this machine
		s11      string // empty: the same
		enodebs  []string
		mmes     []string
		pool     string
		internal string
		mtu      int
		note     string
	}{
		{name: "home network", machine: home,
			s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}},
		{name: "public server", machine: func(t *testing.T) machine {
			return testMachine(t, "203.0.113.7", []string{"203.0.113.0/24"}, link("eth0", ethernet, 1500, "203.0.113.7/24"))
		}, note: "no private network address"},
		{name: "public server with a VPN", machine: func(t *testing.T) machine {
			return testMachine(t, "203.0.113.7", []string{"203.0.113.0/24", "10.9.0.0/24"},
				link("eth0", ethernet, 1500, "203.0.113.7/24"), link("wg0", vpn, 1420, "10.9.0.1/24"))
		}, s1u: "10.9.0.1", enodebs: []string{"10.9.0.0/24"}, mtu: 1376},
		{name: "cloud server with a /32 address", machine: func(t *testing.T) machine {
			return testMachine(t, "10.128.0.5", []string{"10.128.0.1"}, link("ens4", ethernet, 1460, "10.128.0.5/32"))
		}, s1u: "10.128.0.5"},
		{name: "laptop behind a full VPN", machine: func(t *testing.T) machine {
			return testMachine(t, "10.8.0.2", []string{"0.0.0.0/1", "128.0.0.0/1", "10.8.0.0/24", "192.168.1.0/24"},
				link("tun0", vpn, 1500, "10.8.0.2/24"), link("wlan0", ethernet, 1500, "192.168.1.30/24"))
		}, s1u: "192.168.1.30", enodebs: []string{"192.168.1.0/24"}, note: "10.8.0.2 (tun0)"},
		{name: "a second port for the radio", machine: func(t *testing.T) machine {
			return testMachine(t, "192.168.1.10", nil, link("eth1", ethernet, 1500, "10.31.0.1/24"), link("eth0", ethernet, 1500, "192.168.1.10/24"))
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}, note: "10.31.0.1 (eth1). If your eNodeB connects there, run the installer again with --reset --address 10.31.0.1"},
		{name: "Docker, Open5GS and an unused port", machine: func(t *testing.T) machine {
			return testMachine(t, "", []string{"172.17.0.0/16", "10.45.0.0/16"},
				link("docker0", ethernet, 1500, "172.17.0.1/16"), link("ogstun", vpn, 1400, "10.45.0.1/16"),
				link("eth1", "BROADCAST,MULTICAST", 1500, "192.168.9.1/24"), link("eth0", ethernet, 1500, "172.20.5.4/20"))
		}, s1u: "172.20.5.4", enodebs: []string{"172.20.0.0/20"}},
		{name: "a router with its own bridge beside one of Docker", machine: func(t *testing.T) machine {
			return testMachine(t, "203.0.113.7", []string{"203.0.113.0/24"}, link("eth0", ethernet, 1500, "203.0.113.7/24"),
				link("br-0123456789ab", ethernet, 1500, "172.18.0.1/16"), link("br-lan", ethernet, 1500, "192.168.1.1/24"))
		}, s1u: "192.168.1.1", enodebs: []string{"192.168.1.0/24"}},
		{name: "the usual ranges are taken", machine: func(t *testing.T) machine {
			return testMachine(t, "10.77.0.9", []string{"10.77.0.0/24"}, link("eth0", ethernet, 1500, "10.77.0.9/24"))
		}, s1u: "10.77.0.9", enodebs: []string{"10.77.0.0/24"}, pool: "10.178.0.0/16", internal: "10.177.0"},
		{name: "one network over all of 10.x", machine: func(t *testing.T) machine {
			return testMachine(t, "10.3.4.5", []string{"10.0.0.0/8"}, link("eth0", ethernet, 1500, "10.3.4.5/8"))
		}, s1u: "10.3.4.5", enodebs: []string{"10.3.0.0/16"}},
		{name: "an MME behind a VPN and eNodeBs on the local network", machine: func(t *testing.T) machine {
			return testMachine(t, "192.168.1.10", []string{"192.168.1.0/24", "10.8.0.0/24"}, link("eth0", ethernet, 1500, "192.168.1.10/24"), link("wg0", vpn, 1420, "10.8.0.2/24"))
		}, change: func(o *options) {
			o.s11, o.mmes = netip.MustParseAddr("10.8.0.2"), []netip.Addr{netip.MustParseAddr("10.8.0.1")}
		}, s1u: "192.168.1.10", s11: "10.8.0.2", enodebs: []string{"192.168.1.0/24"}, mmes: []string{"10.8.0.1"}, mtu: 1400},
		{name: "a machine in one of our ranges on a wide network", machine: func(t *testing.T) machine {
			return testMachine(t, "10.77.5.10", []string{"10.0.0.0/8"}, link("eth0", ethernet, 1500, "10.77.5.10/8"))
		}, s1u: "10.77.5.10", enodebs: []string{"10.77.0.0/16"}, pool: "10.178.0.0/16", internal: "10.177.0"},
		{name: "a person's own choices", machine: home, change: func(o *options) {
			o.apn, o.nat = "IoT.example", false
			o.pool = netip.MustParsePrefix("10.50.0.0/24")
			o.mmes = []netip.Addr{netip.MustParseAddr("192.168.1.20")}
			o.enodebs = []string{"10.9.0.0/24"}
			o.dns = o.dns[:1]
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24", "10.9.0.0/24"}, mmes: []string{"192.168.1.20"}, pool: "10.50.0.0/24"},
		{name: "peers inside the usual ranges", machine: home, change: func(o *options) {
			o.mmes = []netip.Addr{netip.MustParseAddr("10.78.3.4")}
			o.enodebs = []string{"10.177.0.0/24"}
			o.dns = []netip.Addr{netip.MustParseAddr("10.208.0.53")}
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24", "10.177.0.0/24"}, mmes: []string{"10.78.3.4"}, pool: "10.238.0.0/16", internal: "10.237.0"},
		{name: "the gateway's own addresses as peers", machine: home, change: func(o *options) {
			o.mmes = []netip.Addr{netip.MustParseAddr("10.77.0.2")}
			o.enodebs = []string{"10.77.0.4"}
			o.dns = []netip.Addr{netip.MustParseAddr("10.78.0.1")}
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}, pool: "10.78.0.0/16"},
		{name: "others at such addresses", machine: home, change: func(o *options) {
			o.mmes = []netip.Addr{netip.MustParseAddr("10.78.0.1")}
			o.enodebs = []string{"10.177.0.2"}
			o.dns = []netip.Addr{netip.MustParseAddr("10.77.0.4")}
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24", "10.177.0.2"}, mmes: []string{"10.78.0.1"}, pool: "10.208.0.0/16", internal: "10.207.0"},
		{name: "a loopback address for the MME", machine: home, change: func(o *options) {
			o.mmes, _ = privateAddresses("--mme", "127.0.0.2")
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}, note: "An MME here uses 10.77.0.2 for S11"},
		{name: "an MME option that names this machine", machine: home, change: func(o *options) {
			o.mmes = []netip.Addr{netip.MustParseAddr("192.168.1.10")}
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}, note: "An MME here uses 10.77.0.2 for S11"},
		{name: "an eNodeB option that names this machine", machine: home, change: func(o *options) {
			o.enodebs = []string{"192.168.1.10"}
		}, s1u: "192.168.1.10", enodebs: []string{"192.168.1.0/24"}, note: "An eNodeB here uses 10.77.0.4 for S1-U"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := defaults
			if tc.change != nil {
				tc.change(&o)
			}
			p, notes, err := newPlan(tc.machine(t), o)
			if err != nil {
				t.Fatal(err)
			}
			s := writeAndLoad(t, p)
			internal := tc.internal
			if internal == "" {
				internal = "10.77.0"
			}
			wantS11, wantS1U := cmp.Or(tc.s11, tc.s1u, internal+".30"), cmp.Or(tc.s1u, internal+".31")
			if s.sgwc.S11Advertise != wantS11 || host(s.sgwu.AccessGTPUListen) != wantS1U || s.sgwc.SGWUAccessIP != wantS1U {
				t.Errorf("S11 %s, S1-U %s and %s, want %s and %s", s.sgwc.S11Advertise, s.sgwu.AccessGTPUListen, s.sgwc.SGWUAccessIP, wantS11, wantS1U)
			}
			if want := append([]string{internal + ".3", internal + ".4"}, tc.enodebs...); !slices.Equal(s.sgwu.AllowedAccessPeers, want) {
				t.Errorf("eNodeBs %v, want %v", s.sgwu.AllowedAccessPeers, want)
			}
			if want := append([]string{internal + ".2", internal + ".3"}, tc.mmes...); !slices.Equal(s.sgwc.AllowedMME, want) {
				t.Errorf("MMEs %v, want %v", s.sgwc.AllowedMME, want)
			}
			if tc.pool != "" && s.pgwc.UEPoolPrefix != tc.pool || s.pgwc.UEPoolPrefix != s.pgwu.UEPoolPrefix || s.pgwc.UEGateway != s.pgwu.UEGateway || s.pgwc.APN != s.pgwu.APN {
				t.Errorf("pool %s and %s, want %s", s.pgwc.UEPoolPrefix, s.pgwu.UEPoolPrefix, tc.pool)
			}
			if tc.mtu != 0 && int(s.pgwc.IPv4LinkMTU) != tc.mtu {
				t.Errorf("MTU %d, want %d", s.pgwc.IPv4LinkMTU, tc.mtu)
			}
			if s.host.NAT != o.nat || len(s.host.InternalAddresses) != 9 || s.host.LocalMME.String() != internal+".2" || s.host.LocalENodeB.String() != internal+".4" {
				t.Errorf("host settings %+v", s.host)
			}
			if all := strings.Join(notes, "\n"); tc.note == "" && all != "" || !strings.Contains(all, tc.note) {
				t.Errorf("notes %q, want %q", all, tc.note)
			}
		})
	}
}

func TestPlanRefusesAddressesThatCannotWork(t *testing.T) {
	m := testMachine(t, "203.0.113.7", []string{"203.0.113.0/24"}, link("eth0", ethernet, 1500, "203.0.113.7/24"), link("tailscale0", vpn, 1280, "100.101.102.103/32"))
	for address, want := range map[string]string{"192.168.1.10": "not an address of this machine", "203.0.113.7": "not a private address", "100.101.102.103": "for example WireGuard"} {
		_, _, err := newPlan(m, options{address: netip.MustParseAddr(address)})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--address %s: %v, want %q", address, err, want)
		}
		if _, _, err := newPlan(m, options{s11: netip.MustParseAddr(address)}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--s11-address %s: %v, want %q", address, err, want)
		}
	}
	home := testMachine(t, "10.3.4.5", []string{"10.3.4.0/24", "10.0.0.0/8"}, link("eth0", ethernet, 1500, "10.3.4.5/24"))
	for _, o := range []options{{pool: netip.MustParsePrefix("10.3.0.0/16")}, {internal: netip.MustParsePrefix("10.3.4.0/24")},
		{internal: netip.MustParsePrefix("10.50.1.0/24"), pool: netip.MustParsePrefix("10.50.0.0/16")}} {
		if _, _, err := newPlan(home, o); err == nil || !strings.Contains(err.Error(), "overlap") {
			t.Errorf("--internal %s --ue-pool %s: %v", o.internal, o.pool, err)
		}
	}
	// The router is in a wide network that may be ignored, but it is needed.
	wide, err := parseMachine([]byte("["+link("eth0", ethernet, 1500, "10.3.4.5/8")+"]"), []byte(`[{"dst":"default","gateway":"10.0.0.1","dev":"eth0"},{"dst":"10.0.0.0/8","dev":"eth0"}]`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := newPlan(wide, options{pool: netip.MustParsePrefix("10.0.0.0/24")}); err == nil || !strings.Contains(err.Error(), "overlap") {
		t.Errorf("a pool with the router in it: %v", err)
	}
	for _, o := range []options{{pool: netip.MustParsePrefix("10.50.0.0/16")}, {pool: netip.MustParsePrefix("10.50.0.0/16"), dns: []netip.Addr{netip.MustParseAddr("10.50.0.1")}}} {
		if _, _, err := newPlan(home, o); err != nil {
			t.Errorf("a free pool beside a wide route, DNS %v: %v", o.dns, err)
		}
	}
	if _, _, err := newPlan(home, options{pool: netip.MustParsePrefix("10.50.0.0/16"), dns: []netip.Addr{netip.MustParseAddr("10.50.0.2")}}); err == nil {
		t.Error("a DNS server that would get lost among the phones")
	}
	var everything []string
	for _, r := range ranges {
		everything = append(everything, r.internal)
	}
	m = testMachine(t, "192.168.1.10", everything, link("eth0", ethernet, 1500, "192.168.1.10/24"))
	if _, _, err := newPlan(m, options{}); err == nil || !strings.Contains(err.Error(), "--internal") {
		t.Errorf("no free range: %v", err)
	}
}

// writeAndLoad writes the plan as setup does and reads it back with the
// gateway's own loaders.
func writeAndLoad(t *testing.T, p plan) settings {
	t.Helper()
	where := testPaths(t)
	p.SaltFile, p.StateDir = where.salt(), where.state
	p.Ports = ports{8080, 8081, 8180, 8181, 6060, 6061, 8090}
	if _, err := where.install(p, false); err != nil {
		t.Fatal(err)
	}
	s, err := where.load()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func testPaths(t *testing.T) paths {
	t.Helper()
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	where := paths{config: filepath.Join(dir, "config"), secrets: filepath.Join(dir, "secrets"), state: filepath.Join(dir, "state"), programs: filepath.Join(dir, "programs"), account: account.Username}
	for _, path := range []string{where.config, where.secrets, where.state, where.programs} {
		if err := os.Mkdir(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return where
}

func TestInstallChangesNothingUntilTheSettingsAreValid(t *testing.T) {
	m := testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24"))
	where := testPaths(t)
	plan := func(apn string) plan {
		p, _, err := newPlan(m, options{apn: apn, dns: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
		if err != nil {
			t.Fatal(err)
		}
		p.SaltFile, p.StateDir, p.Ports = where.salt(), where.state, ports{8080, 8081, 8180, 8181, 6060, 6061, 8090}
		return p
	}
	const salt = "an-existing-salt-of-this-network"
	if err := os.WriteFile(where.salt(), []byte(salt), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := where.install(plan("not an apn"), false); err == nil {
		t.Fatal("wrote a configuration that the gateway rejects")
	}
	if left, _ := os.ReadDir(where.config); len(left) != 0 {
		t.Fatalf("a rejected configuration left %v", left)
	}
	if backup, err := where.install(plan("first"), false); err != nil || backup != "" {
		t.Fatalf("backup %q, %v", backup, err)
	}
	if err := errors.Join(os.Mkdir(filepath.Join(where.state, "sgw-c"), 0o700), os.WriteFile(filepath.Join(where.state, "sgw-c/state.wal"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	if _, err := where.install(plan("not an apn"), true); err == nil {
		t.Fatal("replaced the settings with ones that the gateway rejects")
	}
	if s, err := where.load(); err != nil || s.pgwc.APN != "first" {
		t.Fatalf("a rejected replacement left APN %q, %v", s.pgwc.APN, err)
	}
	if _, err := os.Stat(filepath.Join(where.state, "sgw-c/state.wal")); err != nil {
		t.Fatalf("a rejected replacement removed the sessions: %v", err)
	}
	backup, err := where.install(plan("second"), true)
	if err != nil {
		t.Fatal(err)
	}
	s, err := where.load()
	if err != nil || s.pgwc.APN != "second" || s.pgwu.APN != "second" || s.sgwc.SubscriberSalt != salt || s.pgwc.SubscriberSalt != salt {
		t.Fatalf("APN %q, salt %q, %v", s.pgwc.APN, s.sgwc.SubscriberSalt, err)
	}
	old, err := os.ReadFile(filepath.Join(backup, "config/pgw-c.yaml"))
	if err != nil || !strings.Contains(string(old), "apn: first\n") {
		t.Fatalf("the backup lacks the old settings: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(where.secrets, ".setup-*")); len(left) != 0 {
		t.Fatalf("staging directories left behind: %v", left)
	}
}

func TestOptionsOnlyTakeUsableAddresses(t *testing.T) {
	for raw, want := range map[string]string{
		"10.9.0.7": "10.9.0.7", "192.168.5.20/24": "192.168.5.0/24", "10.9.0.7,172.20.0.0/16": "10.9.0.7 172.20.0.0/16",
		"8.8.8.8": "", "10.0.0.0/8": "", "192.168.0.0/15": "", "fd00::1": "", "enb.local": "",
	} {
		got, err := enodebEntries("--enodeb", split(raw))
		if (err == nil) != (want != "") || strings.Join(got, " ") != want {
			t.Errorf("%s: %q, %v, want %q", raw, got, err, want)
		}
	}
	for raw, ok := range map[string]bool{"10.50.0.0/24": true, "10.50.0.0/8": false, "10.50.0.1/24": false, "192.168.0.0/24": false, "10.50.0.0/30": false} {
		if _, err := privateRange("--ue-pool", raw, 8, 28); (err == nil) != ok {
			t.Errorf("--ue-pool %s: %v", raw, err)
		}
	}
}

func TestPeersInsideTheGatewaysOwnRangesAreRefused(t *testing.T) {
	s := installedSettings(t, testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24")), nil)
	for peer, ok := range map[string]bool{"192.168.7.0/24": true, "10.79.0.1/32": true, "10.78.3.4/32": false, "10.78.0.0/16": false, "10.77.0.40/32": false, "10.77.0.0/16": false} {
		if err := s.outsideOwnRanges(netip.MustParsePrefix(peer)); (err == nil) != ok {
			t.Errorf("%s: %v", peer, err)
		}
	}
}

// The web console saves one role at a time, and root acts on what it saves.
func TestMistakesFromTheConsoleAreFound(t *testing.T) {
	m := testMachine(t, "10.3.0.10", []string{"10.3.0.0/24", "10.4.0.0/16"}, link("eth0", ethernet, 1500, "10.3.0.10/24"), link("hyperion0", vpn, 1400, "10.78.0.1/16"))
	// A wide route, and a small network that came into the phones' range later.
	m.routes = append(m.routes, netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.78.9.0/24"))
	s := installedSettings(t, testMachine(t, "10.3.0.10", nil, link("eth0", ethernet, 1500, "10.3.0.10/24")), func(o *options) { o.apn = "IoT.example" })
	if err := s.check(m); err == nil {
		t.Error("accepted a new pool with another network inside")
	}
	s.lastPool = s.pgwu.UEPoolPrefix
	if err := s.check(m); err != nil {
		t.Fatalf("a pool that was in use before: %v", err)
	}
	s.pgwu.APN = "IoT.Example" // the PGW-U keeps it as it was typed
	if err := s.check(m); err != nil {
		t.Errorf("an APN with capitals: %v", err)
	}
	pool := func(prefix string) func(*settings) {
		gateway := netip.MustParsePrefix(prefix).Addr().Next().String()
		return func(s *settings) {
			s.pgwc.UEPoolPrefix, s.pgwu.UEPoolPrefix, s.pgwc.UEGateway, s.pgwu.UEGateway = prefix, prefix, gateway, gateway
		}
	}
	for want, change := range map[string]func(*settings){
		"apn in pgw-u.yaml is internet":                          func(s *settings) { s.pgwu.APN = "internet" },
		"ue_pool_prefix in pgw-c.yaml is 10.90.0.0/16":           func(s *settings) { s.pgwc.UEPoolPrefix = "10.90.0.0/16" },
		"ue_gateway in pgw-c.yaml is 10.78.0.9":                  func(s *settings) { s.pgwc.UEGateway = "10.78.0.9" },
		"s5_gtpu_listen in pgw-u.yaml is 10.77.0.42":             func(s *settings) { s.pgwu.S5GTPUListen = "10.77.0.42:2152" },
		"access_gtpu_listen in sgw-u.yaml is 192.168.1.11":       func(s *settings) { s.sgwu.AccessGTPUListen = "192.168.1.11:2152" },
		"core_gtpu_listen in sgw-u.yaml is 10.77.0.34. Give ":    func(s *settings) { s.sgwu.CoreGTPUListen = "10.77.0.34:2152" },
		`tunnel_name in pgw-u.yaml is "eth0"`:                    func(s *settings) { s.pgwu.TunnelName = "eth0" },
		"s11_advertise in sgw-c.yaml is 10.3.0.10":               func(s *settings) { s.sgwc.S11Listen = "10.3.0.11:2123" },
		"pgw_control in sgw-c.yaml is 10.77.0.42:2123":           func(s *settings) { s.sgwc.PGWControl = "10.77.0.42:2123" },
		"allowed_core_peers in sgw-u.yaml lacks 10.77.0.41":      func(s *settings) { s.sgwu.AllowedCorePeers = []string{"10.77.0.40"} },
		"allowed_sgwu in pgw-u.yaml lacks 10.77.0.33":            func(s *settings) { s.pgwu.AllowedSGWU = []string{"10.77.0.31"} },
		`tunnel_name in pgw-u.yaml is "wg0"`:                     func(s *settings) { s.pgwu.TunnelName = "wg0" },
		"ue_pool_prefix in pgw-u.yaml is 10.3.0.0/24":            pool("10.3.0.0/24"),
		"s11_listen in sgw-c.yaml is 10.3.0.10:2124":             func(s *settings) { s.sgwc.S11Listen = "10.3.0.10:2124" },
		"s5_gtpu_listen in pgw-u.yaml is 10.77.0.41:2153":        func(s *settings) { s.pgwu.S5GTPUListen = "10.77.0.41:2153" },
		"management_listen in sgw-u.yaml is http://10.77.0.31:9": func(s *settings) { s.sgwu.ManagementListen = "10.77.0.31:9081" },
		"which holds internal addresses of this gateway":         pool("10.77.0.0/16"),
		"ue_pool_prefix in pgw-u.yaml is 10.3.0.0/16":            pool("10.3.0.0/16"), // has the machine's own network in it
		"ue_pool_prefix in pgw-u.yaml is 10.4.9.0/24":            pool("10.4.9.0/24"),
		"10.9.0.0/24 overlaps the phones' addresses": func(s *settings) {
			pool("10.9.0.0/16")(s)
			s.sgwu.AllowedAccessPeers = append(s.sgwu.AllowedAccessPeers, "10.9.0.0/24")
		},
	} {
		changed := s
		change(&changed)
		if err := changed.check(m); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

// A gateway must start again after a restart unless its tunnel would cut this
// machine off. Setup is stricter when it chooses a range.
func TestTunnelMayNotTakeThisMachinesConnections(t *testing.T) {
	pool, tunnel := netip.MustParsePrefix("10.78.0.0/16"), netip.MustParseAddr("10.78.0.1")
	for _, tc := range []struct {
		name   string
		routes string
		cutOff bool
	}{
		{"nothing near", `{"dst":"192.168.1.0/24","dev":"eth0"}`, false},
		{"the same network", `{"dst":"10.78.0.0/16","dev":"eth1"}`, true},
		{"a smaller network inside the pool", `{"dst":"10.78.9.0/24","dev":"docker1"}`, false},
		{"with its router", `{"dst":"10.78.9.0/24","dev":"eth1"},{"dst":"default","gateway":"10.78.9.1","dev":"eth1"}`, false},
		{"a router at the tunnel's address", `{"dst":"10.78.0.0/24","dev":"eth1"},{"dst":"default","gateway":"10.78.0.1","dev":"eth1"}`, true},
		{"a router in a wide network", `{"dst":"10.0.0.0/8","dev":"eth0"},{"dst":"default","gateway":"10.78.4.4","dev":"eth0"}`, true},
		{"a wide network alone", `{"dst":"10.0.0.0/8","dev":"eth0"},{"dst":"default","gateway":"10.1.0.1","dev":"eth0"}`, false},
		{"one address of a VPN", `{"type":"local","dst":"10.78.55.6","dev":"wg0"},{"dst":"default","dev":"wg0"}`, false},
	} {
		m, err := parseMachine([]byte("["+link("wg0", vpn, 1420, "10.78.55.6/32")+"]"), []byte("["+tc.routes+"]"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := m.cutOffBy(pool, tunnel); got != tc.cutOff {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	m := testMachine(t, "10.4.0.10", []string{"10.4.0.0/16"}, link("eth0", ethernet, 1500, "10.4.0.10/16"))
	if !m.cutOffBy(netip.MustParsePrefix("10.4.9.0/24"), netip.MustParseAddr("10.4.9.1")) {
		t.Error("a pool inside this machine's network")
	}
}

// Moving the files of a running role away would lose its phones.
func TestOnlyStoppedRolesForgetTheirSessions(t *testing.T) {
	for _, tc := range []struct {
		name, running, changed string
		gone                   []string
	}{
		{"everything runs", "sgw-c pgw-c pgw-u", "sgw-c pgw-c", nil},
		{"a reboot without a change", "", "", nil},
		{"a reboot after a change", "", "sgw-c", []string{"sgw-c", "pgw-c", "pgw-u"}},
		{"one role restarted", "sgw-c pgw-u", "pgw-c", []string{"pgw-c"}},
		{"beside a stopped PGW-U", "pgw-c", "sgw-c", []string{"sgw-c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			where := testPaths(t)
			script := func(name, body string) error {
				return os.WriteFile(filepath.Join(where.programs, name), []byte("#!/bin/sh\n"+body+"\n"), 0o700)
			}
			err := script("systemctl", `case " $RUNNING " in *" ${2#hyperion-gateway@} "*) exit 0 ;; esac; exit 3`)
			for _, role := range saving {
				err = errors.Join(err, os.Mkdir(filepath.Join(where.state, role), 0o700), script(role,
					fmt.Sprintf(`case " $CHANGED " in *" %s "*) echo "%v"; exit 1 ;; esac`, role, controlstate.ErrIdentityMismatch)))
			}
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", where.programs+":"+os.Getenv("PATH"))
			t.Setenv("RUNNING", tc.running)
			t.Setenv("CHANGED", tc.changed)
			if err := forgetOldSessions(where); err != nil {
				t.Fatal(err)
			}
			var gone []string
			for _, role := range saving {
				if _, err := os.Stat(filepath.Join(where.state, role)); errors.Is(err, fs.ErrNotExist) {
					gone = append(gone, role)
				}
			}
			if !slices.Equal(gone, tc.gone) {
				t.Errorf("set aside %v, want %v", gone, tc.gone)
			}
		})
	}
}

func TestRemovalOnlyTakesItsOwnForwardRules(t *testing.T) {
	const chain = `-P FORWARD DROP
-A FORWARD -i hyperion1 -j ACCEPT
-A FORWARD -o hyperion0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -i hyperion0 -d 192.168.0.0/16 -j DROP
-A FORWARD -i hyperion0 -o eth0 -j ACCEPT
-A FORWARD -i docker0 -j ACCEPT
`
	var got []string
	for _, match := range tunnelRule.FindAllStringSubmatch(chain, -1) {
		got = append(got, match[1])
	}
	if want := []string{"-i hyperion1 -j ACCEPT", "-o hyperion0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"}; !slices.Equal(got, want) {
		t.Errorf("rules %q, want %q", got, want)
	}
}

func TestHostSettingsNeedTheReservedAddresses(t *testing.T) {
	where := testPaths(t)
	const good = "internal_addresses: [10.77.0.2, 10.77.0.3, 10.77.0.4]\nlocal_mme: 10.77.0.2\ntest_address: 10.77.0.3\n"
	for content, ok := range map[string]bool{good + "local_enodeb: 10.77.0.4\n": true, good: false, good + "local_enodeb: 10.9.0.4\n": false, good + "nat: maybe\nlocal_enodeb: 10.77.0.4\n": false,
		strings.Replace(good, "[", "[192.168.1.10, ", 1) + "local_enodeb: 10.77.0.4\n": false} {
		if err := os.WriteFile(where.host(), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		// Removing the gateway needs the addresses in any case.
		if h, err := where.loadHost(); (err == nil) != ok || len(h.InternalAddresses) < 3 {
			t.Errorf("%q: %v, %v", content, h.InternalAddresses, err)
		}
	}
}

func TestPortConflictsSayHowToFreeThePort(t *testing.T) {
	const disable = "disable --now open5gs-sgwcd"
	for _, tc := range []struct{ owner, address, want, lack string }{
		{"hyperion-mme", "192.168.1.10", `"s11_address": "10.77.0.2"`, disable},
		{"open5gs-mmed", "192.168.1.10", "/etc/open5gs/mme.yaml", disable},
		{"open5gs-sgwud", "192.168.1.10", disable, "10.77.0.2"},
		{"python3", "192.168.1.10", "--address", disable},
		{"", anyLocal, "at every address", "--address"},
	} {
		addr := netip.AddrPortFrom(netip.MustParseAddr(tc.address), 2123)
		text := portConflict("S11", addr, tc.owner, netip.MustParseAddr("10.77.0.2")).Error()
		if !strings.Contains(text, tc.want) || !strings.Contains(text, tc.owner) || strings.Contains(text, tc.lack) {
			t.Errorf("%s: %s", tc.owner, text)
		}
	}
}

func TestPortOwnerIsTheOneInTheWay(t *testing.T) {
	const sockets = `UNCONN 0 0 127.0.0.4:2123 0.0.0.0:* users:(("open5gs-smfd",pid=11,fd=9))
UNCONN 0 0 192.168.1.10:2123 0.0.0.0:* users:(("open5gs-mmed",pid=12,fd=9))
`
	for address, want := range map[string]string{"192.168.1.10": "open5gs-mmed", "127.0.0.4": "open5gs-smfd", anyLocal: ""} {
		if got := ownerOf(sockets, netip.MustParseAddr(address)); got != want {
			t.Errorf("%s: %q, want %q", address, got, want)
		}
	}
	for _, everywhere := range []string{"0.0.0.0", "*", "[::]"} {
		if got := ownerOf(strings.Replace(sockets, "127.0.0.4", everywhere, 1), netip.MustParseAddr(anyLocal)); got != "open5gs-smfd" {
			t.Errorf("%s: %q", everywhere, got)
		}
	}
}

func TestSoftwareOnThisMachineIsRecognised(t *testing.T) {
	m := testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24"), link("dummy0", ethernet, 1500, "10.77.0.2/32"))
	for list, want := range map[string]string{"127.0.1.1": "127.0.1.1", "10.9.0.7,192.168.1.10": "192.168.1.10", "192.168.1.20 10.9.0.0/24 enb": "", "10.77.0.2": ""} {
		if here, found := firstLocal(m, split(list), netip.MustParseAddr("10.77.0.2")); found != (want != "") || found && here.String() != want {
			t.Errorf("%s: %v, %v", list, here, found)
		}
	}
}

func TestNewestErrorIsTheReason(t *testing.T) {
	const started, stopped = `{"level":"INFO","msg":"PGW-U started"}`, `{"level":"ERROR","msg":"PGW-U stopped","error":"open /dev/net/tun: permission denied"}`
	for want, log := range map[string][]string{
		"open /dev/net/tun: permission denied": {started, stopped, "hyperion-gateway: " + errNoTunnel.Error(), "Failed with result 'exit-code'."},
		"tunnel_name is wrong":                 {stopped, started, "hyperion-gateway: tunnel_name is wrong", "hyperion-gateway@pgw-u.service: Main process exited"},
		"config: two DNS servers":              {stopped, "config: two DNS servers", "hyperion-gateway@pgw-c.service: Control process exited"},
		"open config /x: permission denied":    {stopped, "open config /x: permission denied", "hyperion-gateway@pgw-c.service: Control process exited"},
		"":                                     {started, `{"level":"ERROR","error":"context canceled"}`},
	} {
		if got := newestError(strings.Join(log, "\n")); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
}

func TestRetireSessionsKeepsTheRestartCounter(t *testing.T) {
	where := testPaths(t)
	for name, content := range map[string]string{
		"sgw-c/state.wal": "sessions", "sgw-c/state.wal.recovery": "7\n", "pgw-c/state.wal": "sessions", "pgw-u/state.wal": "rules", "config.yaml": "",
	} {
		path := filepath.Join(where.state, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, []byte(content), 0o600)); err != nil {
			t.Fatal(err)
		}
	}
	backup, err := where.retireSessions(time.Date(2026, 12, 31, 6, 0, 0, 0, time.UTC), saving...)
	if err != nil {
		t.Fatal(err)
	}
	if counter, err := os.ReadFile(filepath.Join(where.state, "sgw-c/state.wal.recovery")); err != nil || string(counter) != "7\n" {
		t.Errorf("restart counter %q, %v", counter, err)
	}
	for _, gone := range []string{"sgw-c/state.wal", "pgw-c/state.wal", "pgw-u/state.wal"} {
		if _, err := os.Stat(filepath.Join(where.state, gone)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s is still in place: %v", gone, err)
		}
		if _, err := os.Stat(filepath.Join(backup, gone)); err != nil {
			t.Errorf("%s is not in the backup: %v", gone, err)
		}
	}
}

// Root runs this in a directory that the gateway's account owns.
func TestRetireSessionsDoesNotFollowLinks(t *testing.T) {
	where := testPaths(t)
	secret := filepath.Join(where.secrets, "secret")
	role := filepath.Join(where.state, "sgw-c")
	if err := errors.Join(os.WriteFile(secret, []byte("42\n"), 0o600), os.Mkdir(role, 0o700), os.Symlink(secret, filepath.Join(role, "state.wal.recovery"))); err != nil {
		t.Fatal(err)
	}
	if _, err := where.retireSessions(time.Now(), saving...); err == nil {
		t.Fatal("copied what a link points to")
	}
	if _, err := os.Stat(filepath.Join(role, "state.wal.recovery")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("wrote a counter: %v", err)
	}
}

func TestFirewall(t *testing.T) {
	s := settings{
		pgwu: config.PGWU{TunnelName: "hyperion0", UEPoolPrefix: "10.78.0.0/16"},
		pgwc: config.PGWC{DNSIPv4: []string{"1.1.1.1", "1.1.1.1"}, IPv4LinkMTU: 1400},
		host: hostSettings{NAT: true, InternalAddresses: []netip.Addr{netip.MustParseAddr("10.77.0.30")}},
	}
	rules, err := firewall(s, machine{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"delete table ip hyperion_gateway\n", `ip saddr 10.78.0.0/16 oifname != "hyperion0" masquerade`,
		"ip daddr { 1.1.1.1 } meta l4proto", "maxseg size set 1360", "\t\tdrop\n", "ip daddr { 10.77.0.30 } drop\n",
		"\t\tiifname != \"hyperion0\" accept\n", // or SSH to this machine stops
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("rules lack %q:\n%s", want, rules)
		}
	}
	s.host.NAT, s.host.PhonesReachHost = false, true
	rules, err = firewall(s, machine{})
	if err != nil || strings.Contains(rules, "masquerade") || strings.Contains(rules, "\t\tdrop\n") || !strings.Contains(rules, "ip daddr { 10.77.0.30 } drop\n") {
		t.Errorf("routed and open to phones, except for the status ports, but %v:\n%s", err, rules)
	}
	// The service account can edit this file, and root loads the rules.
	for _, name := range []string{"eth0", "hyperion0\" accept; }", "hyperion0\naccept", "hyperion-too-long"} {
		s.pgwu.TunnelName = name
		if _, err := firewall(s, machine{}); err == nil {
			t.Errorf("accepted the tunnel name %q", name)
		}
	}
	// Somebody may reach this machine at an address on a network card, even if the
	// loopback interface has it as well.
	s.pgwu.TunnelName = "hyperion0"
	s.host.InternalAddresses = append(s.host.InternalAddresses, netip.MustParseAddr("10.77.0.2"))
	m := testMachine(t, "10.77.0.2", nil, link("lo", "LOOPBACK,UP", 65536, "10.77.0.2/32"), link("eth0", ethernet, 1500, "10.77.0.2/24"))
	if rules, err := firewall(s, m); err != nil || !strings.Contains(rules, "ip daddr { 10.77.0.30 } drop\n") {
		t.Errorf("closed an address on a network card, %v:\n%s", err, rules)
	}
}

func TestTheLastPoolIsRemembered(t *testing.T) {
	where := testPaths(t)
	p, _, err := newPlan(testMachine(t, "192.168.1.10", nil, link("eth0", ethernet, 1500, "192.168.1.10/24")), options{apn: "internet", dns: []netip.Addr{netip.MustParseAddr("1.1.1.1")}})
	if err != nil {
		t.Fatal(err)
	}
	p.SaltFile, p.StateDir, p.Ports = where.salt(), where.state, ports{8080, 8081, 8180, 8181, 6060, 6061, 8090}
	if _, err := where.install(p, false); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"", "10.78.0.0/16", "10.90.0.0/16"} {
		if want != "" {
			err = where.recordPool(want)
		}
		if s, loadErr := where.load(); errors.Join(err, loadErr) != nil || s.lastPool != want {
			t.Errorf("last pool %q, want %q, %v", s.lastPool, want, errors.Join(err, loadErr))
		}
	}
}
