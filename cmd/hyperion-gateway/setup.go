package main

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

//go:embed templates
var templates embed.FS

var roles = []string{"sgw-u", "pgw-u", "sgw-c", "pgw-c"} // user planes first

// options are the choices a person can make on the installer's command line.
type options struct {
	address  netip.Addr
	s11      netip.Addr
	mmes     []netip.Addr
	enodebs  []string
	apn      string
	dns      []netip.Addr
	pool     netip.Prefix
	internal netip.Prefix
	nat      bool
}

// plan holds every value of the configuration templates.
type plan struct {
	S11, S1U netip.Addr
	MMEs     []netip.Addr
	ENodeBs  []string
	APN      string
	DNS      []netip.Addr
	Pool     netip.Prefix
	Gateway  netip.Addr
	MTU      int
	NAT      bool
	Internal []netip.Addr
	Ports    ports
	Recovery uint8
	SaltFile string
	StateDir string

	network netip.Prefix // of the internal addresses
}

// Last octets in the internal /24. They match the sample configurations.
const (
	hostMME     = 2
	hostTest    = 3
	hostENodeB  = 4
	hostSGWC    = 30
	hostSGWU    = 31
	hostSGWCS5  = 32
	hostSGWUS5  = 33
	hostPGWC    = 40
	hostPGWU    = 41
	encapsulate = 44 // bytes of IPv4, UDP and GTP-U with one extension header
)

func (p plan) at(host byte) netip.Addr { return at(p.network, host) }

func at(network netip.Prefix, host byte) netip.Addr {
	base := network.Addr().As4()
	base[3] = host
	return netip.AddrFrom4(base)
}

// ranges are tried in order until one is free on this machine's network.
var ranges = []struct{ internal, pool string }{
	{"10.77.0.0/24", "10.78.0.0/16"}, {"10.177.0.0/24", "10.178.0.0/16"},
	{"10.207.0.0/24", "10.208.0.0/16"}, {"10.237.0.0/24", "10.238.0.0/16"},
}

// newPlan turns a machine and a person's options into addresses for the four
// roles, with notes on anything the person should know.
func newPlan(m machine, o options) (plan, []string, error) {
	p := plan{APN: strings.ToLower(o.apn), DNS: o.dns, NAT: o.nat, MTU: 1400}
	var notes []string

	for _, chosen := range []netip.Addr{o.address, o.s11} {
		if !chosen.IsValid() {
			continue
		}
		if _, present := m.find(chosen); !present {
			return p, nil, fmt.Errorf("%s is not an address of this machine", chosen)
		}
		if !chosen.IsPrivate() {
			return p, nil, fmt.Errorf("%s is not a private address (10.x, 172.16-31.x or 192.168.x). S11 and S1-U have no encryption of their own, so this gateway serves them on private addresses only. Use a VPN with such addresses, for example WireGuard", chosen)
		}
	}
	radio, found := m.find(o.address)
	if usable := m.radioAddresses(); !found && len(usable) != 0 {
		radio, found = usable[0], true
		for _, other := range usable[1:] {
			if other.addr == o.s11 {
				continue
			}
			notes = append(notes, fmt.Sprintf("this machine also has the address %s (%s). If your eNodeB connects there, run the installer again with --reset --address %[1]s", other.addr, other.link))
		}
	}
	var lan []string
	if found && radio.subnet.Bits() < 31 {
		// The SGW-U takes subnets up to /16.
		lan = append(lan, netip.PrefixFrom(radio.addr, max(radio.subnet.Bits(), 16)).Masked().String())
	}

	var peers []peer
	for _, mme := range o.mmes {
		peers = append(peers, peer{"mme", netip.PrefixFrom(mme, 32)})
	}
	for _, enodeb := range slices.Concat(lan, o.enodebs) {
		peers = append(peers, peer{"enodeb", asPrefix(enodeb)})
	}
	for _, server := range o.dns {
		peers = append(peers, peer{"dns", netip.PrefixFrom(server, 32)})
	}
	var err error
	if p.network, p.Pool, err = freeRanges(m, o, peers); err != nil {
		return p, nil, err
	}
	p.Gateway = p.Pool.Addr().Next()
	for _, host := range []byte{hostMME, hostTest, hostENodeB, hostSGWC, hostSGWU, hostSGWCS5, hostSGWUS5, hostPGWC, hostPGWU} {
		p.Internal = append(p.Internal, p.at(host))
	}
	p.S11, p.S1U = p.at(hostSGWC), p.at(hostSGWU)
	p.MMEs = []netip.Addr{p.at(hostMME), p.at(hostTest)}
	p.ENodeBs = append([]string{p.at(hostTest).String(), p.at(hostENodeB).String()}, lan...)
	if len(p.DNS) == 1 {
		p.DNS = append(p.DNS, p.DNS[0])
	}
	if found {
		p.S11, p.S1U = radio.addr, radio.addr
		if radio.mtu != 0 {
			p.MTU = min(p.MTU, max(1280, radio.mtu-encapsulate))
		}
	}
	if o.s11.IsValid() {
		p.S11 = o.s11
	}
	if !found {
		notes = append(notes, "this machine has no private network address, so only software on this machine can use the gateway for now. To connect an eNodeB, join it and this machine to a VPN with private addresses, such as WireGuard, then run the installer again with --reset")
	}

	for _, mme := range o.mmes {
		if slices.Contains(p.MMEs, mme) {
			continue
		}
		if m.local(mme) {
			notes = append(notes, usesOwn(mme, "MME", p.at(hostMME), "S11").Error())
		} else {
			p.MMEs = append(p.MMEs, mme)
		}
	}
	for _, enodeb := range o.enodebs {
		if slices.Contains(p.ENodeBs, enodeb) {
			continue
		}
		if entry := asPrefix(enodeb); entry.IsSingleIP() && m.local(entry.Addr()) {
			notes = append(notes, usesOwn(entry.Addr(), "eNodeB", p.at(hostENodeB), "S1-U").Error())
		} else {
			p.ENodeBs = append(p.ENodeBs, enodeb)
		}
	}
	return p, notes, nil
}

// usesOwn explains which address software on this machine has to use. The
// gateway itself has the protocol's port at the machine's other addresses.
func usesOwn(address netip.Addr, what string, own netip.Addr, use string) error {
	return fmt.Errorf("%s is this machine. An %s here uses %s for %s. Set that address in the %[2]s", address, what, own, use)
}

// peer is a machine or network that the gateway has to reach.
type peer struct {
	option  string
	address netip.Prefix
}

// freeRanges chooses ranges that hold none of the peers. A person may name the
// gateway's own address for an MME, an eNodeB or a DNS server on this machine.
func freeRanges(m machine, o options, peers []peer) (internal, pool netip.Prefix, err error) {
	free := func(r netip.Prefix, ignoreWide bool, own ...peer) bool {
		return !m.overlaps(r, ignoreWide) && !slices.ContainsFunc(peers, func(p peer) bool {
			return p.address.Overlaps(r) && !slices.Contains(own, p)
		})
	}
	freeInternal := func(r netip.Prefix, ignoreWide bool) bool {
		return free(r, ignoreWide, peer{"mme", netip.PrefixFrom(at(r, hostMME), 32)}, peer{"enodeb", netip.PrefixFrom(at(r, hostENodeB), 32)})
	}
	freePool := func(r netip.Prefix, ignoreWide bool) bool {
		return free(r, ignoreWide, peer{"dns", netip.PrefixFrom(r.Addr().Next(), 32)})
	}
	const taken = "%s: %s overlaps a network that this machine uses, or an address in another option"
	if o.internal.IsValid() && !freeInternal(o.internal, true) {
		return internal, pool, fmt.Errorf(taken, "--internal", o.internal)
	}
	if o.pool.IsValid() && !freePool(o.pool, true) {
		return internal, pool, fmt.Errorf(taken, "--ue-pool", o.pool)
	}
	if o.internal.IsValid() && o.pool.IsValid() && o.internal.Overlaps(o.pool) {
		return internal, pool, fmt.Errorf("--internal %s and --ue-pool %s overlap", o.internal, o.pool)
	}
	for _, ignoreWide := range []bool{false, true} {
		for _, r := range ranges {
			internal, pool = netip.MustParsePrefix(r.internal), netip.MustParsePrefix(r.pool)
			if o.internal.IsValid() {
				internal = o.internal
			}
			if o.pool.IsValid() {
				pool = o.pool
			}
			if internal.Overlaps(pool) {
				continue
			}
			if (o.internal.IsValid() || freeInternal(internal, ignoreWide)) && (o.pool.IsValid() || freePool(pool, ignoreWide)) {
				return internal, pool, nil
			}
		}
	}
	return internal, pool, errors.New("every address range this installer tries is in use on this network. Choose free ones in 10.0.0.0/8 with --internal (a /24) and --ue-pool")
}

// render fills in one of the embedded templates.
func (p plan) render(name string) ([]byte, error) {
	functions := template.FuncMap{
		"at": func(host int) netip.Addr { return p.at(byte(host)) },
		"join": func(values any) string {
			return strings.Trim(strings.ReplaceAll(fmt.Sprint(values), " ", ", "), "[]")
		},
		"yaml": func(value string) (string, error) {
			raw, err := yaml.Marshal(value)
			return strings.TrimSpace(string(raw)), err
		},
	}
	t, err := template.New(name).Funcs(functions).ParseFS(templates, "templates/"+name)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = t.Execute(&out, p)
	return out.Bytes(), err
}

func setup(paths paths, args []string) error {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	o := options{nat: true}
	address, s11 := flags.String("address", "", ""), flags.String("s11-address", "", "")
	mmes, enodebs := flags.String("mme", "", ""), flags.String("enodeb", "", "")
	apn, dns := flags.String("apn", "internet", ""), flags.String("dns", "1.1.1.1,8.8.8.8", "")
	pool, internal := flags.String("ue-pool", "", ""), flags.String("internal", "", "")
	noNAT, replace := flags.Bool("no-nat", false, ""), flags.Bool("replace", false, "")
	if err := flags.Parse(args); err != nil {
		return err
	}
	o.nat, o.apn = !*noNAT, *apn
	var err error
	if *address != "" {
		if o.address, err = netip.ParseAddr(*address); err != nil {
			return fmt.Errorf("--address: %w", err)
		}
	}
	if *s11 != "" {
		if o.s11, err = netip.ParseAddr(*s11); err != nil {
			return fmt.Errorf("--s11-address: %w", err)
		}
	}
	if o.mmes, err = privateAddresses("--mme", *mmes); err != nil {
		return err
	}
	if o.enodebs, err = enodebEntries("--enodeb", split(*enodebs)); err != nil {
		return err
	}
	for _, raw := range split(*dns) {
		server, err := netip.ParseAddr(raw)
		if err != nil || !server.Is4() || !server.IsGlobalUnicast() {
			return fmt.Errorf("--dns: %q is not an IPv4 address", raw)
		}
		o.dns = append(o.dns, server)
	}
	if n := len(o.dns); n < 1 || n > 2 {
		return errors.New("--dns: name one or two servers, separated by a comma")
	}
	if o.pool, err = privateRange("--ue-pool", *pool, 8, 28); err != nil {
		return err
	}
	if o.internal, err = privateRange("--internal", *internal, 24, 24); err != nil {
		return err
	}
	if !*replace {
		for _, role := range roles {
			if _, err := os.Lstat(paths.role(role)); err == nil {
				return fmt.Errorf("%s already exists, and setup only writes a new configuration", paths.role(role))
			}
		}
	}

	m, err := readMachine()
	if err != nil {
		return err
	}
	p, notes, err := newPlan(m, o)
	if err != nil {
		return err
	}
	p.SaltFile, p.StateDir, p.Recovery = paths.salt(), paths.state, random(1)[0]
	if err := portsFree(p); err != nil {
		return err
	}
	if p.Ports, err = choosePorts(); err != nil {
		return err
	}
	backup, err := paths.install(p, *replace)
	if err != nil {
		return err
	}
	if backup != "" {
		fmt.Println("The old settings and sessions are in " + backup)
	}
	for _, note := range notes {
		fmt.Println("Note: " + note)
	}
	return nil
}

func split(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' || r == ' ' })
}

func privateAddresses(what, list string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, raw := range split(list) {
		address, err := netip.ParseAddr(raw)
		// A loopback address gets an explanation later.
		if err != nil || !address.Is4() || !address.IsPrivate() && !address.IsLoopback() {
			return nil, fmt.Errorf("%s: %q is not a private IPv4 address (10.x, 172.16-31.x or 192.168.x)", what, raw)
		}
		out = append(out, address)
	}
	return out, nil
}

func enodebEntries(what string, list []string) ([]string, error) {
	var out []string
	for _, raw := range list {
		if subnet, err := netip.ParsePrefix(raw); err == nil {
			// Accept 192.168.5.20/24 for the network it is in.
			subnet = subnet.Masked()
			if !subnet.Addr().Is4() || !subnet.Addr().IsPrivate() || subnet.Bits() < 16 {
				return nil, fmt.Errorf("%s: %s is not a private IPv4 network of /16 or smaller", what, raw)
			}
			out = append(out, subnet.String())
			continue
		}
		address, err := privateAddresses(what, raw)
		if err != nil {
			return nil, err
		}
		for _, a := range address {
			out = append(out, a.String())
		}
	}
	return out, nil
}

// asPrefix reads an entry that enodebEntries has checked.
func asPrefix(entry string) netip.Prefix {
	if subnet, err := netip.ParsePrefix(entry); err == nil {
		return subnet
	}
	return netip.PrefixFrom(netip.MustParseAddr(entry), 32)
}

func privateRange(what, raw string, shortest, longest int) (netip.Prefix, error) {
	if raw == "" {
		return netip.Prefix{}, nil
	}
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || prefix != prefix.Masked() || prefix.Bits() < shortest || prefix.Bits() > longest || !netip.MustParsePrefix("10.0.0.0/8").Contains(prefix.Addr()) {
		return netip.Prefix{}, fmt.Errorf("%s: %q is not a network inside 10.0.0.0/8 from /%d to /%d, such as 10.50.0.0/%d", what, raw, shortest, longest, max(shortest, min(longest, 24)))
	}
	return prefix, nil
}

// anyLocal is an address that nothing else uses. Listening on it fails only
// when another program has taken the port on every address of this machine.
const anyLocal = "127.77.0.30"

// portsFree checks the ports that the protocols fix, and says how to free them.
func portsFree(p plan) error {
	everywhere := netip.MustParseAddr(anyLocal)
	for _, socket := range []struct {
		use  string
		addr netip.AddrPort
	}{
		{"S1-U", netip.AddrPortFrom(p.S1U, 2152)}, {"S1-U", netip.AddrPortFrom(everywhere, 2152)},
		{"S11", netip.AddrPortFrom(p.S11, 2123)}, {"S11", netip.AddrPortFrom(everywhere, 2123)},
		{"PFCP", netip.AddrPortFrom(everywhere, 8805)},
	} {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(socket.addr))
		if err == nil {
			conn.Close()
		} else if errors.Is(err, syscall.EADDRINUSE) {
			return portConflict(socket.use, socket.addr, portOwner(socket.addr), p.at(hostMME))
		}
		// The internal addresses are not on this machine yet, which is fine.
	}
	return nil
}

func portOwner(addr netip.AddrPort) string {
	out, _ := output("ss", "-H", "-lunp", fmt.Sprintf("sport = :%d", addr.Port()))
	return ownerOf(string(out), addr.Addr())
}

var ownerPattern = regexp.MustCompile(`\(\("([^"]+)",pid=\d+`)

// ownerOf finds the program that keeps others from using an address in the output of
// ss. Another one may have the same port at a different address.
func ownerOf(sockets string, address netip.Addr) string {
	for line := range strings.Lines(sockets) {
		fields, match := strings.Fields(line), ownerPattern.FindStringSubmatch(line)
		if len(fields) < 4 || match == nil {
			continue
		}
		local, _, _ := net.SplitHostPort(fields[3])
		if slices.Contains([]string{address.String(), "0.0.0.0", "*", "::"}, local) {
			return match[1]
		}
	}
	return ""
}

func portConflict(use string, addr netip.AddrPort, owner string, mme netip.Addr) error {
	where, remedy := addr.String(), "Stop it, or choose another address of this machine with --address"
	if addr.Addr().String() == anyLocal {
		where, remedy = fmt.Sprintf("port %d at every address", addr.Port()), "Stop it, or set it to listen at one address only"
	}
	switch {
	case owner == "hyperion-mme":
		return fmt.Errorf(`Hyperion MME on this machine already uses UDP %s, which the gateway needs for %s.
Give the MME the address %s for S11:
  1. sudo ip addr add %[3]s/32 dev lo
  2. In /etc/hyperion-mme/config.json, under "network", set "s11_address": "%[3]s"
  3. sudo systemctl restart hyperion-mme
Then run this installer again`, where, use, mme)
	case owner == "open5gs-mmed":
		return fmt.Errorf(`the Open5GS MME on this machine already uses UDP %s, which the gateway needs for %s.
Give the MME the address %s for S11:
  1. sudo ip addr add %[3]s/32 dev lo
  2. In /etc/open5gs/mme.yaml, set the address under "gtpc" and "server" to %[3]s
  3. sudo systemctl restart open5gs-mmed
Then run this installer again`, where, use, mme)
	case strings.HasPrefix(owner, "open5gs-"):
		return fmt.Errorf(`%s on this machine already uses UDP %s, which the gateway needs for %s.
This gateway replaces the Open5GS SGW and PGW. If you do not use them for 5G, stop them:
  sudo systemctl disable --now open5gs-sgwcd open5gs-sgwud open5gs-smfd open5gs-upfd
Then run this installer again`, owner, where, use)
	case owner != "":
		return fmt.Errorf("the program %q already uses UDP %s, which the gateway needs for %s. %s", owner, where, use, remedy)
	}
	return fmt.Errorf("another program already uses UDP %s, which the gateway needs for %s. %s", where, use, remedy)
}

// ports are the TCP ports of the web console and of the roles' status and
// profiling listeners.
type ports struct{ SGWC, SGWU, PGWC, PGWU, SGWUDebug, PGWUDebug, Console int }

// choosePorts takes the usual ports, or the next free ones. Many web programs
// listen on 8080 at every address, and Go programs on 127.0.0.1:6060.
func choosePorts() (ports, error) {
	var chosen ports
	taken := map[int]bool{}
	for _, want := range []struct {
		port    *int
		address string
		usual   int
	}{
		{&chosen.SGWC, anyLocal, 8080}, {&chosen.SGWU, anyLocal, 8081}, {&chosen.PGWC, anyLocal, 8180}, {&chosen.PGWU, anyLocal, 8181},
		{&chosen.SGWUDebug, "127.0.0.1", 6060}, {&chosen.PGWUDebug, "127.0.0.1", 6061},
		{&chosen.Console, "127.0.0.1", 8090},
	} {
		for port := want.usual; ; port++ {
			if port == want.usual+100 {
				return ports{}, fmt.Errorf("TCP ports %d to %d are all in use", want.usual, port-1)
			}
			if taken[port] {
				continue
			}
			listener, err := net.Listen("tcp4", net.JoinHostPort(want.address, strconv.Itoa(port)))
			if err != nil {
				continue
			}
			listener.Close()
			*want.port, taken[port] = port, true
			break
		}
	}
	return chosen, nil
}

// paths are where the installed gateway keeps its files.
type paths struct{ config, secrets, state, programs, account string }

func (p paths) role(role string) string { return filepath.Join(p.config, role+".yaml") }
func (p paths) host() string            { return filepath.Join(p.config, "host.yaml") }
func (p paths) salt() string            { return filepath.Join(p.secrets, "subscriber.salt") }
func (p paths) pool() string            { return filepath.Join(p.state, "last-pool") }

// install writes the planned configuration. It checks all of it in a private
// directory first, so a mistake changes nothing. With replace, the settings and
// sessions that are there move to the returned directory.
func (p paths) install(planned plan, replace bool) (backup string, err error) {
	uid, gid, err := p.owner()
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(p.salt()); errors.Is(err, fs.ErrNotExist) {
		if err := writeFile(p.salt(), []byte(hex.EncodeToString(random(32))+"\n"), 0o640, 0, gid); err != nil {
			return "", err
		}
	}
	// The gateway's account can write to the settings directory, so prepare the
	// files where only root can.
	staged := p
	if staged.config, err = os.MkdirTemp(p.secrets, ".setup-"); err != nil {
		return "", err
	}
	defer os.RemoveAll(staged.config)
	// host.yaml goes first. It tells the installer that the others are its own.
	names := append([]string{"host"}, roles...)
	for _, name := range names {
		raw, err := planned.render(name + ".yaml")
		if err != nil {
			return "", err
		}
		if err := writeFile(staged.role(name), raw, 0o640, uid, gid); err != nil {
			return "", err
		}
	}
	if _, err := staged.load(); err != nil {
		return "", err
	}
	if replace {
		if backup, err = p.retire(time.Now()); err != nil {
			return "", err
		}
	}
	for _, name := range names {
		if err := os.Rename(staged.role(name), p.role(name)); err != nil {
			return backup, err
		}
	}
	return backup, nil
}

func random(n int) []byte {
	raw := make([]byte, n)
	rand.Read(raw)
	return raw
}

func writeFile(path string, raw []byte, mode fs.FileMode, uid, gid int) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = file.Write(raw)
	if err == nil && os.Geteuid() == 0 {
		err = file.Chown(uid, gid)
	}
	if err == nil {
		err = file.Chmod(mode) // whatever the umask is
	}
	return errors.Join(err, file.Close())
}

func (p paths) owner() (uid, gid int, err error) {
	account, err := user.Lookup(p.account)
	if err != nil {
		return 0, 0, err
	}
	uid, err = strconv.Atoi(account.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err = strconv.Atoi(account.Gid)
	return uid, gid, err
}

// settings is the complete configuration of this machine's gateway.
type settings struct {
	sgwc config.SGWC
	sgwu config.SGWU
	pgwc config.PGWC
	pgwu config.PGWU
	host hostSettings

	lastPool string // the phones' addresses at the last start
}

type hostSettings struct {
	InternalAddresses []netip.Addr `yaml:"internal_addresses"`
	LocalMME          netip.Addr   `yaml:"local_mme"`
	LocalENodeB       netip.Addr   `yaml:"local_enodeb"`
	TestAddress       netip.Addr   `yaml:"test_address"`
	ConsolePort       int          `yaml:"console_port"`
	NAT               bool         `yaml:"nat"`
	PhonesReachHost   bool         `yaml:"phones_reach_host"`
}

// load reads and checks all five files with the gateway's own rules.
func (p paths) load() (settings, error) {
	var s settings
	var err error
	if s.sgwc, err = config.LoadSGWC(p.role("sgw-c")); err != nil {
		return s, err
	}
	if s.sgwu, err = config.LoadSGWU(p.role("sgw-u")); err != nil {
		return s, err
	}
	if s.pgwc, err = config.LoadPGWC(p.role("pgw-c")); err != nil {
		return s, err
	}
	if s.pgwu, err = config.LoadPGWU(p.role("pgw-u")); err != nil {
		return s, err
	}
	if last, err := os.ReadFile(p.pool()); err == nil {
		s.lastPool = string(last)
	}
	s.host, err = p.loadHost()
	return s, err
}

func (p paths) loadHost() (hostSettings, error) {
	var h hostSettings
	raw, err := os.ReadFile(p.host())
	if err != nil {
		return h, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&h); err != nil {
		return h, fmt.Errorf("%s: %w", p.host(), err)
	}
	for _, address := range []netip.Addr{h.LocalMME, h.LocalENodeB, h.TestAddress} {
		if !slices.Contains(h.InternalAddresses, address) {
			return h, fmt.Errorf("%s: local_mme, local_enodeb and test_address have to come from internal_addresses. An address of your network cannot be one of them", p.host())
		}
	}
	// The firewall closes these addresses, so none may be one that others use.
	own := netip.PrefixFrom(h.TestAddress, 24).Masked()
	for _, address := range h.InternalAddresses {
		if !own.Contains(address) {
			return h, fmt.Errorf("%s: internal_addresses has %s, which is not in the gateway's own network %s. Remove it there", p.host(), address, own)
		}
	}
	return h, nil
}
