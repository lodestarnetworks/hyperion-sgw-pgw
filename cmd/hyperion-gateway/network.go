package main

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// hostUp prepares this machine for the four roles: their internal addresses,
// IPv4 forwarding, room for their socket buffers, and the firewall and NAT rules
// for phones. It runs before every start of a role and repairs what is missing.
func hostUp(paths paths) error {
	s, err := paths.load()
	if err != nil {
		return err
	}
	m, err := readMachine()
	if err != nil {
		return err
	}
	rules, err := firewall(s, m)
	if err != nil {
		return err
	}
	if err := checkPool(s.pgwu, m); err != nil {
		return err
	}
	if err := errors.Join(paths.handBack(), paths.recordPool(s.pgwu.UEPoolPrefix)); err != nil {
		fmt.Fprintln(os.Stderr, "note:", err)
	}
	for _, address := range s.host.InternalAddresses {
		if _, present := m.find(address); present {
			continue
		}
		if _, err := output("ip", "addr", "add", address.String()+"/32", "dev", "lo"); err != nil {
			return err
		}
	}
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0); err != nil {
		return fmt.Errorf("enable IPv4 forwarding: %w", err)
	}
	for _, name := range []string{"rmem_max", "wmem_max"} {
		if err := raiseLimit("/proc/sys/net/core/"+name, 16<<20); err != nil {
			// The roles run with smaller buffers, for example in a container.
			fmt.Fprintln(os.Stderr, "note:", err)
		}
	}
	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(rules)
	if out, err := nft.CombinedOutput(); err != nil {
		return fmt.Errorf("install the firewall table: %w: %s", err, strings.TrimSpace(string(out)))
	}
	allowForwarding(s.pgwu.TunnelName)
	return forgetOldSessions(paths)
}

func raiseLimit(path string, wanted int) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if current, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && current >= wanted {
		return nil
	}
	return os.WriteFile(path, []byte(strconv.Itoa(wanted)+"\n"), 0)
}

// hostDown removes what hostUp added, before the gateway is removed or gets new
// addresses. Forwarding stays on, because other software here may rely on it. A
// mistake in the settings is a reason to remove a gateway, so go on after errors.
func hostDown(paths paths) error {
	var failed error
	if rulesPresent() {
		_, failed = output("nft", "delete", "table", "ip", firewallTable)
	}
	// The tunnel may have had other names before.
	chain, _ := output("iptables", "-w", "-S", "FORWARD")
	for _, match := range tunnelRule.FindAllStringSubmatch(string(chain), -1) {
		_, err := output("iptables", append([]string{"-w", "-D", "FORWARD"}, strings.Fields(match[1])...)...)
		failed = errors.Join(failed, err)
	}
	h, err := paths.loadHost() // has the addresses in spite of most mistakes
	failed = errors.Join(failed, err)
	m, err := readMachine()
	failed = errors.Join(failed, err)
	for _, address := range h.InternalAddresses {
		if at, present := m.find(address); present && at.loopback {
			_, err := output("ip", "addr", "del", address.String()+"/32", "dev", at.link)
			failed = errors.Join(failed, err)
		}
	}
	return failed
}

// tunnelName is what the phones' tunnel may be called. The web console can
// change the name, and root closes that interface to new connections, so it must
// never be a network card or VPN of this machine.
var tunnelName = regexp.MustCompile(`^hyperion[A-Za-z0-9_.-]{0,7}$`)

func checkTunnelName(name string) error {
	if !tunnelName.MatchString(name) {
		return fmt.Errorf(`tunnel_name in pgw-u.yaml is %q, but it must start with "hyperion", such as hyperion0. The PGW-U creates this tunnel. It is not a network card`, name)
	}
	return nil
}

// checkPool refuses phone addresses that would cut this machine off.
func checkPool(pgwu config.PGWU, m machine) error {
	pool, err := netip.ParsePrefix(pgwu.UEPoolPrefix)
	if err != nil {
		return err
	}
	gateway, err := netip.ParseAddr(pgwu.UEGateway)
	if err != nil {
		return err
	}
	if m.cutOffBy(pool, gateway) {
		return errPoolTaken(pool)
	}
	return nil
}

func errPoolTaken(pool netip.Prefix) error {
	return fmt.Errorf("ue_pool_prefix in pgw-u.yaml is %s, which overlaps a network that this machine uses. Phones need addresses of their own", pool)
}

// recordPool remembers which phone addresses were in use last.
func (p paths) recordPool(pool string) error {
	if last, err := os.ReadFile(p.pool()); err == nil && string(last) == pool {
		return nil
	}
	return errors.Join(os.MkdirAll(p.state, 0o755), os.WriteFile(p.pool(), []byte(pool), 0o644))
}

// errNoTunnel follows the PGW-U's own error in the log.
var errNoTunnel = errors.New("the PGW-U stopped before it created its tunnel interface")

// tunnelUp gives the tunnel interface its address. The PGW-U creates a new
// interface on every start, up to a second after the service has started.
func tunnelUp(paths paths) error {
	pgwu, err := config.LoadPGWU(paths.role("pgw-u"))
	if err != nil {
		return err
	}
	pool, err := netip.ParsePrefix(pgwu.UEPoolPrefix)
	if err != nil {
		return err
	}
	tunnel, daemon := pgwu.TunnelName, os.Getenv("MAINPID")
	m, err := readMachine()
	if err != nil {
		return err
	}
	if err := cmp.Or(checkTunnelName(tunnel), checkPool(pgwu, m)); err != nil {
		return err
	}
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := net.InterfaceByName(tunnel); err == nil {
			break
		}
		if _, err := os.Stat("/proc/" + daemon); daemon != "" && err != nil {
			return errNoTunnel
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the PGW-U did not create the tunnel interface %s", tunnel)
		}
	}
	if _, err := output("ip", "addr", "replace", fmt.Sprintf("%s/%d", pgwu.UEGateway, pool.Bits()), "dev", tunnel); err != nil {
		return err
	}
	_, err = output("ip", "link", "set", "dev", tunnel, "up")
	return err
}

// rulesPresent reports whether the firewall table is loaded.
func rulesPresent() bool {
	_, err := output("nft", "list", "table", "ip", firewallTable)
	return err == nil
}

const firewallTable = "hyperion_gateway"

// firewall is a separate nftables table for phone traffic. Loading it again
// replaces it in one step.
func firewall(s settings, m machine) (string, error) {
	tunnel := s.pgwu.TunnelName
	if err := checkTunnelName(tunnel); err != nil {
		return "", err
	}
	pool, err := netip.ParsePrefix(s.pgwu.UEPoolPrefix)
	if err != nil {
		return "", err
	}
	var resolvers []string
	for _, raw := range s.pgwc.DNSIPv4 {
		resolver, err := netip.ParseAddr(raw)
		if err != nil {
			return "", err
		}
		if !slices.Contains(resolvers, resolver.String()) {
			resolvers = append(resolvers, resolver.String())
		}
	}
	if len(resolvers) == 0 {
		return "", errors.New("pgw-c.yaml names no DNS server")
	}
	// The status ports on the internal addresses have no login. Other machines
	// could route to them, and phones too. Software on this machine arrives on lo.
	// An address on a network card stays open, because a person may depend on it.
	var internal []string
	for _, address := range s.host.InternalAddresses {
		if !m.onCard(address) {
			internal = append(internal, address.String())
		}
	}
	if len(internal) == 0 {
		return "", errors.New("host.yaml names no internal address")
	}
	var b strings.Builder
	fmt.Fprintf(&b, `table ip %[1]s
delete table ip %[1]s
table ip %[1]s {
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "lo" accept
		ct state established,related accept
		ip daddr { %[2]s } drop
`, firewallTable, strings.Join(internal, ", "))
	if !s.host.PhonesReachHost {
		fmt.Fprintf(&b, `		iifname != "%s" accept
		icmp type echo-request accept
		ip daddr { %s } meta l4proto { tcp, udp } th dport 53 accept
		drop
`, tunnel, strings.Join(resolvers, ", "))
	}
	b.WriteString("\t}\n")
	// Some phones ignore the MTU they are given. Keep their TCP segments small
	// enough for the tunnel.
	segment := int(s.pgwc.IPv4LinkMTU) - 40
	fmt.Fprintf(&b, `	chain forward {
		type filter hook forward priority mangle; policy accept;
		iifname "%[1]s" tcp flags & (syn | rst) == syn tcp option maxseg size set %[2]d
		oifname "%[1]s" tcp flags & (syn | rst) == syn tcp option maxseg size set %[2]d
	}
`, tunnel, segment)
	if s.host.NAT {
		fmt.Fprintf(&b, `	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %s oifname != "%s" masquerade
	}
`, pool, tunnel)
	}
	b.WriteString("}\n")
	return b.String(), nil
}

// tunnelRule matches the rules of allowForwarding, and no others, in the output of
// iptables -S.
var tunnelRule = regexp.MustCompile(`(?m)^-A FORWARD (-i hyperion\S* -j ACCEPT|-o hyperion\S* -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT)$`)

// allowForwarding lets phone traffic through the iptables FORWARD chain, which
// Docker and ufw set to drop. An accept rule in our own table cannot do that.
func allowForwarding(tunnel string) {
	if _, err := exec.LookPath("iptables"); err != nil {
		return
	}
	for _, rule := range missingForwardRules(tunnel) {
		if _, err := output("iptables", append([]string{"-w", "-I", "FORWARD"}, rule...)...); err != nil {
			fmt.Fprintln(os.Stderr, "note:", err)
		}
	}
}

func missingForwardRules(tunnel string) [][]string {
	return slices.DeleteFunc([][]string{
		{"-i", tunnel, "-j", "ACCEPT"},
		{"-o", tunnel, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}, func(rule []string) bool {
		_, err := output("iptables", append([]string{"-w", "-C", "FORWARD"}, rule...)...)
		return err == nil
	})
}

// forwards reports whether this machine still passes phone traffic on. Other
// programs can switch that off or replace the iptables rules.
func forwards(tunnel string) bool {
	if on, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil && strings.TrimSpace(string(on)) != "1" {
		return false
	}
	chain, err := output("iptables", "-w", "-S", "FORWARD")
	if err != nil || strings.TrimSpace(string(chain)) == "-P FORWARD ACCEPT" {
		return true // nothing there can stop it
	}
	return len(missingForwardRules(tunnel)) == 0
}
