package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gatewayui"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/lab/epc"
)

var errNotHealthy = errors.New("not every gateway role is healthy")

// status prints the health of the four roles. With a wait it gives them that
// long to come up first.
func status(paths paths, wait time.Duration) error {
	ctx := context.Background()
	deadline, loop := time.Now().Add(wait), crashLoop{}
	for {
		fleet, err := gatewayui.Status(ctx, paths.config)
		if err != nil {
			return err
		}
		healthy := 0
		for _, role := range fleet {
			if role.Healthy {
				healthy++
			}
		}
		if healthy != len(fleet) && time.Now().Before(deadline) && !loop.seen(fleet) {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		for _, role := range fleet {
			state := "healthy"
			if !role.Healthy {
				state = unhealthy(role)
			}
			fmt.Printf("%-6s %s\n", strings.ToUpper(role.Role), state)
		}
		for _, problem := range []string{hostProblem(paths), unapplied(paths), consoleProblem()} {
			if problem != "" {
				fmt.Printf("\n%s\n", problem)
			}
		}
		mmes, radioPackets := gatewayui.Refusals(ctx, paths.config)
		for _, mme := range mmes {
			fmt.Printf("\n%s\n", refusedMME(paths, mme))
		}
		if radioPackets != 0 {
			fmt.Printf("\n%d radio packets were refused since the SGW-U started, because their eNodeB is not\nallowed. If a phone connects but has no data, accept its eNodeB:\n  sudo hyperion-gateway allow-enodeb ADDRESS\n", radioPackets)
			if h, err := paths.loadHost(); err == nil {
				fmt.Printf("eNodeB software on this machine must use %s for S1-U (GTP) instead.\n", h.LocalENodeB)
			}
		}
		if healthy != len(fleet) {
			return fmt.Errorf("%w. Full log: sudo journalctl -u 'hyperion-gateway*' -n 50", errNotHealthy)
		}
		return nil
	}
}

// unhealthy explains what is wrong with a role. One that does not answer may still
// run, for example if its address changed in the file only.
func unhealthy(role gatewayui.RoleStatus) string {
	service := "hyperion-gateway@" + role.Role
	start := "start it with: sudo systemctl start " + service
	state, _ := output("systemctl", "is-active", service)
	switch automatic, _ := restarts(service); strings.TrimSpace(string(state)) {
	case "inactive":
		return "NOT RUNNING: " + start
	case "active":
		if role.Reachable || automatic == 0 {
			return "NOT HEALTHY: " + cmp.Or(lastError(service, true), role.Error, role.Status)
		}
	}
	return "NOT RUNNING: " + cmp.Or(lastError(service, false), start)
}

// restarts counts how often systemd has restarted a service since a person did.
func restarts(service string) (int, error) {
	out, err := output("systemctl", "show", "-p", "NRestarts", "--value", service)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(out)))
}

// refusedMME tells how to get an MME accepted that the gateway turned away.
func refusedMME(paths paths, mme gatewayui.RefusedMME) string {
	when := mme.Last.Local().Format("Jan 2 at 15:04:05")
	m, machineErr := readMachine()
	h, hostErr := paths.loadHost()
	if machineErr == nil && hostErr == nil && m.local(mme.Address) && mme.Address != h.LocalMME {
		// Open5GS uses 127.0.0.2 and VectorCore 127.0.0.1 until told otherwise.
		return fmt.Sprintf("The MME on this machine was refused, last on %s, because it used\n%s for S11. Set its S11 address to %s. The settings to paste are in:\n  sudo hyperion-gateway info open5gs\n  sudo hyperion-gateway info hyperion-mme\n  sudo hyperion-gateway info vectorcore", when, mme.Address, h.LocalMME)
	}
	if !mme.Address.IsPrivate() {
		return fmt.Sprintf("An MME at %s was refused, last on %s. This gateway serves\nMMEs at private addresses only (10.x, 172.16-31.x or 192.168.x).", mme.Address, when)
	}
	return fmt.Sprintf("An MME at %[1]s was refused, last on %[2]s. To accept it:\n  sudo hyperion-gateway allow-mme %[1]s", mme.Address, when)
}

// hostProblem finds what the roles cannot see: they stay healthy while eNodeBs
// or phones have no way through this machine.
func hostProblem(paths paths) string {
	m, err := readMachine()
	if err != nil {
		return err.Error()
	}
	s, err := paths.load()
	if err == nil {
		err = s.check(m)
	}
	if err != nil {
		return fmt.Sprintf("The settings have a mistake. Correct it, then run: sudo hyperion-gateway apply\n%v", err)
	}
	if missingAddress(s, m) != "" {
		return addressWarning(s, m)
	}
	if !rulesPresent() {
		return "The NAT rules for phones are missing, because another program reset the firewall.\nTo restore them: sudo systemctl start hyperion-gateway-network"
	}
	if !forwards(s.pgwu.TunnelName) {
		return "This machine does not pass phone traffic on, because another program changed its\nforwarding or iptables rules. To repair it: sudo systemctl start hyperion-gateway-network"
	}
	if pool := netip.MustParsePrefix(s.pgwu.UEPoolPrefix); m.overlaps(pool, true) {
		return fmt.Sprintf("The phones' addresses %s overlap a network or address of this machine. A phone\nthat gets one of those has no data. Move one of the two.", pool)
	}
	return ""
}

// unapplied names the settings that changed after their role started. The web
// console saves them without a restart on systems where it has no button for it.
func unapplied(paths paths) string {
	var changed []string
	for _, role := range roles {
		show := exec.Command("systemctl", "show", "-p", "ActiveEnterTimestamp", "--value", "hyperion-gateway@"+role)
		show.Env = append(os.Environ(), "TZ=UTC")
		out, _ := show.Output()
		started, startErr := time.Parse("Mon 2006-01-02 15:04:05 MST", strings.TrimSpace(string(out)))
		var file syscall.Stat_t
		fileErr := syscall.Stat(paths.role(role), &file)
		// An old copy keeps its modification time, but not its change time. The start
		// has no fractions of a second.
		if startErr == nil && fileErr == nil && time.Unix(file.Ctim.Unix()).After(started.Add(time.Second)) {
			changed = append(changed, role+".yaml")
		}
	}
	if len(changed) == 0 {
		return ""
	}
	return fmt.Sprintf("Changed since the gateway started, and not in use yet: %s\nTo use the new settings: sudo hyperion-gateway apply", strings.Join(changed, ", "))
}

// consoleProblem reports a web console that cannot start, but not one that a
// person has stopped.
func consoleProblem() string {
	state, _ := output("systemctl", "is-active", "hyperion-gateway-ui")
	switch strings.TrimSpace(string(state)) {
	case "activating", "failed":
		return "The web console cannot start. See: sudo journalctl -u hyperion-gateway-ui -n 20"
	}
	return ""
}

// crashLoop notices roles that systemd restarts again and again during a wait,
// so that waiting any longer is pointless. It holds the first count per role.
type crashLoop map[string]int

func (first crashLoop) seen(fleet []gatewayui.RoleStatus) bool {
	for _, role := range fleet {
		if role.Healthy {
			continue
		}
		count, err := restarts("hyperion-gateway@" + role.Role)
		if err != nil {
			continue
		}
		if start, known := first[role.Role]; !known {
			first[role.Role] = count
		} else if count >= start+3 {
			return true
		}
	}
	return false
}

// lastError finds the newest error in the log of a service since boot. For a
// service that is running, errors from before its last start are solved.
func lastError(service string, running bool) string {
	entries := []string{"-u", service, "-b"}
	if running {
		run, err := output("systemctl", "show", "-p", "InvocationID", "--value", service)
		if err != nil {
			return ""
		}
		entries = []string{"_SYSTEMD_INVOCATION_ID=" + strings.TrimSpace(string(run))}
	}
	out, err := output("journalctl", append(entries, "-n", "60", "-o", "cat", "--no-pager")...)
	if err != nil {
		return ""
	}
	return newestError(string(out))
}

var settingsError = regexp.MustCompile(`^(config: |(open|decode) config )`)

func newestError(log string) string {
	for _, line := range slices.Backward(strings.Split(strings.TrimSpace(log), "\n")) {
		if message, ours := strings.CutPrefix(line, "hyperion-gateway: "); ours && message != errNoTunnel.Error() {
			return message
		}
		// The check of the settings before each start writes plain text.
		if settingsError.MatchString(line) {
			return line
		}
		var entry struct{ Level, Error string }
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Level == "ERROR" && entry.Error != "context canceled" {
			return entry.Error
		}
	}
	return ""
}

const (
	// A subscriber identity in the test network 001-01.
	testIMSI = "001019999999999"
	testName = "example.com."
)

// test attaches a simulated phone through the running gateway and uses its data
// connection, so that a problem shows before a real eNodeB is connected.
func test(paths paths) error {
	s, err := paths.load()
	if err != nil {
		return err
	}
	sgw, err := netip.ParseAddr(s.sgwc.S11Advertise)
	if err != nil {
		return err
	}
	gateway, err := netip.ParseAddr(s.pgwu.UEGateway)
	if err != nil {
		return err
	}
	for list, entries := range map[string][]string{"allow-mme": s.sgwc.AllowedMME, "allow-enodeb": s.sgwu.AllowedAccessPeers} {
		if !allows(entries, s.host.TestAddress.String()) {
			return fmt.Errorf("the simulated phone uses %[1]s, which was removed from a list of allowed addresses. To test again: sudo hyperion-gateway %[2]s %[1]s", s.host.TestAddress, list)
		}
	}
	// Ctrl-C or a lost connection ends the test early, but it still releases the
	// phone's session.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	var phone *epc.Phone
	for attempt := 1; ; attempt++ {
		began := time.Now()
		phone, err = epc.AttachPhone(ctx, epc.PhoneConfig{
			MME: s.host.TestAddress, ENodeB: s.host.TestAddress, SGW: sgw,
			APN: s.pgwc.APN, IMSI: testIMSI, Timeout: 5 * time.Second,
		})
		// The gateway writes a session to disk before it answers. That can take
		// seconds on a slow disk, as after an installation. A refusal is quick.
		if err == nil || attempt == 3 || ctx.Err() != nil || time.Since(began) < 2*time.Second {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("a simulated phone could not attach: %w", err)
	}
	defer phone.Detach()
	fmt.Printf("ok  A simulated phone attached and got the address %s\n", phone.Address)

	took, pingErr := phone.Ping(ctx, gateway, 2*time.Second)
	if pingErr == nil {
		fmt.Printf("ok  Its traffic crosses the gateway (%s)\n", round(took))
	}
	var failure error
	for _, raw := range slices.Compact(slices.Clone(s.pgwc.DNSIPv4)) {
		resolver, err := netip.ParseAddr(raw)
		if err != nil {
			return err
		}
		took, err := phone.Lookup(ctx, resolver, testName, 3*time.Second)
		if err == nil {
			fmt.Printf("ok  It reaches the internet through DNS server %s (%s)\n", resolver, round(took))
			return nil
		}
		if ctx.Err() != nil {
			return errors.New("interrupted")
		}
		failure = errors.Join(failure, explainLookup(resolver, err, s.host.NAT))
	}
	if pingErr != nil {
		// Some machines are set to ignore pings, so this alone proves nothing.
		return fmt.Errorf("the phone's traffic does not get through: no ping to %s, and no DNS server:\n%w", gateway, failure)
	}
	return fmt.Errorf("the phone has a data connection but no working DNS server, so it would show \"no internet\":\n%w", failure)
}

func round(d time.Duration) time.Duration { return d.Round(100 * time.Microsecond) }

// explainLookup tells a blocked phone apart from a machine without that DNS
// server, by asking the same question from here.
func explainLookup(resolver netip.Addr, err error, nat bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	direct := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp4", netip.AddrPortFrom(resolver, 53).String())
	}}
	if _, directErr := direct.LookupNetIP(ctx, "ip4", testName); directErr != nil {
		return fmt.Errorf("  %s: this machine cannot use it either. Check its internet connection, or set another server in pgw-c.yaml", resolver)
	}
	if !nat {
		return fmt.Errorf("  %s: %w. NAT is off, so your router needs a route for the phones' addresses to this machine", resolver, err)
	}
	return fmt.Errorf("  %s: %w. This machine can use it, so something here keeps phone traffic from passing. See: sudo hyperion-gateway status", resolver, err)
}
