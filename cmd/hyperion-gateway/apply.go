package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gatewayui"
)

// allowENodeB accepts eNodeBs outside this machine's own network.
func allowENodeB(paths paths, args []string) error {
	m, err := readMachine()
	if err != nil {
		return err
	}
	s, err := paths.load()
	if err != nil {
		return err
	}
	if err := s.check(m); err != nil {
		return err
	}
	list := split(strings.Join(args, " "))
	if here, found := firstLocal(m, list, s.host.LocalENodeB, s.host.TestAddress); found {
		return usesOwn(here, "eNodeB", s.host.LocalENodeB, "S1-U")
	}
	entries, err := enodebEntries("eNodeB", list)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return errors.New("name the eNodeB's address or network, for example: hyperion-gateway allow-enodeb 10.9.0.7")
	}
	for _, entry := range without(entries, s.host.LocalENodeB, s.host.TestAddress) {
		if err := cmp.Or(reachable(s.sgwu.PFCPAdvertise, host(s.sgwu.AccessGTPUListen)), s.outsideOwnRanges(asPrefix(entry))); err != nil {
			return err
		}
	}
	// Other changes may be saved but not applied, and one role alone must not take
	// up its half of them.
	unapplied, err := readyToApply(paths, false)
	if err != nil {
		return err
	}
	if _, err := gatewayui.AddToList(paths.config, "sgw-u", "allowed_access_peers", entries...); err != nil {
		return err
	}
	if unapplied {
		err = applySettings(paths, true)
	} else if _, err = output("systemctl", "restart", "hyperion-gateway@sgw-u"); err == nil {
		// The SGW-C hands connected phones back to the SGW-U.
		err = waitHealthy(paths)
	}
	if err != nil {
		return err
	}
	fmt.Printf("eNodeBs at %s can use this gateway now. They send phone traffic to\n%s, UDP port 2152, and have to reach it without NAT in between.\n", strings.Join(entries, ", "), host(s.sgwu.AccessGTPUListen))
	return nil
}

// reachable refuses to let others in as long as the address that they would use is
// an internal one.
func reachable(internal, address string) error {
	if address != internal {
		return nil
	}
	return errors.New("this machine had no private network address during the installation, so only software on it can use the gateway. Join it to a VPN with private addresses, such as WireGuard, then run the installer with --reset --address and this machine's address in the VPN")
}

// firstLocal finds an address of this machine in a list that a person typed, other
// than the ones that are meant for software here.
func firstLocal(m machine, list []string, own ...netip.Addr) (netip.Addr, bool) {
	for _, raw := range list {
		if address, err := netip.ParseAddr(raw); err == nil && !slices.Contains(own, address) && m.local(address) {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// allowMME accepts MMEs on other machines.
func allowMME(paths paths, args []string) error {
	force, args := takeFlag(args, disconnectFlag)
	m, err := readMachine()
	if err != nil {
		return err
	}
	s, err := paths.load()
	if err != nil {
		return err
	}
	list := strings.Join(args, " ")
	own := []netip.Addr{s.host.LocalMME, s.host.TestAddress}
	if here, found := firstLocal(m, split(list), own...); found {
		return usesOwn(here, "MME", s.host.LocalMME, "S11")
	}
	mmes, err := privateAddresses("MME", list)
	if err != nil {
		return err
	}
	if len(mmes) == 0 {
		return errors.New("name the MME's address, for example: hyperion-gateway allow-mme 192.168.1.20")
	}
	var names []string
	for _, mme := range mmes {
		if slices.Contains(s.sgwc.AllowedMME, mme.String()) {
			continue
		}
		names = append(names, mme.String())
		if slices.Contains(own, mme) {
			continue
		}
		if err := cmp.Or(reachable(s.sgwc.PFCPAdvertise, s.sgwc.S11Advertise), s.outsideOwnRanges(netip.PrefixFrom(mme, 32))); err != nil {
			return err
		}
	}
	if len(names) == 0 {
		// The web console may have saved the address without applying it.
		unapplied, err := readyToApply(paths, force)
		if err != nil {
			return err
		}
		if unapplied {
			err = applySettings(paths, true)
		}
		if err == nil {
			fmt.Println("Already allowed.")
		}
		return err
	}
	// The list is part of what identifies the saved sessions, so this change ends
	// them. Look for anything in the way before the file changes.
	if _, err := readyToApply(paths, true); err != nil {
		return err
	}
	if !force {
		if err := noPhones(paths, "allow-mme "+strings.Join(names, " ")); err != nil {
			return err
		}
	}
	if _, err := gatewayui.AddToList(paths.config, "sgw-c", "allowed_mme", names...); err != nil {
		return err
	}
	if err := applySettings(paths, true); err != nil {
		return err
	}
	fmt.Printf("The MME at %s can use this gateway now.\n", strings.Join(names, ", "))
	return nil
}

// outsideOwnRanges refuses addresses that this machine would look for among its
// phones or its own roles instead of on the network.
func (s settings) outsideOwnRanges(peer netip.Prefix) error {
	pool, err := netip.ParsePrefix(s.pgwu.UEPoolPrefix)
	if err != nil {
		return err
	}
	if peer.Overlaps(pool) {
		return fmt.Errorf("%s overlaps the phones' addresses %s, so this gateway could not reach it. Choose other phone addresses: run the installer with --reset and --ue-pool", peer, pool)
	}
	if slices.ContainsFunc(s.host.InternalAddresses, peer.Contains) {
		return fmt.Errorf("%s overlaps the internal addresses of this gateway. Choose others: run the installer with --reset and --internal", peer)
	}
	return nil
}

const disconnectFlag = "--disconnect-phones"

func takeFlag(args []string, name string) (bool, []string) {
	found := false
	var rest []string
	for _, arg := range args {
		if arg == name {
			found = true
		} else {
			rest = append(rest, arg)
		}
	}
	return found, rest
}

// apply restarts the roles with the settings that are now in the files. With
// --check it only reports whether that would work. The installer asks this with
// the programs of a new version before it replaces the old ones.
func apply(paths paths, args []string) error {
	force, args := takeFlag(args, disconnectFlag)
	check, rest := takeFlag(args, "--check")
	if len(rest) != 0 {
		return fmt.Errorf("unknown option %q", rest[0])
	}
	if check {
		_, err := readyToApply(paths, force)
		return err
	}
	if err := applySettings(paths, force); err != nil {
		return err
	}
	fmt.Println("The gateway is running with the current settings.")
	return nil
}

// readyToApply checks the settings and reports whether the saved sessions have
// to go. The controllers keep connected phones across a restart, but only under
// the addresses, APN, DNS servers and rates that the phones were given.
func readyToApply(paths paths, force bool) (fresh bool, err error) {
	s, err := paths.load()
	if err != nil {
		return false, err
	}
	m, err := readMachine()
	if err != nil {
		return false, err
	}
	if err := s.check(m); err != nil {
		return false, err
	}
	for _, role := range []string{"sgw-c", "pgw-c"} {
		matches, err := savedStateMatches(paths, role)
		if err != nil && !force {
			return false, fmt.Errorf("%w\nTo start without the saved sessions: sudo hyperion-gateway apply %s", err, disconnectFlag)
		}
		fresh = fresh || !matches
	}
	if fresh && !force {
		return true, noPhones(paths, "apply")
	}
	return fresh, nil
}

// check finds mistakes that the loaders cannot see, because they read one file at
// a time and know nothing about this machine. The web console edits one role at
// a time as well, so values that two roles share may differ. The roles would
// still look healthy, and the first sign would be a phone without a connection.
func (s settings) check(m machine) error {
	if err := cmp.Or(checkTunnelName(s.pgwu.TunnelName), checkPool(s.pgwu, m)); err != nil {
		return err
	}
	pool := netip.MustParsePrefix(s.pgwu.UEPoolPrefix)
	if slices.ContainsFunc(s.host.InternalAddresses, pool.Contains) {
		return fmt.Errorf("ue_pool_prefix in pgw-u.yaml is %s, which holds internal addresses of this gateway. Phones need addresses of their own", pool)
	}
	// A new pool has to be free. One that phones already use stays, because another
	// network inside it only costs them its addresses.
	if s.pgwu.UEPoolPrefix != s.lastPool && m.overlaps(pool, true) {
		return errPoolTaken(pool)
	}
	for _, peer := range without(slices.Concat(s.sgwc.AllowedMME, s.sgwu.AllowedAccessPeers), s.host.InternalAddresses...) {
		if err := s.outsideOwnRanges(asPrefix(peer)); err != nil {
			return err
		}
	}
	for _, pair := range []struct{ one, value, other, otherValue string }{
		{"s11_advertise in sgw-c.yaml", s.sgwc.S11Advertise, "s11_listen in sgw-c.yaml", host(s.sgwc.S11Listen)},
		{"s5_advertise in sgw-c.yaml", s.sgwc.S5Advertise, "s5_listen in sgw-c.yaml", host(s.sgwc.S5Listen)},
		{"pgw_control in sgw-c.yaml", s.sgwc.PGWControl, "s5_listen in pgw-c.yaml", s.pgwc.S5Listen},
		{"s5_advertise in pgw-c.yaml", s.pgwc.S5Advertise, "s5_listen in pgw-c.yaml", host(s.pgwc.S5Listen)},
		{"apn in pgw-c.yaml", s.pgwc.APN, "apn in pgw-u.yaml", strings.ToLower(s.pgwu.APN)},
		{"ue_pool_prefix in pgw-c.yaml", s.pgwc.UEPoolPrefix, "ue_pool_prefix in pgw-u.yaml", s.pgwu.UEPoolPrefix},
		{"ue_gateway in pgw-c.yaml", s.pgwc.UEGateway, "ue_gateway in pgw-u.yaml", s.pgwu.UEGateway},
		{"pgwu_user_ip in pgw-c.yaml", s.pgwc.PGWUUserIP, "s5_gtpu_listen in pgw-u.yaml", host(s.pgwu.S5GTPUListen)},
		{"sgwu_access_ip in sgw-c.yaml", s.sgwc.SGWUAccessIP, "access_gtpu_listen in sgw-u.yaml", host(s.sgwu.AccessGTPUListen)},
		{"sgwu_core_ip in sgw-c.yaml", s.sgwc.SGWUCoreIP, "core_gtpu_listen in sgw-u.yaml", host(s.sgwu.CoreGTPUListen)},
		{"sgwu_metrics_url in sgw-c.yaml", strings.TrimSuffix(s.sgwc.SGWUMetricsURL, "/"), "management_listen in sgw-u.yaml", "http://" + s.sgwu.ManagementListen},
	} {
		if pair.value != pair.otherValue {
			return fmt.Errorf("%s is %s, but %s is %s. Give both the same value", pair.one, pair.value, pair.other, pair.otherValue)
		}
	}
	for _, list := range []struct {
		name    string
		entries []string
		needs   string
		who     string
	}{
		{"allowed_core_peers in sgw-u.yaml", s.sgwu.AllowedCorePeers, s.pgwc.PGWUUserIP, "the PGW-U"},
		{"allowed_sgwu in pgw-u.yaml", s.pgwu.AllowedSGWU, s.sgwc.SGWUCoreIP, "the SGW-U"},
		{"allowed_sgw in pgw-c.yaml", s.pgwc.AllowedSGW, s.sgwc.S5Advertise, "the SGW-C"},
	} {
		if !allows(list.entries, list.needs) {
			return fmt.Errorf("%s lacks %s, which is the address of %s. Add it again", list.name, list.needs, list.who)
		}
	}
	// These protocols have no way to tell the other side about another port.
	for _, socket := range []struct {
		name, listener string
		port           uint16
	}{
		{"s11_listen in sgw-c.yaml", s.sgwc.S11Listen, 2123}, {"access_gtpu_listen in sgw-u.yaml", s.sgwu.AccessGTPUListen, 2152},
		{"core_gtpu_listen in sgw-u.yaml", s.sgwu.CoreGTPUListen, 2152}, {"s5_gtpu_listen in pgw-u.yaml", s.pgwu.S5GTPUListen, 2152},
	} {
		if netip.MustParseAddrPort(socket.listener).Port() != socket.port {
			return fmt.Errorf("%s is %s, but others always send to port %d", socket.name, socket.listener, socket.port)
		}
	}
	return nil
}

// allows reports whether a list of addresses and networks covers an address.
func allows(entries []string, address string) bool {
	return slices.ContainsFunc(entries, func(entry string) bool { return asPrefix(entry).Overlaps(asPrefix(address)) })
}

func applySettings(paths paths, force bool) error {
	fresh, err := readyToApply(paths, force)
	if err != nil {
		return err
	}
	// The check reads only the start of a file, so it can miss damage further on. A
	// person who accepts that phones are disconnected gets a clean start anyway.
	if fresh || force {
		if _, err := output("systemctl", append([]string{"stop"}, services()...)...); err != nil {
			return err
		}
		if _, err := paths.retireSessions(time.Now(), saving...); err != nil {
			_, _ = output("systemctl", append([]string{"start"}, services()...)...)
			return fmt.Errorf("set the saved sessions aside: %w", err)
		}
	}
	if _, err := output("systemctl", append([]string{"restart"}, services()...)...); err != nil {
		return err
	}
	return waitHealthy(paths)
}

// handBack lets the roles read their settings again after a person replaced a file
// as root, for example with an old copy.
func (p paths) handBack() error {
	uid, gid, failed := p.owner()
	if failed != nil {
		return failed
	}
	for _, name := range append([]string{"host"}, roles...) {
		// The gateway's account can write to this directory, so do not follow links.
		file, err := os.OpenFile(p.role(name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		if info, err := file.Stat(); err != nil || int(info.Sys().(*syscall.Stat_t).Uid) != uid {
			failed = errors.Join(failed, err, file.Chown(uid, gid), file.Chmod(0o640))
		}
		failed = errors.Join(failed, file.Close())
	}
	return failed
}

func services() []string {
	var names []string
	for _, role := range roles {
		names = append(names, "hyperion-gateway@"+role)
	}
	return names
}

// savedStateMatches asks a controller whether it can continue with its saved
// sessions under the current settings.
func savedStateMatches(paths paths, role string) (bool, error) {
	out, err := exec.Command(filepath.Join(paths.programs, role), "--config", paths.role(role), "--check-state").CombinedOutput()
	if err == nil {
		return true, nil
	}
	if strings.Contains(string(out), controlstate.ErrIdentityMismatch.Error()) {
		return false, nil
	}
	return false, fmt.Errorf("check the saved sessions of the %s: %s", strings.ToUpper(role), strings.TrimSpace(string(out)))
}

// forgetOldSessions sets the saved sessions of stopped roles aside if they belong
// to other settings, as apply does. Otherwise a change that was saved but never
// applied would keep the gateway down from the next restart on.
func forgetOldSessions(paths paths) error {
	var stopped []string
	changed := false
	for _, role := range saving {
		if _, err := output("systemctl", "is-active", "hyperion-gateway@"+role); err == nil {
			continue
		}
		if role == "pgw-u" && !slices.Contains(stopped, "pgw-c") {
			continue // a running PGW-C still owns its sessions
		}
		stopped = append(stopped, role)
		if role != "pgw-u" {
			matches, err := savedStateMatches(paths, role)
			changed = changed || err == nil && !matches
		}
	}
	if !changed {
		return nil
	}
	backup, err := paths.retireSessions(time.Now(), stopped...)
	if err == nil {
		fmt.Println("The settings have changed, so phones have to connect again. The old sessions are in " + backup)
	}
	return err
}

// noPhones refuses while phones have a session on the running gateway, and names
// the command that goes ahead. The roles report their counts with some delay, so
// look again before refusing.
func noPhones(paths paths, command string) error {
	ahead := fmt.Sprintf("Nothing was changed. Do it at a quiet time, or go ahead now with:\n  sudo hyperion-gateway %s %s", command, disconnectFlag)
	for attempt := 0; ; attempt++ {
		fleet, err := gatewayui.Status(context.Background(), paths.config)
		if err != nil {
			return err
		}
		sessions, counted, running := 0, false, false
		for _, role := range fleet {
			if count, known := role.ActiveSessions(); known {
				sessions, counted = max(sessions, count), true
			} else if _, err := output("systemctl", "is-active", "hyperion-gateway@"+role.Role); err == nil {
				running = true // but not at the address in its file
			}
		}
		if sessions == 0 && (counted || !running) {
			return nil
		}
		if attempt == 5 && sessions == 0 {
			return errors.New("the running gateway does not answer at the addresses in its settings, so phones may be connected.\n" + ahead)
		} else if attempt == 5 {
			return fmt.Errorf("phones are connected (sessions: %d), and the new settings only work for new connections.\n%s", sessions, ahead)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func waitHealthy(paths paths) error {
	loop := crashLoop{}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		fleet, err := gatewayui.Status(context.Background(), paths.config)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(fleet, func(role gatewayui.RoleStatus) bool { return !role.Healthy }) {
			return nil
		}
		if time.Now().After(deadline) || loop.seen(fleet) {
			return fmt.Errorf("%w after the restart. See: sudo hyperion-gateway status", errNotHealthy)
		}
	}
}

var saving = []string{"sgw-c", "pgw-c", "pgw-u"} // the roles with saved sessions

// retireSessions moves the saved sessions of stopped roles aside. The restart
// counters stay, so that an MME notices that its sessions are gone (TS 23.007
// clause 18).
func (p paths) retireSessions(now time.Time, roles ...string) (string, error) {
	backup := filepath.Join(p.state, "previous-"+now.Format("20060102-150405"))
	// The roles have to pass through the outer directory.
	if err := errors.Join(os.MkdirAll(p.state, 0o755), os.MkdirAll(backup, 0o700)); err != nil {
		return "", err
	}
	uid, gid, err := p.owner()
	if err != nil {
		return "", err
	}
	for _, role := range roles {
		current, old := filepath.Join(p.state, role), filepath.Join(backup, role)
		if err := os.Rename(current, old); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		const counter = "state.wal.recovery"
		value, err := restartCounter(filepath.Join(old, counter))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		if err := os.Mkdir(current, 0o700); err != nil {
			return "", err
		}
		if err := os.Chown(current, uid, gid); err != nil {
			return "", err
		}
		if err := writeFile(filepath.Join(current, counter), fmt.Appendln(nil, value), 0o600, uid, gid); err != nil {
			return "", err
		}
	}
	return backup, nil
}

// restartCounter reads a counter that a role saved. The role's account owns the
// file, and the copy goes back to that account, so take nothing but a number
// from a plain file: root must not hand over what a link points to.
func restartCounter(path string) (uint8, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 16))
	if err != nil {
		return 0, err
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 8)
	if err != nil {
		return 0, fmt.Errorf("%s does not hold a restart counter", path)
	}
	return uint8(value), nil
}

// retire moves the settings aside as well, for a new start.
func (p paths) retire(now time.Time) (string, error) {
	backup, err := p.retireSessions(now, saving...)
	if err != nil {
		return "", err
	}
	old := filepath.Join(backup, "config")
	if err := os.Mkdir(old, 0o700); err != nil {
		return "", err
	}
	files, err := filepath.Glob(filepath.Join(p.config, "*.yaml*"))
	if err != nil {
		return "", err
	}
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		if err := writeFile(filepath.Join(old, filepath.Base(file)), raw, 0o600, 0, 0); err != nil {
			return "", err
		}
		if err := os.Remove(file); err != nil {
			return "", err
		}
	}
	return backup, nil
}
