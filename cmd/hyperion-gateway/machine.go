package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// machine is what the setup needs to know about this host's IPv4 network.
type machine struct {
	addresses []hostAddress
	routes    []netip.Prefix // to other networks, except default routes and the phones' tunnel
	routers   []netip.Addr
	outbound  netip.Addr // source address towards the internet
}

type hostAddress struct {
	addr      netip.Addr
	subnet    netip.Prefix
	link      string
	mtu       int
	up        bool
	loopback  bool
	tunnel    bool // point-to-point, such as a VPN
	temporary bool // assigned by DHCP
}

func readMachine() (machine, error) {
	addresses, err := output("ip", "-4", "-j", "addr", "show")
	if err != nil {
		return machine{}, err
	}
	routes, err := output("ip", "-4", "-j", "route", "show", "table", "all")
	if err != nil {
		return machine{}, err
	}
	// Without a default route this fails, and there is no outbound address.
	outbound, _ := output("ip", "-4", "-j", "route", "get", "1.1.1.1")
	return parseMachine(addresses, routes, outbound)
}

func parseMachine(addresses, routes, outbound []byte) (machine, error) {
	var m machine
	var links []struct {
		Name      string   `json:"ifname"`
		Flags     []string `json:"flags"`
		MTU       int      `json:"mtu"`
		Addresses []struct {
			Local   netip.Addr `json:"local"`
			Bits    int        `json:"prefixlen"`
			Dynamic bool       `json:"dynamic"`
		} `json:"addr_info"`
	}
	if err := decodeIP(addresses, &links); err != nil {
		return m, fmt.Errorf("read this machine's addresses: %w", err)
	}
	for _, link := range links {
		for _, a := range link.Addresses {
			if !a.Local.Is4() || a.Bits < 0 || a.Bits > 32 {
				continue
			}
			m.addresses = append(m.addresses, hostAddress{
				addr: a.Local, subnet: netip.PrefixFrom(a.Local, a.Bits).Masked(), link: link.Name, mtu: link.MTU,
				up: slices.Contains(link.Flags, "UP"), loopback: slices.Contains(link.Flags, "LOOPBACK"), tunnel: slices.Contains(link.Flags, "POINTOPOINT"), temporary: a.Dynamic,
			})
		}
	}
	var table []struct {
		Type        string     `json:"type"`
		Destination string     `json:"dst"`
		Gateway     netip.Addr `json:"gateway"`
		Device      string     `json:"dev"`
	}
	if err := decodeIP(routes, &table); err != nil {
		return m, fmt.Errorf("read this machine's routes: %w", err)
	}
	for _, route := range table {
		// Local, broadcast and blackhole routes lead to no other network.
		if route.Type != "" && route.Type != "unicast" || tunnelName.MatchString(route.Device) {
			continue
		}
		if route.Gateway.Is4() {
			m.routers = append(m.routers, route.Gateway)
		}
		if route.Destination == "default" {
			continue
		}
		prefix, err := netip.ParsePrefix(route.Destination)
		if err != nil {
			address, err := netip.ParseAddr(route.Destination)
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(address, address.BitLen())
		}
		// VPN clients split the default route in two halves.
		if prefix.Bits() > 1 {
			m.routes = append(m.routes, prefix.Masked())
		}
	}
	var chosen []struct {
		Source netip.Addr `json:"prefsrc"`
	}
	if err := decodeIP(outbound, &chosen); err == nil && len(chosen) == 1 {
		m.outbound = chosen[0].Source
	}
	return m, nil
}

// decodeIP reads the output of "ip -j", which is empty when nothing matches.
func decodeIP(raw []byte, into any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	return json.Unmarshal(raw, into)
}

func (m machine) find(address netip.Addr) (hostAddress, bool) {
	i := slices.IndexFunc(m.addresses, func(a hostAddress) bool { return a.addr == address })
	if i < 0 {
		return hostAddress{}, false
	}
	return m.addresses[i], true
}

// onCard reports whether an interface other than the loopback one has address. It
// may be on both.
func (m machine) onCard(address netip.Addr) bool {
	return slices.ContainsFunc(m.addresses, func(a hostAddress) bool { return a.addr == address && !a.loopback })
}

// local reports whether address belongs to this machine.
func (m machine) local(address netip.Addr) bool {
	_, found := m.find(address)
	return found || address.IsLoopback()
}

// containerLinks are bridges and tunnels of software on this machine. No
// eNodeB is reached through them. Docker names its bridges br- and an ID, while
// a person's own bridge may be called br-lan.
var containerLinks = regexp.MustCompile(`^(br-[0-9a-f]{12}$|cali|cni|docker|flannel|hyperion|incusbr|lxc|lxdbr|ogstun|podman|veth|virbr)`)

// radioAddresses lists the addresses at which eNodeBs and MMEs on the network
// could reach this machine, best first: the private address on the way to the
// internet, then other private ones, and VPNs last.
func (m machine) radioAddresses() []hostAddress {
	rank := func(a hostAddress) int {
		switch {
		case !a.up || a.loopback || !a.addr.IsPrivate():
			return 0
		case a.addr == m.outbound && !a.tunnel:
			return 4
		case containerLinks.MatchString(a.link):
			return 0
		case !a.tunnel:
			return 3
		case a.addr == m.outbound:
			return 2
		default:
			return 1
		}
	}
	usable := slices.DeleteFunc(slices.Clone(m.addresses), func(a hostAddress) bool { return rank(a) == 0 })
	slices.SortStableFunc(usable, func(a, b hostAddress) int { return rank(b) - rank(a) })
	return usable
}

// overlaps reports whether prefix is in use on this machine's network. Routes
// wider than /16 say little about one small range inside them, so a caller that
// finds nothing better can ignore them.
func (m machine) overlaps(prefix netip.Prefix, ignoreWide bool) bool {
	used := slices.Clone(m.routes)
	for _, router := range m.routers {
		used = append(used, netip.PrefixFrom(router, 32))
	}
	for _, a := range m.addresses {
		if !a.loopback && !tunnelName.MatchString(a.link) {
			used = append(used, a.subnet, netip.PrefixFrom(a.addr, 32))
		}
	}
	return slices.ContainsFunc(used, func(other netip.Prefix) bool {
		return other.Overlaps(prefix) && !(ignoreWide && other.Bits() < 16)
	})
}

// cutOffBy reports whether the phones' tunnel would take this machine's own
// connections away. The most specific route wins, so the tunnel takes over a
// network as large as the pool or larger, and a router whose own network is not
// smaller than the pool. A smaller network inside the pool stays reachable.
func (m machine) cutOffBy(pool netip.Prefix, tunnel netip.Addr) bool {
	return slices.ContainsFunc(m.routes, func(network netip.Prefix) bool {
		return network.Overlaps(pool) && network.Bits() <= pool.Bits() && network.Bits() >= 16
	}) || slices.ContainsFunc(m.routers, func(router netip.Addr) bool {
		return router == tunnel || pool.Contains(router) && !slices.ContainsFunc(m.routes, func(network netip.Prefix) bool {
			return network.Contains(router) && network.Bits() > pool.Bits()
		})
	})
}

func output(name string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	cmd := exec.Command(name, args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = err.Error()
		}
		return out, fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), detail)
	}
	return out, nil
}
