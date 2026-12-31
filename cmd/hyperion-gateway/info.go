package main

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const (
	passwordFile = "/var/lib/hyperion-gateway-ui/admin-password"
)

// info prints what a person enters elsewhere to use this gateway. It reads the
// live configuration, so it stays right after changes in the web console.
func info(paths paths, args []string) error {
	s, err := paths.load()
	if err != nil {
		return err
	}
	if len(args) == 1 {
		switch args[0] {
		case "open5gs":
			fmt.Print(open5gsSettings(s))
			return nil
		case "hyperion-mme":
			fmt.Print(hyperionSettings(s))
			return nil
		case "vectorcore":
			fmt.Print(vectorcoreSettings(s))
			return nil
		}
	}
	if len(args) != 0 {
		return fmt.Errorf("unknown MME %q. Use open5gs, hyperion-mme or vectorcore, for example: hyperion-gateway info open5gs", strings.Join(args, " "))
	}
	m, err := readMachine()
	if err != nil {
		return err
	}
	// Keep the password out of logs and redirected output.
	password := "sudo cat " + passwordFile
	if out, err := os.Stdout.Stat(); err == nil && out.Mode()&os.ModeCharDevice != 0 {
		if raw, err := os.ReadFile(passwordFile); err == nil {
			password = strings.TrimSpace(string(raw))
		}
	}
	card(os.Stdout, s, m, password)
	if changed := unapplied(paths); changed != "" {
		fmt.Printf("\nNote: %s\n", changed)
	}
	return nil
}

// card writes the connection details for a terminal of 80 columns.
func card(w io.Writer, s settings, m machine, password string) {
	section := func(title string) { fmt.Fprintf(w, "\n%s\n", title) }
	row := func(label string, lines ...string) {
		for _, line := range lines {
			fmt.Fprintf(w, "  %-22s %s\n", label, line)
			label = ""
		}
	}
	apn, s1u, onNetwork := s.pgwc.APN, host(s.sgwu.AccessGTPUListen), onNetwork(s)

	section("YOUR MME")
	row("SGW address (S11)", s.sgwc.S11Advertise+", UDP port 2123")
	row("PGW address", s.pgwc.S5Advertise+fmt.Sprintf(", for APN %q", apn), "It is internal and does not answer a ping.")
	if onNetwork {
		row("The MME's S11 address", s.host.LocalMME.String()+", if the MME runs on this machine",
			"An MME on another machine keeps its own address.", "Allow it: sudo hyperion-gateway allow-mme ADDRESS")
	} else {
		row("The MME's S11 address", s.host.LocalMME.String())
	}
	if others := without(s.sgwc.AllowedMME, s.host.LocalMME, s.host.TestAddress); len(others) != 0 {
		row("Allowed MMEs", others...)
	}
	row("Settings to paste", "sudo hyperion-gateway info open5gs", "sudo hyperion-gateway info hyperion-mme", "sudo hyperion-gateway info vectorcore")
	row("No MME yet?", "github.com/lodestarnetworks/hyperion-mme, or Open5GS")

	section("YOUR HSS")
	row("APN", apn+", the same as on the phone")
	row("PDN type", "IPv4, with QCI 9")
	row("Leave empty", "static IP address, PGW address")
	row("No HSS yet?", "github.com/lodestarnetworks/hyperion-hss, or Open5GS")

	section("YOUR eNodeB")
	if onNetwork {
		row("MME address", s1u+", if the MME runs on this machine,", "or else the MME's own address. SCTP port 36412")
	} else {
		row("MME address", "your MME's address, SCTP port 36412")
	}
	row("PLMN and TAC", "the same as in your MME")
	if onNetwork {
		row("S1-U gateway", s1u+", UDP port 2152", "The MME tells the eNodeB. You do not enter it.")
		allowed := without(s.sgwu.AllowedAccessPeers, s.host.TestAddress, s.host.LocalENodeB)
		if len(allowed) == 0 {
			allowed = []string{"none yet"}
		}
		row("Allowed eNodeBs", append(allowed, "Others: sudo hyperion-gateway allow-enodeb ADDRESS")...)
	} else {
		row("S1-U gateway", s1u, "Only software on this machine can reach it, because", "the machine has no private network address.")
	}
	row("On this machine", "eNodeB software uses "+s.host.LocalENodeB.String()+" for S1-U (GTP)", "and "+s1u+" for S1 signalling")

	section("PHONES")
	row("Addresses", s.pgwc.UEPoolPrefix)
	row("DNS servers", strings.Join(s.pgwc.DNSIPv4, ", "))
	row("Speed limit", fmt.Sprintf("%d Mbit/s down, %d Mbit/s up", s.pgwc.APNProfiles[0].APNAMBRDownlinkBPS/1e6, s.pgwc.APNProfiles[0].APNAMBRUplinkBPS/1e6),
		"or the rate in the HSS profile, if lower")
	if s.host.NAT {
		row("Internet access", "through this machine's address (NAT)")
	} else {
		row("Internet access", "routed: your router needs a route for", s.pgwc.UEPoolPrefix+" to this machine")
	}

	section("WEB CONSOLE")
	console := fmt.Sprintf("127.0.0.1:%d", s.host.ConsolePort)
	row("On this machine", "http://"+console+"/")
	server := "THIS-MACHINE"
	if onNetwork {
		server = s1u
	} else if m.outbound.IsValid() {
		server = m.outbound.String()
	}
	row("From another computer", fmt.Sprintf("ssh -N -L %d:%s USER@%s", s.host.ConsolePort, console, server), "then open http://"+console+"/")
	row("Password", password)

	section("LATER")
	row("See this again", "sudo hyperion-gateway info")
	row("Check the gateway", "sudo hyperion-gateway status", "sudo hyperion-gateway test")
	row("Change settings", "Use the web console or edit /etc/hyperion-gateway,", "then run: sudo hyperion-gateway apply")
	row("Remove", "sudo /usr/local/libexec/hyperion-gateway/uninstall.sh")

	if warning := addressWarning(s, m); warning != "" {
		fmt.Fprintf(w, "\nNote: %s\n", warning)
	}
}

// onNetwork reports whether MMEs and eNodeBs on other machines can reach the
// gateway, or only software on this one.
func onNetwork(s settings) bool { return host(s.sgwu.AccessGTPUListen) != s.sgwu.PFCPAdvertise }

// missingAddress names an address for MMEs or eNodeBs that this machine has lost.
func missingAddress(s settings, m machine) string {
	for _, listener := range []string{s.sgwu.AccessGTPUListen, s.sgwc.S11Listen} {
		if _, present := m.find(netip.MustParseAddrPort(listener).Addr()); !present && onNetwork(s) {
			return host(listener)
		}
	}
	return ""
}

func addressWarning(s settings, m machine) string {
	if lost := missingAddress(s, m); lost != "" {
		return fmt.Sprintf("This machine no longer has the address %s, so eNodeBs and\nMMEs cannot reach the gateway. Give this machine that address again, or run the\ninstaller with --reset to start over with the new one.", lost)
	}
	address := netip.MustParseAddrPort(s.sgwu.AccessGTPUListen).Addr()
	if at, _ := m.find(address); at.temporary {
		return fmt.Sprintf("%s was assigned by DHCP and can change. Reserve it for this\nmachine in your router. Your MME, your eNodeB and this gateway rely on it.", address)
	}
	return ""
}

// host returns the address of a listener that the loader has already checked.
func host(listener string) string {
	return netip.MustParseAddrPort(listener).Addr().String()
}

func without(list []string, addresses ...netip.Addr) []string {
	return slices.DeleteFunc(slices.Clone(list), func(entry string) bool {
		return slices.ContainsFunc(addresses, func(a netip.Addr) bool { return a.String() == entry })
	})
}

func open5gsSettings(s settings) string {
	return fmt.Sprintf(`# For an Open5GS MME on this machine. In /etc/open5gs/mme.yaml, change these
# addresses, keep the rest, and restart open5gs-mmed. An MME on another machine
# uses its own address in place of the first two.
mme:
  s1ap:
    server:
      - address: %s   # for your eNodeB
  gtpc:
    server:
      - address: %s
    client:
      sgwc:
        - address: %s
      smf:
        - address: %s   # Open5GS calls the PGW "smf"
`, host(s.sgwu.AccessGTPUListen), s.host.LocalMME, s.sgwc.S11Advertise, s.pgwc.S5Advertise)
}

func vectorcoreSettings(s settings) string {
	return fmt.Sprintf(`# For a VectorCore MME on this machine. In /opt/vectorcore/etc/mme.yaml, change
# these values, keep the rest, and restart vectorcore-mme. An MME on another
# machine uses its own address in "s11".
s11:
  bind_address: "%s"
gateway_selection:
  dns:
    enabled: false   # use the two addresses below
  sgw:
    sgw_address: "%s"
  pgw:
    pgw_address: "%s"
`, s.host.LocalMME, s.sgwc.S11Listen, s.pgwc.S5Listen)
}

func hyperionSettings(s settings) string {
	return fmt.Sprintf(`For a Hyperion MME on this machine. In /etc/hyperion-mme/config.json, change
these values, keep the rest, and restart hyperion-mme. For an MME on another
machine, leave out "network".

{
  "network": {
    "s1_addresses": [%q],
    "s11_address": %q
  },
  "gateways": {
    "sgw": [{"name": "hyperion-sgw", "address": %q}],
    "pgw": [{"name": "hyperion-pgw", "address": %q}]
  }
}
`, host(s.sgwu.AccessGTPUListen), s.host.LocalMME, s.sgwc.S11Advertise, s.pgwc.S5Advertise)
}
