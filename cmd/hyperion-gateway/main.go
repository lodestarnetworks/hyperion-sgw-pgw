// Command hyperion-gateway sets up and looks after the four gateway roles on
// one Linux machine. The installer runs it first; operators use it afterwards.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

var version = "dev"

const usage = `Usage: hyperion-gateway COMMAND

  info                      what to enter in your MME, HSS and eNodeB
  info open5gs              the same as settings to paste into an Open5GS MME
  info hyperion-mme         the same for a Hyperion MME
  info vectorcore           the same for a VectorCore MME
  status                    health of the four gateway roles
  test                      attach a simulated phone and reach the internet
  allow-mme ADDRESS         accept an MME on another machine
  allow-enodeb ADDRESS      accept an eNodeB outside this machine's network
  apply                     start using settings you changed
  version                   print the installed version
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		fmt.Fprintln(os.Stderr, "hyperion-gateway:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	installed := paths{
		config: "/etc/hyperion-gateway", secrets: "/etc/hyperion-gateway-secrets",
		state: "/var/lib/hyperion-gateway", programs: "/usr/local/libexec/hyperion-gateway", account: "hyperion-gateway",
	}
	// In a new build the roles' programs are beside this one.
	if self, err := os.Executable(); err == nil {
		if _, err := os.Stat(filepath.Join(filepath.Dir(self), "sgw-c")); err == nil {
			installed.programs = filepath.Dir(self)
		}
	}
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	command, args := args[0], args[1:]
	switch command {
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	case "version", "--version":
		fmt.Println(version)
		return nil
	}
	if command == "tunnel-up" { // part of the PGW-U service, which is not root
		return tunnelUp(installed)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("run this with sudo: sudo hyperion-gateway %s", command)
	}
	switch command {
	case "status":
		flags := flag.NewFlagSet("status", flag.ContinueOnError)
		wait := flags.Duration("wait", 0, "how long to wait for all roles to become healthy")
		if err := flags.Parse(args); err != nil {
			return err
		}
		return status(installed, *wait)
	case "info":
		return info(installed, args)
	case "test":
		return test(installed)
	case "allow-mme":
		return allowMME(installed, args)
	case "allow-enodeb":
		return allowENodeB(installed, args)
	case "apply":
		return apply(installed, args)
	case "setup":
		return setup(installed, args)
	case "host-up":
		return hostUp(installed)
	case "host-down":
		return hostDown(installed)
	}
	return fmt.Errorf("unknown command %q. See: hyperion-gateway help", command)
}
