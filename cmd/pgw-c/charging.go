package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/s6b"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func chargingMaintenance(configPath string, initialize bool, destination string, keepPolicy, keepSwitch, v6Reader bool) error {
	cfg, err := config.LoadPGWC(configPath)
	if err != nil {
		return err
	}
	if cfg.StateFile == "" || (initialize && destination != "") {
		return errors.New("select one charging maintenance operation and configure a PGW-C state_file")
	}
	identity, err := pgwcStateIdentity(cfg)
	if err != nil {
		return err
	}
	if initialize {
		if !cfg.DurableChargingIDs {
			return errors.New("enable durable_charging_ids in the commissioning configuration")
		}
		// Take the same exclusive session ownership fence as the service and
		// refuse to originate a new ledger for already-assigned live bearers.
		w, live, err := session.OpenWAL(cfg.StateFile, cfg.StateWALMaxBytes, identity, cfg.RecoveryCounter)
		if err != nil {
			return err
		}
		defer w.Close()
		if session.HasAssignedChargingIDs(live) {
			return errors.New("restore the original charging ledger for live assigned bearers")
		}
		return charging.Provision(cfg.StateFile+".charging", identity)
	}
	if !v6Reader && !controlstate.IPv4ControlAddresses(append([]string{cfg.S5Listen, cfg.S5Advertise}, cfg.AllowedSGW...)...) {
		return errors.New("IPv4 predecessor requires a coordinated drain and --export-ipv4-control-state; use --export-0917-command-wal only for the IPv6-capable 0917b41 reader")
	}
	export := session.WriteLegacyChargingWAL
	if keepPolicy {
		export = session.WritePreMarkerWAL
	}
	if keepSwitch {
		export = session.WritePreCommandWAL
	}
	if v6Reader {
		export = session.WriteIPv6PreCommandWAL
	}
	n, err := export(cfg.StateFile, destination, cfg.StateWALMaxBytes, identity)
	if err == nil {
		fmt.Fprintf(os.Stdout, "Legacy PGW-C journal validated with %d live sessions.\n", n)
	}
	return err
}

func exportPreSubscribedRate(path, destination string) error {
	cfg, err := config.LoadPGWC(path)
	if err != nil {
		return err
	}
	if cfg.StateFile == "" {
		return errors.New("source config requires a PGW-C state file")
	}
	if cfg.Gx != nil {
		return errors.New("managed policy requires --export-pre-subscribed-rate-state")
	}
	for _, suffix := range []string{".gx", ".gx.lock"} {
		if _, err := os.Lstat(cfg.StateFile + suffix); !errors.Is(err, os.ErrNotExist) {
			return errors.New("existing Gx owner requires the original managed configuration and paired export")
		}
	}
	identity, err := pgwcStateIdentity(cfg)
	if err != nil {
		return err
	}
	n, err := session.WritePreSubscribedRateWAL(cfg.StateFile, destination, cfg.StateWALMaxBytes, identity)
	if err == nil {
		fmt.Printf("Previous-reader PGW-C journal validated with %d retained sessions.\n", n)
	}
	return err
}

// exportPreWLAN projects only the session journal. Its owner identity and
// companion formats match the immediate pre-WLAN reader.
func exportPreWLAN(configPath, destination string) (int, error) {
	cfg, err := config.LoadPGWC(configPath)
	if err != nil {
		return 0, err
	}
	if cfg.StateFile == "" {
		return 0, errors.New("source config requires a PGW-C state file")
	}
	if err := controlstate.RequireRollbackOwner(cfg.StateFile); err != nil {
		return 0, err
	}
	id, err := pgwcStateIdentity(cfg)
	if err != nil {
		return 0, err
	}
	if cfg.S6b != nil {
		n := 0
		err = s6b.WithDrained(*cfg.S6b, cfg.StateFile+".s6b", cfg.StateWALMaxBytes, id, func() error {
			var e error
			n, e = session.WritePreNon3GPPWAL(cfg.StateFile, destination, cfg.StateWALMaxBytes, id)
			return e
		})
		return n, err
	}
	if _, e := os.Lstat(cfg.StateFile + ".s6b"); !errors.Is(e, os.ErrNotExist) {
		return 0, errors.New("use the original S6b configuration to verify drained private bindings")
	}
	return session.WritePreNon3GPPWAL(cfg.StateFile, destination, cfg.StateWALMaxBytes, id)
}
