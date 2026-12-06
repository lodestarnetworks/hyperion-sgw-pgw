package main

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/charging"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/peerstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"net/netip"
	"path/filepath"
	"reflect"
)

func exportIPv4Control(srcConfig, targetConfig, dest string) error {
	src, err := config.LoadPGWC(srcConfig)
	if err != nil {
		return err
	}
	dst, err := config.LoadPGWC(targetConfig)
	if err != nil {
		return err
	}
	return exportPGWControl(src, dst, dest)
}
func exportPGWControl(src, dst config.PGWC, dest string) error {
	all := append([]string{dst.S5Listen, dst.S5Advertise}, dst.AllowedSGW...)
	if src.StateFile == "" || dst.StateFile == "" || !controlstate.IPv4ControlAddresses(all...) {
		return errors.New("requires durable matched config and IPv4-only target S5-C")
	}
	equivalent := src
	equivalent.StateFile = dst.StateFile
	equivalent.S5Listen = dst.S5Listen
	equivalent.S5Advertise = dst.S5Advertise
	equivalent.AllowedSGW = dst.AllowedSGW
	if dst.MMEDedicatedBearerDelete && !src.MMEDedicatedBearerDelete {
		return errors.New("rollback cannot enable MME dedicated bearer deletion")
	}
	equivalent.MMEDedicatedBearerDelete = dst.MMEDedicatedBearerDelete
	// Path failure release is runtime policy with no state of its own, and a
	// predecessor's strict decoder does not know the key.
	equivalent.PathFailureReleaseAfter = dst.PathFailureReleaseAfter
	// The restored-state guard keeps only a heartbeat beside the state,
	// which a predecessor ignores.
	equivalent.RestoredStateAfter = dst.RestoredStateAfter
	// What UEs asked of the P-CSCF is kept in memory only.
	equivalent.PCSCFRestoration = dst.PCSCFRestoration
	equivalent.SuspendNotification = dst.SuspendNotification
	equivalent.TraceDirectory = dst.TraceDirectory
	equivalent.FQCSID = dst.FQCSID
	equivalent.BearerResourceCommand = dst.BearerResourceCommand
	// The export needs a drained PGW-C, so no S2a/S2b PDN connection is
	// left, and a predecessor's strict decoder does not know the key.
	equivalent.AllowedEPDG = dst.AllowedEPDG
	equivalent.AllowedTWAN = dst.AllowedTWAN
	// Older readers have no pool inventory or Gx bearer-loss/charging AVPs.
	// The drained projection still compares actual pools and Diameter owners.
	if dst.PoolOwnership == nil {
		equivalent.PoolOwnership = nil
	}
	if src.Gx != nil && dst.Gx != nil {
		peer := *src.Gx
		if !dst.Gx.ReportBearerLoss {
			peer.ReportBearerLoss = false
		}
		if !dst.Gx.SendInitialEUTRANLocation {
			peer.SendInitialEUTRANLocation = false
		}
		if !dst.Gx.ReportLocation {
			peer.ReportLocation = false
		}
		if dst.Gx.ChargingAddress == "" {
			peer.ChargingAddress = ""
		}
		equivalent.Gx = &peer
	}
	if !reflect.DeepEqual(equivalent, dst) {
		return errors.New("source and rollback config differ beyond control transport or state path")
	}
	old, err := pgwcStateIdentity(src)
	if err != nil {
		return err
	}
	newID, err := pgwcStateIdentity(dst)
	if err != nil {
		return err
	}
	limit := src.StateWALMaxBytes
	if err := controlstate.RequireRollbackOwner(src.StateFile); err != nil {
		return err
	}
	return session.WithDrainedControlWAL(src.StateFile, limit, old, func(w *controlstate.Journal) error {
		files := map[string]controlstate.RollbackFile{
			"":          {Write: func(_, to string) error { return w.WriteRollbackJournal(to, newID, [][]byte{}) }},
			".recovery": {Write: controlstate.WriteRollbackRecovery},
			".s5-peers": {Write: func(from, to string) error {
				return peerstate.ExportIPv4Peers(from, to, min(limit, 64<<20), peerstate.Identity(old), peerstate.Identity(newID))
			}},
			".charging": {Optional: !src.DurableChargingIDs, Write: func(from, to string) error { return charging.ExportReserved(from, to, old, newID) }},
		}
		if src.Gx != nil {
			files[".gx"] = controlstate.RollbackFile{Write: func(from, to string) error {
				return gx.ExportDrainedPolicy(*src.Gx, from, to, limit, src.MaxSessions, old, newID)
			}}
		}
		addUsage := func(suffix, tag string) {
			files[suffix] = controlstate.RollbackFile{Write: func(from, to string) error {
				return usagereport.ExportDrainedLedger(from, to, limit, controlstate.RoleIdentity(old, tag), controlstate.RoleIdentity(newID, tag))
			}}
		}
		if len(src.Workers) == 0 {
			addUsage(".usage", "pgwc-pfcp-usage-v1")
		} else {
			for _, worker := range src.Workers {
				a, e := netip.ParseAddr(worker.PGWUUserIP)
				if e != nil {
					return e
				}
				key := a.String()
				addUsage(".usage."+key, "pgwc-worker-usage-v1:"+key)
			}
		}
		return controlstate.ExportControlDirectory(src.StateFile, dest, filepath.Base(dst.StateFile), files)
	})
}
