package main

import (
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"path/filepath"
	"reflect"
	"slices"
)

func exportIPv4Control(srcConfig, targetConfig, dest string) error {
	src, err := config.LoadSGWC(srcConfig)
	if err != nil {
		return err
	}
	dst, err := config.LoadSGWC(targetConfig)
	if err != nil {
		return err
	}
	return exportSGWControl(src, dst, dest)
}

func exportSGWControl(src, dst config.SGWC, dest string) error {
	all := []string{dst.S5Listen, dst.S5Advertise, dst.S11Listen, dst.S11Advertise, dst.PGWControl}
	all = append(all, dst.AllowedMME...)
	all = append(all, dst.AllowedPGWControlPeers...)
	var fromRoutes, toRoutes []string
	for _, r := range src.PGWRoutes {
		fromRoutes = append(fromRoutes, r.APN)
	}
	for _, r := range dst.PGWRoutes {
		toRoutes = append(toRoutes, r.APN)
		all = append(all, r.Address)
	}
	slices.Sort(fromRoutes)
	slices.Sort(toRoutes)
	if src.StateFile == "" || dst.StateFile == "" || !controlstate.IPv4ControlAddresses(all...) || !slices.Equal(fromRoutes, toRoutes) || dst.PGWRestartNotification && !src.PGWRestartNotification {
		return errors.New("requires durable matching APNs, provisioned recovery ownership and IPv4-only target controls")
	}
	equivalent := src
	equivalent.StateFile = dst.StateFile
	equivalent.S5Listen = dst.S5Listen
	equivalent.S5Advertise = dst.S5Advertise
	equivalent.S11Listen = dst.S11Listen
	equivalent.S11Advertise = dst.S11Advertise
	equivalent.PGWControl = dst.PGWControl
	equivalent.PGWRoutes = dst.PGWRoutes
	if (len(src.AllowedPGWControlPeers) == 0) != (len(dst.AllowedPGWControlPeers) == 0) {
		return errors.New("rollback target must preserve explicit PGW control policy")
	}
	equivalent.AllowedPGWControlPeers = dst.AllowedPGWControlPeers
	equivalent.AllowedMME = dst.AllowedMME
	equivalent.PGWRestartNotification = dst.PGWRestartNotification
	if dst.MMEDedicatedBearerDelete && !src.MMEDedicatedBearerDelete {
		return errors.New("rollback cannot enable MME dedicated bearer deletion")
	}
	equivalent.MMEDedicatedBearerDelete = dst.MMEDedicatedBearerDelete
	if dst.HSSSubscribedAPNAMBR && !src.HSSSubscribedAPNAMBR {
		return errors.New("rollback cannot enable subscribed APN-AMBR commands")
	}
	equivalent.HSSSubscribedAPNAMBR = dst.HSSSubscribedAPNAMBR
	// Path failure release is runtime policy with no state of its own, and a
	// predecessor's strict decoder does not know the key.
	equivalent.PathFailureReleaseAfter = dst.PathFailureReleaseAfter
	// The restored-state guard keeps only a heartbeat beside the state,
	// which a predecessor ignores.
	equivalent.RestoredStateAfter = dst.RestoredStateAfter
	// Indirect forwarding tunnels are not journaled either.
	equivalent.IndirectForwarding = dst.IndirectForwarding
	equivalent.ChangeNotification = dst.ChangeNotification
	equivalent.SuspendNotification = dst.SuspendNotification
	equivalent.TraceDirectory = dst.TraceDirectory
	equivalent.FQCSID = dst.FQCSID
	equivalent.BearerResourceCommand = dst.BearerResourceCommand
	equivalent.OverloadControl = dst.OverloadControl
	if !reflect.DeepEqual(equivalent, dst) {
		return errors.New("source and rollback config differ beyond control transport, PDN path addresses or state path")
	}
	old, err := sgwcStateIdentity(src)
	if err != nil {
		return err
	}
	newID, err := sgwcStateIdentity(dst)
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
			".peers": {Write: func(from, to string) error {
				return recoverystate.ExportIPv4Peers(from, to, min(limit, 64<<20), sgwPeerIdentity(old), sgwPeerIdentity(newID))
			}},
			".g5": {Optional: !src.HSSSubscribedAPNAMBR, Write: func(from, to string) error {
				return gateway.ExportDrainedG5Ledger(from, to, old, newID)
			}},
			".g6": {Optional: !src.MMEDedicatedBearerDelete, Write: func(from, to string) error {
				return gateway.ExportDrainedCommandLedger(from, to, old, newID)
			}},
			".prn": {Optional: !src.PGWRestartNotification, Write: func(from, to string) error {
				return recoverystate.ExportDrainedNotifications(from, to, min(limit, 64<<20), prnIdentity(old), prnIdentity(newID))
			}},
			".usage": {Write: func(from, to string) error {
				return usagereport.ExportDrainedLedger(from, to, limit, controlstate.RoleIdentity(old, "sgwc-pfcp-usage-v1"), controlstate.RoleIdentity(newID, "sgwc-pfcp-usage-v1"))
			}},
		}
		return controlstate.ExportControlDirectory(src.StateFile, dest, filepath.Base(dst.StateFile), files)
	})
}
func sgwPeerIdentity(owner []byte) []byte {
	return controlstate.RoleIdentity(owner, "sgwc-peer-recovery-v1")
}
