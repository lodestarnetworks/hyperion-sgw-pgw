package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/cdr"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// sgwRecords connects the SGW-CDR recorder (TS 32.251 clause 5.1.2.2.2) to
// the SGW-C: PDN starts and location changes from the gateway, usage from
// the SGW-U reports, QoS changes and ends from the session store.
type sgwRecords struct {
	recorder *cdr.Recorder
	gateway  atomic.Pointer[gateway.Gateway]
}

var _ gateway.ChargingObserver = (*sgwRecords)(nil)

func openIdentityVault(value config.SGWC, owner []byte) (*identity.Vault, error) {
	if value.ChargingIdentityKeyFile == "" {
		return nil, nil
	}
	vault, err := identity.Open(identity.Config{Path: value.StateFile + ".identities", KeyFile: value.ChargingIdentityKeyFile,
		Identity: controlstate.RoleIdentity(owner, "sgwc-charging-identities-v1"), MaxBytes: value.StateWALMaxBytes})
	if err != nil {
		return nil, fmt.Errorf("open charging identity vault: %w", err)
	}
	return vault, nil
}

// openSGWRecords opens the recorder before the session store, so records of
// PDNs that ended while the SGW-C was down close as abnormal releases.
func openSGWRecords(value config.SGWC, owner []byte, vault *identity.Vault, recovered []session.Session) (*sgwRecords, error) {
	if value.CDR == nil {
		return nil, nil
	}
	c := *value.CDR
	if c.NeedsIdentities() && vault == nil {
		return nil, errors.New("cdr identity fields need charging_identity_key_file")
	}
	node, err := netip.ParseAddr(value.S5Advertise)
	if err != nil {
		return nil, err
	}
	records := &sgwRecords{}
	// The SGW-C keeps no charging ID; the CP-SEID names a live PDN.
	live := make([]cdr.LiveKey, 0, len(recovered))
	for _, s := range recovered {
		live = append(live, cdr.LiveKey{Key: s.PFCPControlSEID})
	}
	recorder, err := cdr.OpenRecorder(cdr.RecorderConfig{
		Kind:        cdr.SGWRecord,
		File:        cdr.FileConfig{Directory: c.Directory, NodeID: c.NodeID, Node: node, MaxBytes: c.FileBytes(), MaxAge: c.FileAge(), MaxCDRs: c.MaxFileRecords},
		VolumeLimit: c.VolumeLimitBytes, TimeLimit: c.RecordTimeLimit(), MaxContainers: c.MaxContainers, TariffTimes: c.TariffMinutes(),
		LocationChanges: c.LocationChangeContainers,
		IncludeIMSI:     c.IncludeIMSI, IncludeMSISDN: c.IncludeMSISDN, IncludeIMEISV: c.IncludeIMEISV, IncludeUserLocation: c.IncludeUserLocation,
		Vault:       vault,
		JournalPath: value.StateFile + ".cdr", JournalIdentity: controlstate.RoleIdentity(owner, "sgwc-cdr-v1"), JournalMaxBytes: value.StateWALMaxBytes,
	}, records, live)
	if err != nil {
		return nil, fmt.Errorf("open CDR recorder: %w", err)
	}
	records.recorder = recorder
	return records, nil
}

func (c *sgwRecords) start(ctx context.Context, control *gateway.Gateway) func() {
	c.gateway.Store(control)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.recorder.Run(ctx) }()
	return func() { cancel(); <-done }
}

// QueryUsage takes a PDN's usage up to now from the SGW-U (Query URR, TS
// 29.244 clause 7.5.4.10) before the recorder closes a container.
func (c *sgwRecords) QueryUsage(ctx context.Context, key uint64) error {
	control := c.gateway.Load()
	if control == nil {
		return errors.New("cdr: SGW-C not started")
	}
	return control.QueryUsage(ctx, key)
}

func (c *sgwRecords) PDNStarted(pdn gateway.PDNCharging, ids identity.Identities) {
	var servingNodes []netip.Addr
	if pdn.MME.IsValid() {
		servingNodes = []netip.Addr{pdn.MME}
	}
	c.recorder.Open(cdr.Opening{
		Key: pdn.CPSEID, Gateway: pdn.SGW, ChargingID: pdn.ChargingID, ServingNodes: servingNodes, APN: pdn.APN, PDNType: pdn.PDNType,
		IPv4: pdn.IPv4, IPv6: pdn.IPv6, SelectionMode: 3, RAT: pdn.RAT, TimeZone: pdn.TimeZone, UserLocation: pdn.UserLocationInfo,
		PGWAddressUsed: pdn.PGW, SubscriberKey: pdn.SubscriberKey, Started: pdn.Started,
		QoS: cdr.QoS{QCI: pdn.QCI, ARP: pdn.ARP, APNAMBRUplinkBPS: pdn.APNAMBRUplinkBPS, APNAMBRDownlinkBPS: pdn.APNAMBRDownlinkBPS},
	}, ids)
}

func (c *sgwRecords) PDNLocationChanged(cpSEID uint64, location []byte) {
	c.recorder.LocationChanged(cpSEID, location)
}

func (c *sgwRecords) usage(cpSEID uint64, reports []usagereport.Report) {
	c.recorder.Usage(cpSEID, reports)
}

// recordingPersister closes a PDN's SGW-CDR when the session store removes
// the PDN. A normal deletion follows the SGW-U's final usage report, while
// a release after SGW-U loss can include only the usage already received. A
// change of the default bearer's QCI or ARP closes a qoSChange container.
// The store calls it outside its lock; the recorder never blocks on the
// network here.
type recordingPersister struct {
	next    session.Persister
	records *sgwRecords
}

func (p recordingPersister) Commit(previous, next *session.Session) error {
	return p.commit(previous, next, cdr.CauseNormalRelease)
}

// CommitUserPlaneLoss records an abnormal SGW-CDR closure after the durable
// state deletion succeeds (TS 32.251 clause 5.1.2.2.2).
func (p recordingPersister) CommitUserPlaneLoss(previous *session.Session) error {
	return p.commit(previous, nil, cdr.CauseAbnormalRelease)
}

func (p recordingPersister) commit(previous, next *session.Session, cause int) error {
	if p.next != nil {
		if err := p.next.Commit(previous, next); err != nil {
			return err
		}
	}
	switch {
	case previous != nil && next == nil:
		p.records.recorder.End(previous.PFCPControlSEID, cause)
	case previous != nil && next != nil:
		before, after := defaultBearer(*previous), defaultBearer(*next)
		if before != nil && after != nil && (before.QCI != after.QCI || before.ARP != after.ARP) {
			p.records.recorder.BearerQoSChanged(next.PFCPControlSEID, after.QCI, after.ARP)
		}
	}
	return nil
}

func (p recordingPersister) CommitRelocation(previous, next []session.Session) error {
	if p.next != nil {
		return p.next.CommitRelocation(previous, next)
	}
	return nil
}

func defaultBearer(s session.Session) *session.Bearer {
	for _, bearer := range s.Bearers {
		if bearer.Default {
			return &bearer
		}
	}
	return nil
}

// cdrStats is the NOC model's sgwc.cdr and the source of its /metrics.
func (c *sgwRecords) cdrStats() *telemetry.ChargingRecords {
	stats := c.recorder.Stats()
	return &telemetry.ChargingRecords{OpenRecords: stats.Open, Records: stats.Records, Partials: stats.Partials,
		Files: stats.Files, WriteFailures: stats.WriteFailures, IdentityMissing: stats.IdentityGap, UsageQueryFailures: stats.QueryFailures}
}
