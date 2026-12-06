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
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// chargingRecords connects the PGW-CDR recorder to the gateway.
type chargingRecords struct {
	recorder *cdr.Recorder
	gateway  atomic.Pointer[gateway.Gateway]
}

var _ gateway.ChargingChangeObserver = (*chargingRecords)(nil)

func openChargingRecords(value config.PGWC, owner []byte, vault *identity.Vault, recovered []session.Session) (*chargingRecords, error) {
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
	records := &chargingRecords{}
	live := make([]cdr.LiveKey, 0, len(recovered))
	for _, s := range recovered {
		live = append(live, cdr.LiveKey{Key: s.PFCPControlSEID, ChargingID: session.EffectiveChargingID(s.ChargingID, s.PGWUser.TEID)})
	}
	recorder, err := cdr.OpenRecorder(cdr.RecorderConfig{
		Kind:        cdr.PGWRecord,
		File:        cdr.FileConfig{Directory: c.Directory, NodeID: c.NodeID, Node: node, MaxBytes: c.FileBytes(), MaxAge: c.FileAge(), MaxCDRs: c.MaxFileRecords},
		VolumeLimit: c.VolumeLimitBytes, TimeLimit: c.RecordTimeLimit(), MaxContainers: c.MaxContainers, TariffTimes: c.TariffMinutes(),
		LocationChanges: c.LocationChangeContainers,
		IncludeIMSI:     c.IncludeIMSI, IncludeMSISDN: c.IncludeMSISDN, IncludeIMEISV: c.IncludeIMEISV, IncludeUserLocation: c.IncludeUserLocation,
		Vault:       vault,
		JournalPath: value.StateFile + ".cdr", JournalIdentity: controlstate.RoleIdentity(owner, "pgwc-cdr-v1"), JournalMaxBytes: value.StateWALMaxBytes,
	}, records, live)
	if err != nil {
		return nil, fmt.Errorf("open CDR recorder: %w", err)
	}
	records.recorder = recorder
	return records, nil
}

func (c *chargingRecords) start(ctx context.Context, g *gateway.Gateway) func() {
	c.gateway.Store(g)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); c.recorder.Run(ctx) }()
	return func() { cancel(); <-done }
}

func (c *chargingRecords) QueryUsage(ctx context.Context, key uint64) error {
	g := c.gateway.Load()
	if g == nil {
		return errors.New("cdr: gateway not started")
	}
	return g.QueryUsage(ctx, key)
}

func (c *chargingRecords) PDNStarted(pdn gateway.PDNCharging, ids identity.Identities) {
	var servingNodes []netip.Addr
	if pdn.SGW.IsValid() {
		servingNodes = []netip.Addr{pdn.SGW}
	}
	c.recorder.Open(cdr.Opening{
		Key: pdn.CPSEID, Gateway: pdn.PGW, ChargingID: pdn.ChargingID, ServingNodes: servingNodes, APN: pdn.APN, PDNType: pdn.PDNType,
		IPv4: pdn.IPv4, IPv6: pdn.IPv6, SelectionMode: 3, RAT: pdn.RAT, TimeZone: pdn.TimeZone, UserLocation: pdn.UserLocationInfo,
		SubscriberKey: pdn.SubscriberKey, Started: pdn.Started,
		QoS: cdr.QoS{QCI: pdn.QCI, ARP: pdn.ARP, APNAMBRUplinkBPS: pdn.APNAMBRUplinkBPS, APNAMBRDownlinkBPS: pdn.APNAMBRDownlinkBPS},
	}, ids)
}

func (c *chargingRecords) PDNEnded(cpSEID uint64) { c.recorder.End(cpSEID, cdr.CauseNormalRelease) }

func (c *chargingRecords) PDNQoSChanged(cpSEID uint64, qci, arp uint8, uplink, downlink uint64) {
	c.recorder.QoSChanged(cpSEID, cdr.QoS{QCI: qci, ARP: arp, APNAMBRUplinkBPS: uplink, APNAMBRDownlinkBPS: downlink})
}

func (c *chargingRecords) PDNLocationChanged(cpSEID uint64, location []byte) {
	c.recorder.LocationChanged(cpSEID, location)
}

func (c *chargingRecords) usage(cpSEID uint64, reports []usagereport.Report) {
	c.recorder.Usage(cpSEID, reports)
}

// withRecords exports CDR counters to /metrics and the NOC model (pgwc.cdr).
func (r runtimeConfig) withRecords(snapshot pgwapi.Snapshot, apn string) pgwapi.Snapshot {
	if r.records == nil {
		return snapshot
	}
	stats := r.records.recorder.Stats()
	labels := map[string]string{"node": "pgw-c", "apn": apn}
	if snapshot.Restoration != nil {
		snapshot.Restoration.CDR = &telemetry.ChargingRecords{OpenRecords: stats.Open, Records: stats.Records, Partials: stats.Partials,
			Files: stats.Files, WriteFailures: stats.WriteFailures, IdentityMissing: stats.IdentityGap, UsageQueryFailures: stats.QueryFailures}
	}
	snapshot.Metrics = append(snapshot.Metrics,
		pgwapi.Metric{Name: "lodestar_pgw_cdr_open_records", Type: "gauge", Labels: labels, Value: float64(stats.Open),
			Help: "PDN connections with an open PGW-CDR."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_records_total", Type: "counter", Labels: labels, Value: float64(stats.Records),
			Help: "PGW-CDRs written to CDR files, partial records included."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_partial_records_total", Type: "counter", Labels: labels, Value: float64(stats.Partials),
			Help: "Partial PGW-CDRs closed by a volume, time or container limit."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_files_total", Type: "counter", Labels: labels, Value: float64(stats.Files),
			Help: "TS 32.297 CDR files completed."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_write_failures_total", Type: "counter", Labels: labels, Value: float64(stats.WriteFailures),
			Help: "CDR encodings, journal writes or file writes that failed; records are retried."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_usage_query_failures_total", Type: "counter", Labels: labels, Value: float64(stats.QueryFailures),
			Help: "Container changes closed without fresh usage from the PGW-U."},
		pgwapi.Metric{Name: "lodestar_pgw_cdr_identity_missing_total", Type: "counter", Labels: labels, Value: float64(stats.IdentityGap),
			Help: "CDRs written without an enabled identity because the identity vault could not provide it."},
	)
	return snapshot
}
