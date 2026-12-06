package main

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/diameter"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gy"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// onlineCharging connects the Gy client to the PGW-C gateway in both
// directions: the gateway asks for credit through gateway.CreditControl, and
// the client acts on PDNs through gy.Control once the gateway exists.
type onlineCharging struct {
	client  *gy.Client
	cfg     config.Gy
	gateway atomic.Pointer[gateway.Gateway]
}

var _ gateway.CreditControl = (*onlineCharging)(nil)
var _ gy.Control = (*onlineCharging)(nil)

// openGy replays the Gy journal against the sessions that survived the
// restart. Nil when Gy is not configured.
func openGy(value config.PGWC, identity []byte, recovered []session.Session) (*onlineCharging, error) {
	if value.Gy == nil {
		return nil, nil
	}
	g := *value.Gy
	charging := &onlineCharging{cfg: g}
	handling := gy.FailureTerminate
	switch g.FailureHandling {
	case "continue":
		handling = gy.FailureContinue
	case "retry_and_terminate":
		handling = gy.FailureRetryAndTerminate
	}
	cfg := gy.Config{
		OriginHost: g.OriginHost, OriginRealm: g.OriginRealm, ServiceContext: g.ServiceContextID,
		RatingGroups: make(map[string][]gy.RatingGroupConfig, len(g.APNs)),
		Tx:           g.GyTx(), FailureHandling: handling,
		JournalPath: value.StateFile + ".gy", JournalIdentity: controlstate.RoleIdentity(identity, "pgwc-gy-v1"),
		JournalMaxBytes: value.StateWALMaxBytes,
	}
	for _, peer := range g.Peers {
		cfg.Peers = append(cfg.Peers, diameter.Config{PeerHost: peer.Host, PeerRealm: peer.Realm, BindIP: g.BindIP, PeerAddress: peer.Address})
	}
	for apn, groups := range g.APNs {
		for _, group := range groups {
			requested := gy.Units{}
			if group.RequestedOctets != 0 {
				requested.HasTotal, requested.Total = true, group.RequestedOctets
			}
			if group.RequestedSeconds != 0 {
				requested.HasTime, requested.Time = true, group.RequestedSeconds
			}
			cfg.RatingGroups[apn] = append(cfg.RatingGroups[apn], gy.RatingGroupConfig{
				RatingGroup: group.RatingGroup, ServiceIdentifier: group.ServiceIdentifier, Requested: requested,
			})
		}
	}
	live := make([]gy.LivePDN, 0, len(recovered))
	for _, s := range recovered {
		live = append(live, gy.LivePDN{CPSEID: s.PFCPControlSEID, ChargingID: session.EffectiveChargingID(s.ChargingID, s.PGWUser.TEID), APN: s.APN})
	}
	client, err := gy.Open(cfg, charging, live)
	if err != nil {
		return nil, fmt.Errorf("open Gy credit-control journal: %w", err)
	}
	charging.client = client
	return charging, nil
}

// start runs the OCS associations and credit work once the gateway can act
// on PDNs.
func (o *onlineCharging) start(ctx context.Context, g *gateway.Gateway) func() {
	o.gateway.Store(g)
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); o.client.Run(ctx) }()
	return func() { cancel(); <-done }
}

func (o *onlineCharging) Initiate(ctx context.Context, request gateway.CreditRequest) (gateway.CreditGrant, error) {
	subscriber := gy.Subscriber{Pseudonym: request.SubscriberKey}
	if o.cfg.SendIMSI {
		subscriber.IMSI = request.IMSI
	}
	if o.cfg.SendMSISDN {
		subscriber.MSISDN = request.MSISDN
	}
	if o.cfg.SendIMEISV {
		subscriber.IMEISV = request.IMEISV
	}
	access := gy.Access{ChargingID: request.ChargingID, APN: request.APN, EBI: request.EBI, PDNType: request.PDNType,
		IPv4: request.IPv4, IPv6: request.IPv6, SGWAddress: request.SGW, PGWAddress: request.PGW, RAT: request.RAT,
		ServingPLMN: request.ServingPLMN, TimeZone: request.TimeZone}
	if o.cfg.SendUserLocation {
		access.UserLocationInfo = request.UserLocationInfo
	}
	result, err := o.client.Initiate(ctx, gy.InitiateRequest{CPSEID: request.CPSEID, Subscriber: subscriber, Access: access})
	if err != nil {
		if errors.Is(err, gy.ErrCreditDenied) {
			return gateway.CreditGrant{}, fmt.Errorf("%w: %v", gateway.ErrCreditDenied, err)
		}
		return gateway.CreditGrant{}, err
	}
	grant := gateway.CreditGrant{Charged: result.Charged, Quotas: result.Quotas}
	if len(result.Quotas) != 0 {
		grant.QuotaURR = result.Quotas[0].URRID
	}
	return grant, nil
}

func (o *onlineCharging) Commit(cpSEID uint64) { _ = o.client.Commit(cpSEID) }
func (o *onlineCharging) Abandon(cpSEID uint64) {
	o.client.Abandon(cpSEID)
}
func (o *onlineCharging) Released(cpSEID uint64) { o.client.Released(cpSEID) }
func (o *onlineCharging) Rebuild(cpSEID uint64) ([]pfcpclient.Quota, uint32, bool) {
	return o.client.Rebuild(cpSEID)
}
func (o *onlineCharging) BearerURR(cpSEID uint64) uint32 { return o.client.BearerURR(cpSEID) }
func (o *onlineCharging) Reauthorise(cpSEID uint64)      { o.client.Reauthorise(cpSEID) }
func (o *onlineCharging) Usage(cpSEID uint64, reports []usagereport.Report) {
	o.client.Usage(cpSEID, reports)
}

func (o *onlineCharging) control() (*gateway.Gateway, error) {
	g := o.gateway.Load()
	if g == nil {
		return nil, errors.New("gy: PGW-C gateway not started")
	}
	return g, nil
}

func (o *onlineCharging) ApplyQuota(ctx context.Context, cpSEID uint64, quotas []gy.Quota) error {
	g, err := o.control()
	if err != nil {
		return err
	}
	return g.ApplyCreditQuota(ctx, cpSEID, quotas)
}

func (o *onlineCharging) QueryUsage(ctx context.Context, cpSEID uint64, urrIDs []uint32) error {
	g, err := o.control()
	if err != nil {
		return err
	}
	return g.QueryCreditUsage(ctx, cpSEID, urrIDs)
}

func (o *onlineCharging) ReleasePDN(ctx context.Context, cpSEID uint64) error {
	g, err := o.control()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return g.ReleaseCreditPDN(ctx, cpSEID)
}

// credit is the gateway's view; nil without Gy.
func (r runtimeConfig) credit() gateway.CreditControl {
	if r.gy == nil {
		return nil
	}
	return r.gy
}

// onUsage hands each newly accepted PFCP usage report to the charging
// functions. It runs in the PFCP handler and must not block on the network.
func (r runtimeConfig) onUsage() func(uint64, []usagereport.Report) {
	if r.gy == nil && r.accounting == nil && r.records == nil {
		return nil
	}
	return func(cpSEID uint64, reports []usagereport.Report) {
		if r.gy != nil {
			r.gy.Usage(cpSEID, reports)
		}
		if r.accounting != nil {
			r.accounting.usage(cpSEID, reports)
		}
		if r.records != nil {
			r.records.usage(cpSEID, reports)
		}
	}
}

// chargingObservers are the functions that follow PDN starts and ends.
func (r runtimeConfig) chargingObservers() []gateway.ChargingObserver {
	var out []gateway.ChargingObserver
	if r.accounting != nil {
		out = append(out, r.accounting)
	}
	if r.records != nil {
		out = append(out, r.records)
	}
	return out
}

var gyRequestTypes = [...]string{"", "initial", "update", "termination"}

// withCharging exports the Gy client's counters to /metrics and the NOC
// model (pgwc.gy). A PGW-C without Gy exports none.
func (r runtimeConfig) withCharging(snapshot pgwapi.Snapshot, apn string) pgwapi.Snapshot {
	if r.gy == nil {
		return snapshot
	}
	stats := r.gy.client.Stats()
	labels := func(extra ...string) map[string]string {
		out := map[string]string{"node": "pgw-c", "apn": apn}
		for i := 0; i+1 < len(extra); i += 2 {
			out[extra[i]] = extra[i+1]
		}
		return out
	}
	model := &telemetry.PGWCGy{
		PeersReady: uint64(stats.PeersReady), Peers: uint64(len(r.gy.cfg.Peers)),
		Sessions: uint64(stats.Sessions), Uncontrolled: uint64(stats.Uncontrolled), Terminating: uint64(stats.Terminating),
		Denied: stats.Denied, ContinueFailures: stats.ContinueFailures, QuotaExhausted: stats.QuotaExhausted,
		FinalUnits: stats.FinalUnits, ReAuths: stats.ReAuths, Aborts: stats.Aborts,
		TerminationsDropped: stats.TerminationsDropped, ApplyFailures: stats.ApplyFailures,
	}
	for index := 1; index < len(gyRequestTypes); index++ {
		model.RequestFailures += stats.Failures[index]
	}
	if snapshot.Restoration != nil {
		snapshot.Restoration.Gy = model
	}
	if stats.PeersReady == 0 {
		snapshot.Healthy = false
		snapshot.Status += ", OCS unavailable"
	}
	metrics := []pgwapi.Metric{
		{Name: "lodestar_pgw_gy_peers_ready", Type: "gauge", Help: "Configured OCS peers with a capability-checked Gy association.", Labels: labels(), Value: float64(stats.PeersReady)},
		{Name: "lodestar_pgw_gy_sessions", Type: "gauge", Help: "Gy credit-control sessions by state.", Labels: labels("state", "all"), Value: float64(stats.Sessions)},
		{Name: "lodestar_pgw_gy_sessions", Type: "gauge", Help: "Gy credit-control sessions by state.", Labels: labels("state", "uncontrolled"), Value: float64(stats.Uncontrolled)},
		{Name: "lodestar_pgw_gy_sessions", Type: "gauge", Help: "Gy credit-control sessions by state.", Labels: labels("state", "terminating"), Value: float64(stats.Terminating)},
	}
	for index := 1; index < len(gyRequestTypes); index++ {
		kind := gyRequestTypes[index]
		for _, result := range []struct {
			name  string
			value uint64
		}{{"sent", stats.Requests[index]}, {"answered", stats.Answers[index]}, {"failed", stats.Failures[index]}, {"failover", stats.Failovers[index]}} {
			metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_gy_requests_total", Type: "counter",
				Help:   "Gy Credit-Control-Requests by type and outcome; failed means no usable answer within Tx.",
				Labels: labels("type", kind, "result", result.name), Value: float64(result.value)})
		}
	}
	for _, event := range []struct {
		name  string
		value uint64
	}{
		{"credit_denied", stats.Denied}, {"not_applicable", stats.NotApplicable}, {"continue_uncontrolled", stats.ContinueFailures},
		{"quota_exhausted", stats.QuotaExhausted}, {"threshold", stats.Thresholds}, {"validity_time", stats.ValidityEnds},
		{"final_unit", stats.FinalUnits}, {"restricted", stats.Restricted}, {"reauthorisation", stats.ReAuths}, {"abort", stats.Aborts},
	} {
		metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_gy_events_total", Type: "counter",
			Help: "Gy credit-control events.", Labels: labels("event", event.name), Value: float64(event.value)})
	}
	metrics = append(metrics,
		pgwapi.Metric{Name: "lodestar_pgw_gy_terminations_dropped_total", Type: "counter", Labels: labels(),
			Help: "CCR-Ts given up after every retry; the OCS never received that final usage.", Value: float64(stats.TerminationsDropped)},
		pgwapi.Metric{Name: "lodestar_pgw_gy_control_failures_total", Type: "counter", Labels: labels(),
			Help: "Quota updates, usage queries or PDN releases the Gy client could not apply to the PGW-U or SGW.", Value: float64(stats.ApplyFailures)},
	)
	snapshot.Metrics = append(snapshot.Metrics, metrics...)
	return snapshot
}
