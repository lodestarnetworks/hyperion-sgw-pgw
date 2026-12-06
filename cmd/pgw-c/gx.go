package main

import (
	"context"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// Leave the gateway interface nil on APNs that do not use Gx.
func (r runtimeConfig) policyPeer() gateway.PolicyPeer {
	if r.gxPeer == nil {
		return nil
	}
	return r.gxPeer
}

// Sample once so the operator sees the same Gx state in health, the dashboard
// and the Prometheus metric. Static-policy PGWs have no peer to supervise.
func (r runtimeConfig) withGxHealth(snapshot pgwapi.Snapshot, apn string) pgwapi.Snapshot {
	snapshot = r.withS6bHealth(snapshot, apn)
	if r.gxPeer == nil {
		return snapshot
	}
	ready := r.gxPeer.Ready()
	snapshot.Restoration.GxReady = &ready
	value := float64(1)
	if !ready {
		value = 0
		snapshot.Healthy = false
		snapshot.Status += ", PCRF unavailable"
	}
	total, closing := r.gxPeer.BindingCounts()
	restart := r.gxPeer.RestartCounters()
	snapshot.Restoration.Gx = &telemetry.PGWCGx{PCRFRestarts: restart.Restarts, LostSessions: restart.LostSessions, LostSessionsTotal: restart.LostTotal,
		SuppressedUpdates: restart.Suppressed, RestartReleases: restart.Releases, RestartReleaseFailures: restart.ReleaseFailures,
		InitialRuleFailures: r.gxPeer.InitialRuleFailures(), AccessReports: r.gxPeer.AccessReports()}
	labels := map[string]string{"node": "pgw-c", "apn": apn}
	snapshot.Metrics = append(snapshot.Metrics, pgwapi.Metric{
		Name: "lodestar_pgw_gx_peer_ready", Type: "gauge",
		Help:   "The configured PCRF has a capability-checked Gx association.",
		Labels: labels, Value: value,
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_bindings", Type: "gauge", Labels: labels, Value: float64(total),
		Help: "Gx policy bindings retained by this PGW-C, including active sessions, closing sessions and retained release receipts.",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_closing_bindings", Type: "gauge", Labels: labels, Value: float64(closing),
		Help: "Gx bindings marked for closure, including final credit exchanges and acknowledged administrative release receipts awaiting expiry.",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_pcrf_restarts_total", Type: "counter", Labels: labels, Value: float64(restart.Restarts),
		Help: "PCRF restarts detected from a higher Origin-State-Id (gx.pcrf_restart_origin_state).",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_lost_sessions", Type: "gauge", Labels: labels, Value: float64(restart.LostSessions),
		Help: "Open Gx sessions the PCRF no longer holds because it restarted (TS 29.212 clause 4.5.21).",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_lost_sessions_total", Type: "counter", Labels: labels, Value: float64(restart.LostTotal),
		Help: "Gx sessions found lost after a PCRF restart.",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_suppressed_updates_total", Type: "counter", Labels: labels, Value: float64(restart.Suppressed),
		Help: "CCR-U requests not sent because the PCRF lost the Gx session.",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_restart_releases_total", Type: "counter", Labels: labels, Value: float64(restart.Releases),
		Help: "PDN connections released for reactivation because the PCRF lost their Gx session (gx.pcrf_restart: release).",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_restart_release_failures_total", Type: "counter", Labels: labels, Value: float64(restart.ReleaseFailures),
		Help: "PDN connections of lost Gx sessions whose release the SGW did not confirm after repeated attempts; they stay up on their installed policy.",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_initial_rule_failures_total", Type: "counter", Labels: labels, Value: float64(r.gxPeer.InitialRuleFailures()),
		Help: "PCC rules installed by a CCA-I that this PCEF could not apply and reported INACTIVE in a CCR-U (gx.report_initial_rule_failures).",
	}, pgwapi.Metric{
		Name: "lodestar_pgw_gx_access_reports_total", Type: "counter", Labels: labels, Value: float64(r.gxPeer.AccessReports()),
		Help: "RAT type and UE time zone changes reported to the PCRF in a CCR-U and answered (gx.report_access_changes).",
	})
	return snapshot
}

func (r runtimeConfig) startGx(parent context.Context, g *gateway.Gateway, s *session.Store) func() {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	lookup := gx.Lookup(s)
	go func() { defer close(done); r.gxPeer.RunRules(ctx, g, lookup) }()
	return func() { cancel(); <-done }
}
