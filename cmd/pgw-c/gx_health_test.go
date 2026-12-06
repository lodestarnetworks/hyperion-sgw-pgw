package main

import (
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func TestGxReadinessIsReportedOnlyForManagedPGWs(t *testing.T) {
	snapshot := pgwapi.Snapshot{Healthy: true, Status: "2/2 workers ready", Restoration: &telemetry.PGWC{}}
	static := (runtimeConfig{}).withGxHealth(snapshot, "internet")
	if !static.Healthy || static.Restoration.GxReady != nil || len(static.Metrics) != 0 {
		t.Fatal("static profile reported a policy peer")
	}
	offline := (runtimeConfig{gxPeer: &gx.Peer{}}).withGxHealth(snapshot, "ims")
	if offline.Healthy || offline.Status != "2/2 workers ready, PCRF unavailable" || offline.Restoration.GxReady == nil || *offline.Restoration.GxReady {
		t.Fatal("disconnected Gx association missing from service health")
	}
	for _, name := range []string{"lodestar_pgw_gx_peer_ready", "lodestar_pgw_gx_bindings", "lodestar_pgw_gx_closing_bindings",
		"lodestar_pgw_gx_pcrf_restarts_total", "lodestar_pgw_gx_lost_sessions", "lodestar_pgw_gx_lost_sessions_total",
		"lodestar_pgw_gx_suppressed_updates_total", "lodestar_pgw_gx_restart_releases_total", "lodestar_pgw_gx_restart_release_failures_total",
		"lodestar_pgw_gx_initial_rule_failures_total", "lodestar_pgw_gx_access_reports_total"} {
		assertPGWCMetric(t, offline.Metrics, name, "ims", 0)
	}
	if offline.Restoration.Gx == nil {
		t.Fatal("NOC model lacks the Gx restart counters")
	}
}
