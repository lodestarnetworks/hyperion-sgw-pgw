package main

import (
	"path/filepath"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

// Gy counters reach /metrics and the NOC model, and an unreachable OCS makes
// the PGW-C unhealthy; a PGW-C without Gy exports nothing new.
func TestGyHealthAndMetrics(t *testing.T) {
	value := config.PGWC{StateFile: filepath.Join(t.TempDir(), "pgw-c.wal"), StateWALMaxBytes: 1 << 20, Gy: &config.Gy{
		OriginHost: "pgw-c.lodestar.test", OriginRealm: "lodestar.test", BindIP: "127.0.0.1",
		Peers: []config.GyPeer{{Host: "ocs.lodestar.test", Realm: "lodestar.test", Address: "127.0.0.1:9"}},
		APNs:  map[string][]config.GyRatingGroup{"internet": {{RatingGroup: 100}}},
	}}
	charging, err := openGy(value, []byte("pgw-c-test"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer charging.client.Close()
	snapshot := pgwapi.Snapshot{Healthy: true, Status: "associated", Restoration: &telemetry.PGWC{}}
	plain := (runtimeConfig{}).withCharging(snapshot, "internet")
	if !plain.Healthy || plain.Restoration.Gy != nil || len(plain.Metrics) != 0 {
		t.Fatal("a PGW-C without Gy exported Gy state")
	}
	got := (runtimeConfig{gy: charging}).withCharging(snapshot, "internet")
	if got.Healthy || got.Restoration.Gy == nil || got.Restoration.Gy.Peers != 1 || got.Restoration.Gy.PeersReady != 0 {
		t.Fatalf("unreachable OCS health %v model %+v", got.Healthy, got.Restoration.Gy)
	}
	names := map[string]bool{}
	for _, metric := range got.Metrics {
		names[metric.Name] = true
		if metric.Labels["apn"] != "internet" || metric.Labels["node"] != "pgw-c" {
			t.Fatalf("metric %s labels %v", metric.Name, metric.Labels)
		}
	}
	for _, name := range []string{"lodestar_pgw_gy_peers_ready", "lodestar_pgw_gy_sessions", "lodestar_pgw_gy_requests_total",
		"lodestar_pgw_gy_events_total", "lodestar_pgw_gy_terminations_dropped_total", "lodestar_pgw_gy_control_failures_total"} {
		if !names[name] {
			t.Errorf("missing %s", name)
		}
	}
	if charging.BearerURR(1) != 0 {
		t.Fatal("an unknown PDN has a charging URR")
	}
}
