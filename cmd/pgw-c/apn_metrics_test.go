package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestPGWCAPNSessionMetricsSeparateProfiles(t *testing.T) {
	value := config.PGWC{APNProfiles: []config.PGWCAPNProfile{{APN: "internet"}, {APN: "ims"}}}
	sessions := []session.Session{
		{APN: "internet", DedicatedBearers: map[uint8]session.Bearer{7: {EBI: 7}}},
		{APN: "internet", RecentRateCommands: []session.SubscribedRateCommand{{Phase: session.RateFinished}}},
		{APN: "internet", RateCommand: &session.SubscribedRateCommand{Phase: session.RateOffer}},
		{APN: "ims", GxSessionID: "synthetic", RateCommand: &session.SubscribedRateCommand{Phase: session.RateReportFailure}, DedicatedBearers: map[uint8]session.Bearer{8: {EBI: 8}, 9: {EBI: 9}}},
	}
	metrics, rates := pgwcAPNSessionMetrics(value, sessions)
	assertPGWCMetric(t, metrics, "pfcp_sessions_active", "internet", 3)
	assertPGWCMetric(t, metrics, "pfcp_sessions_active", "ims", 1)
	assertPGWCMetric(t, metrics, "lodestar_pgw_dedicated_bearers_active", "internet", 1)
	assertPGWCMetric(t, metrics, "lodestar_pgw_dedicated_bearers_active", "ims", 2)
	assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_commands_pending", "internet", 1)
	assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_commands_pending", "ims", 1)
	assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_withdrawals_awaiting_gx", "internet", 0)
	assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_withdrawals_awaiting_gx", "ims", 1)
	if rates["internet"] != (telemetry.PGWSubscribedRates{Pending: 1}) || rates["ims"] != (telemetry.PGWSubscribedRates{Pending: 1, WithdrawnAwaitingGx: 1}) {
		t.Fatalf("unexpected NOC counts: %v", rates)
	}
	if scope := pgwcMetricScope(value); scope != "multiple" {
		t.Fatalf("multi-APN metric scope = %q", scope)
	}
}

func TestPGWCOldestSubscribedRateTracksCurrentCommands(t *testing.T) {
	value := config.PGWC{APNProfiles: []config.PGWCAPNProfile{{APN: "internet"}, {APN: "ims"}}}
	rate := func(unix int64) *session.SubscribedRateCommand {
		return &session.SubscribedRateCommand{Phase: session.RateOffer, CreatedAt: time.Unix(unix, 0)}
	}
	rows := []session.Session{
		{APN: "ims", RateCommand: rate(1100)}, {APN: "ims", RateCommand: rate(1000)},
		{APN: "internet", RecentRateCommands: []session.SubscribedRateCommand{*rate(900)}},
	}
	for _, want := range []int64{1000, 1100, 0} {
		metrics, rates := pgwcAPNSessionMetrics(value, rows)
		assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_oldest_pending_timestamp_seconds", "ims", float64(want))
		assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_oldest_pending_timestamp_seconds", "internet", 0)
		if rates["ims"].OldestPendingUnix != want || rates["internet"].OldestPendingUnix != 0 {
			t.Fatalf("oldest pending command differs on the NOC model: %v", rates)
		}
		if want == 1000 {
			rows[1].RateCommand = nil
		} else {
			rows[0].RateCommand = nil
		}
	}
}

func TestPGWCAPNSessionMetricsExposeConfiguredZero(t *testing.T) {
	value := config.PGWC{APNProfiles: []config.PGWCAPNProfile{{APN: "internet"}, {APN: "ims"}}}
	metrics, rates := pgwcAPNSessionMetrics(value, nil)
	assertPGWCMetric(t, metrics, "pfcp_sessions_active", "internet", 0)
	assertPGWCMetric(t, metrics, "pfcp_sessions_active", "ims", 0)
	for _, apn := range []string{"ims", "internet"} {
		assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_commands_pending", apn, 0)
		assertPGWCMetric(t, metrics, "lodestar_pgw_subscribed_rate_withdrawals_awaiting_gx", apn, 0)
		if counts, present := rates[apn]; !present || counts != (telemetry.PGWSubscribedRates{}) {
			t.Fatalf("missing zero NOC count for %s: %v", apn, rates)
		}
	}
	for _, metric := range metrics {
		if metric.Labels["apn"] == "" {
			t.Fatal("multi-APN metric emitted an empty APN label")
		}
	}
}

func assertPGWCMetric(t *testing.T, metrics []pgwapi.Metric, name, apn string, want float64) {
	t.Helper()
	for _, metric := range metrics {
		if metric.Name == name && metric.Labels["apn"] == apn {
			if metric.Value != want {
				t.Fatalf("metric %s{%s} = %v, want %v", name, apn, metric.Value, want)
			}
			return
		}
	}
	t.Fatalf("metric %s{%s} not found: %#v", name, apn, metrics)
}

func TestRestorationDashboardAndMetrics(t *testing.T) {
	c := gateway.Counters{S6bRegistrations: 14, S6bRefusals: 15, S6bFailures: 16, S6bReleases: 17, EchoRequests: 10, EchoFailures: 2, PathFailures: 1, PathsDown: 1, PeerRestarts: 3, CreateReplacements: 4, PCOIgnored: 5}
	paths := []pathmgmt.PathState{{Interface: "S5", Peer: netip.MustParseAddrPort("192.0.2.7:2123"), Up: false}}
	labels := map[string]string{"node": "pgw-c", "apn": "internet"}
	restoration := pgwcRestoration(c, gtptransport.Counters{QueuedRequests: 6, WorkerDrops: 1, QueueExpired: 2}, 42, paths)
	metrics := pgwcRestorationMetrics(restoration, labels)
	h := pgwapi.NewHandler(func() pgwapi.Snapshot {
		return pgwapi.Snapshot{Component: "pgw-c", Restoration: &restoration, Metrics: metrics}
	})
	info := httptest.NewRecorder()
	h.ServeHTTP(info, httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil))
	var dashboard struct {
		PGWC telemetry.PGWC `json:"pgwc"`
	}
	if err := json.Unmarshal(info.Body.Bytes(), &dashboard); err != nil {
		t.Fatal(err)
	}
	state := dashboard.PGWC
	if state.S6bRegistrations != 14 || state.S6bRefusals != 15 || state.S6bFailures != 16 || state.S6bReleases != 17 {
		t.Fatal("dashboard missing S6b counts")
	}
	if state.RecoveryCounter != 42 || state.EchoRequests != 10 || state.EchoFailures != 2 || state.PathFailures != 1 || state.PathsDown != 1 || state.PeerRestarts != 3 || state.CreateReplacements != 4 || state.PCOIgnored != 5 || len(state.Paths) != 1 || state.Paths[0] != paths[0] || state.ControlRequestsQueued != 6 || state.ControlRequestDrops != 3 {
		t.Fatalf("dashboard restoration = %+v", state)
	}
	scrape := httptest.NewRecorder()
	h.ServeHTTP(scrape, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, metric := range []string{
		`lodestar_pgw_s6b_registrations_total{apn="internet",node="pgw-c"} 14`,
		`lodestar_pgw_s6b_refusals_total{apn="internet",node="pgw-c"} 15`,
		`lodestar_pgw_s6b_failures_total{apn="internet",node="pgw-c"} 16`,
		`lodestar_pgw_s6b_releases_total{apn="internet",node="pgw-c"} 17`,
		`lodestar_pgw_control_recovery_counter{apn="internet",node="pgw-c"} 42`,
		`lodestar_pgw_pco_ignored_total{apn="internet",node="pgw-c"} 5`,
		`lodestar_pgw_control_requests_queued_total{apn="internet",node="pgw-c"} 6`,
		`lodestar_pgw_control_request_drops_total{apn="internet",node="pgw-c"} 3`,
		`lodestar_pgw_gtpc_path_up{interface="S5",node="pgw-c",peer="192.0.2.7:2123"} 0`,
	} {
		if !strings.Contains(scrape.Body.String(), metric+"\n") {
			t.Errorf("missing %q", metric)
		}
	}
}

func TestAccessAndHandoverMetrics(t *testing.T) {
	sessions := []session.Session{{Access: session.AccessS2b}, {Access: session.AccessS2b}, {}, {Access: session.AccessS2a}}
	restoration := pgwcRestoration(gateway.Counters{HandoversToWLAN: 3, HandoversTo3GPP: 2, HandoverFailures: 1, LegReleases: 4, LegReleaseFailures: 1, LegReleasesPending: 1, HandoverBearersRestored: 2, HandoverBearersLost: 1},
		gtptransport.Counters{}, 7, nil)
	restoration.PDNsByAccess = pgwcAccessCounts(sessions)
	if restoration.PDNsByAccess["S2b"] != 2 || restoration.PDNsByAccess["S5"] != 1 || restoration.PDNsByAccess["S2a"] != 1 || restoration.HandoversToWLAN != 3 || restoration.LegReleasesPending != 1 {
		t.Fatalf("NOC model %+v", restoration)
	}
	got := map[string]float64{}
	for _, m := range pgwcAccessMetrics(restoration, map[string]string{"node": "pgw-c"}) {
		got[m.Name+"/"+m.Labels["direction"]+m.Labels["access"]] = m.Value
		if m.Labels["node"] != "pgw-c" {
			t.Fatalf("metric %s lost its labels", m.Name)
		}
	}
	for name, want := range map[string]float64{
		"lodestar_pgw_handovers_total/to_wlan": 3, "lodestar_pgw_handovers_total/to_3gpp": 2, "lodestar_pgw_handover_failures_total/": 1,
		"lodestar_pgw_access_leg_releases_total/": 4, "lodestar_pgw_access_leg_release_failures_total/": 1, "lodestar_pgw_access_leg_releases_pending/": 1,
		"lodestar_pgw_handover_bearers_restored_total/": 2, "lodestar_pgw_handover_bearers_lost_total/": 1,
		"lodestar_pgw_pdn_connections/S5": 1, "lodestar_pgw_pdn_connections/S2b": 2, "lodestar_pgw_pdn_connections/S2a": 1,
	} {
		if got[name] != want {
			t.Errorf("%s = %v, want %v", name, got[name], want)
		}
	}
}
