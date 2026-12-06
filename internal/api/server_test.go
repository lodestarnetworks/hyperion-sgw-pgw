package api

import (
	"net/http"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

type staticProvider struct{ snapshot telemetry.Snapshot }

func (p staticProvider) Snapshot() telemetry.Snapshot { return p.snapshot }

func TestDashboardAndCORS(t *testing.T) {
	provider := staticProvider{snapshot: telemetry.Snapshot{
		GeneratedAt: time.Unix(1_700_000_000, 0).UTC(),
		Mode:        "test",
		SGWC:        telemetry.SGWC{State: telemetry.StateHealthy, ActiveSessions: 42},
		SGWU:        telemetry.SGWU{State: telemetry.StateHealthy},
	}}
	handler := NewHandler(provider, Config{AllowedOrigins: []string{"http://localhost:3000"}})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard", nil)
	request.Header.Set("Origin", "http://localhost:3000")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:3000" {
		t.Fatalf("allow origin = %q", got)
	}
	if !strings.Contains(response.Body.String(), `"activeSessions":42`) {
		t.Fatalf("dashboard response missing session count: %s", response.Body.String())
	}
}

func TestEventsRejectInvalidLimit(t *testing.T) {
	handler := NewHandler(staticProvider{}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/events?limit=201", nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadRequest)
	}
}

func TestHealthIsUnavailableWhenComponentDown(t *testing.T) {
	handler := NewHandler(staticProvider{snapshot: telemetry.Snapshot{
		SGWC: telemetry.SGWC{State: telemetry.StateHealthy},
		SGWU: telemetry.SGWU{State: telemetry.StateDown},
	}}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestStandaloneSGWUHealthDoesNotInventControlPlaneState(t *testing.T) {
	handler := NewHandler(staticProvider{snapshot: telemetry.Snapshot{
		Mode: "live-sgwu",
		SGWC: telemetry.SGWC{State: telemetry.StateStarting},
		SGWU: telemetry.SGWU{State: telemetry.StateHealthy},
	}}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	body := response.Body.String()
	if !strings.Contains(body, `"status":"healthy"`) || !strings.Contains(body, `"sgw-u":"healthy"`) {
		t.Fatalf("standalone SGW-U health = %s", body)
	}
	if strings.Contains(body, `"sgw-c"`) {
		t.Fatalf("standalone SGW-U health invented an SGW-C state: %s", body)
	}
}

func TestCombinedHealthStillRequiresBothComponents(t *testing.T) {
	handler := NewHandler(staticProvider{snapshot: telemetry.Snapshot{
		Mode: "live-lte",
		SGWC: telemetry.SGWC{State: telemetry.StateHealthy},
		SGWU: telemetry.SGWU{State: telemetry.StateStarting},
	}}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	body := response.Body.String()
	if response.Code != http.StatusOK || !strings.Contains(body, `"status":"degraded"`) ||
		!strings.Contains(body, `"sgw-c":"healthy"`) || !strings.Contains(body, `"sgw-u":"starting"`) {
		t.Fatalf("combined health = status %d, body %s", response.Code, body)
	}
}

func TestMetricsExposeBothDirections(t *testing.T) {
	lastTrafficAt := time.Unix(1_700_000_001, 0).UTC()
	handler := NewHandler(staticProvider{snapshot: telemetry.Snapshot{
		SGWC: telemetry.SGWC{GTPUPathFailureReports: 7, GTPUPathRecoveryReports: 4, Paths: []pathmgmt.PathState{{Interface: "S11", Peer: netip.MustParseAddrPort("192.0.2.1:2123"), Up: true}}, RecoveryCounter: 42, PendingPaging: 2, MMERelocations: 4, ControlRequestsQueued: 11, ControlRequestDrops: 2, StateRelocationRecords: 1, DDNThrottled: 5, PathsDown: 1, RestartNotifyFailures: 3, DDNPagingHistograms: []telemetry.DDNPagingHistogram{{
			QCI: 9, ENB: "192.0.2.10", Count: 3, SumSeconds: 0.12,
			Buckets: []telemetry.HistogramBucket{{UpperBoundSeconds: 0.05, Count: 2}},
		}}},
		SGWU: telemetry.SGWU{
			UplinkBitsPerSecond: 12, DownlinkBitsPerSecond: 34,
			ForwardedPackets: 123, ForwardedBytes: 456, LastTrafficAt: &lastTrafficAt,
			FastPathFallbacks: 5, FastPathForwardedPackets: 8, FastPathForwardedBytes: 9,
			FastPathSyncFailures: 6, FastPathRewriteErrors: 7,
			FastPathP95LatencyMillis: 0.002,
			FastPathXDPEgressPasses:  12, FastPathXDPRedirectTargets: 3, FastPathXDPRefreshFailures: 1,
			FastPathRateDrops: 13, FastPathMissingMeters: 2,
		},
	}}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	for _, expected := range []string{
		`sgw_next_sgwc_gtpu_path_failure_reports_total 7`,
		`sgw_next_sgwc_gtpu_path_recovery_reports_total 4`,
		`sgw_next_sgwu_gtpu_bits_per_second{direction="uplink"} 12`,
		`sgw_next_sgwu_gtpu_bits_per_second{direction="downlink"} 34`,
		`sgw_next_sgwu_forwarded_packets_total 123`,
		`sgw_next_sgwu_forwarded_bytes_total 456`,
		`sgw_next_sgwu_last_forwarded_packet_timestamp_seconds 1.700000001e+09`,
		`sgw_next_sgwc_pending_paging 2`,
		`sgw_next_sgwc_control_requests_queued_total 11`,
		`sgw_next_sgwc_control_request_drops_total 2`,
		`# TYPE sgw_next_sgwc_control_request_drops_total counter`,
		`sgw_next_sgwc_mme_relocations_total 4`,
		`sgw_next_sgwc_control_state_relocation_records 1`,
		`sgw_next_sgwc_ddn_throttled_total 5`,
		`# TYPE sgw_next_sgwc_ddn_throttled_total counter`,
		`# TYPE sgw_next_sgwc_paths_down gauge`,
		`sgw_next_sgwc_recovery_counter 42`,
		`sgw_next_sgwc_gtpc_path_up{interface="S11",peer="192.0.2.1:2123"} 1`,
		`sgw_next_sgwc_paths_down 1`,
		`sgw_next_sgwc_restart_notify_failures_total 3`,
		`ddn_to_paging_response_seconds_bucket{qci="9",enb="192.0.2.10",le="0.05"} 2`,
		`ddn_to_paging_response_seconds_bucket{qci="9",enb="192.0.2.10",le="+Inf"} 3`,
		`ddn_to_paging_response_seconds_sum{qci="9",enb="192.0.2.10"} 0.12`,
		`ddn_to_paging_response_seconds_count{qci="9",enb="192.0.2.10"} 3`,
		`sgw_next_sgwu_fast_path_fallback_packets_total 5`,
		`sgw_next_sgwu_fast_path_forwarded_packets_total 8`,
		`sgw_next_sgwu_fast_path_forwarded_bytes_total 9`,
		`sgw_next_sgwu_fast_path_sync_failures_total 6`,
		`sgw_next_sgwu_fast_path_rewrite_errors_total 7`,
		`sgw_next_sgwu_fast_path_p95_milliseconds 0.002`,
		`sgw_next_sgwu_fast_path_xdp_egress_passes_total 12`,
		`# TYPE sgw_next_sgwu_fast_path_xdp_egress_passes_total counter`,
		`sgw_next_sgwu_fast_path_xdp_redirect_targets 3`,
		`sgw_next_sgwu_fast_path_xdp_refresh_failures_total 1`,
		`sgw_next_sgwu_fast_path_rate_drops_total 13`,
		`# TYPE sgw_next_sgwu_fast_path_rate_drops_total counter`,
		`sgw_next_sgwu_fast_path_missing_meters_total 2`,
	} {
		if !strings.Contains(body, expected) {
			t.Fatalf("metrics missing %q:\n%s", expected, body)
		}
	}
}

func TestPagingMetricsPublishedBySampledWorkerOnly(t *testing.T) {
	measurements := &telemetry.PagingReports{ReportCapacityRefusals: 11}
	for _, tc := range []struct {
		name, mode string
		reports    *telemetry.PagingReports
		publish    bool
	}{
		{"worker-zero", "live-sgwu", &telemetry.PagingReports{}, true},
		{"worker", "live-sgwu", measurements, true},
		{"worker-starting", "live-sgwu", nil, false},
		{"controller-with-worker", "live-lte", measurements, false},
		{"controller-with-older-worker", "live-lte", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler := NewHandler(staticProvider{telemetry.Snapshot{Mode: tc.mode, SGWU: telemetry.SGWU{PagingReports: tc.reports, DownlinkReports: 5}}}, Config{})
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			body := response.Body.String()
			for _, series := range []string{"downlink_report_capacity_refusals_total", "deferred_paging_offers", "deferred_paging_offers_retained_total", "deferred_paging_offers_admitted_total", "deferred_paging_offers_removed_total", "downlink_report_datagrams_total", "downlink_reports_acknowledged_total"} {
				if strings.Contains(body, "\nsgw_next_sgwu_"+series+" ") != tc.publish {
					t.Errorf("wrong availability for %s", series)
				}
			}
			if !strings.Contains(body, "\nsgw_next_sgwu_downlink_reports_total 5\n") {
				t.Error("existing counter changed")
			}
		})
	}
}

// TS 29.244 clauses 6.2.3 and 6.2.4: both ends of PFCP load control are on
// /metrics, the SGW-C's view per SGW-U.
func TestMetricsExposePFCPLoadControl(t *testing.T) {
	handler := NewHandler(staticProvider{snapshot: telemetry.Snapshot{
		SGWC: telemetry.SGWC{UserPlanes: []telemetry.SGWCUserPlane{
			{Name: "primary", Address: "10.0.0.2:8805", Associated: true, LoadKnown: true, LoadMetric: 35, Sessions: 12, Selections: 40, FailoverReleases: 3, FailoverFailures: 1},
			{Name: "edge", Address: "10.0.0.3:8805", LoadMetric: 95, OverloadReduction: 75},
		}},
		SGWU: telemetry.SGWU{LoadMetric: 60, OverloadReduction: 0},
	}}, Config{})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	for _, expected := range []string{
		`sgw_next_sgwu_load_metric 60`,
		`sgw_next_sgwu_overload_reduction 0`,
		`sgw_next_sgwc_user_plane_associated{user_plane="primary",address="10.0.0.2:8805"} 1`,
		`sgw_next_sgwc_user_plane_associated{user_plane="edge",address="10.0.0.3:8805"} 0`,
		`sgw_next_sgwc_user_plane_load_metric{user_plane="primary",address="10.0.0.2:8805"} 35`,
		`sgw_next_sgwc_user_plane_overload_reduction{user_plane="edge",address="10.0.0.3:8805"} 75`,
		`sgw_next_sgwc_user_plane_sessions{user_plane="primary",address="10.0.0.2:8805"} 12`,
		`sgw_next_sgwc_user_plane_selections_total{user_plane="primary",address="10.0.0.2:8805"} 40`,
		`# TYPE sgw_next_sgwc_user_plane_selections_total counter`,
		`sgw_next_sgwc_user_plane_failover_releases_total{user_plane="primary",address="10.0.0.2:8805"} 3`,
		`sgw_next_sgwc_user_plane_failover_failures_total{user_plane="primary",address="10.0.0.2:8805"} 1`,
	} {
		if !strings.Contains(body, expected) {
			t.Errorf("metrics lack %s", expected)
		}
	}
}
