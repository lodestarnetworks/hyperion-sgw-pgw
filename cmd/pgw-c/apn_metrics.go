package main

import (
	"sort"
	"strings"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

type pgwcAPNCounts struct {
	sessions    int
	bearers     int
	withdrawing int
	rates       telemetry.PGWSubscribedRates
}

// pgwcMetricScope labels metrics that describe one PGW-C process rather than
// one APN. Session metrics are emitted separately for every configured APN.
func pgwcMetricScope(value config.PGWC) string {
	apns := pgwcConfiguredAPNs(value)
	if len(apns) == 1 {
		return apns[0]
	}
	if len(apns) > 1 {
		return "multiple"
	}
	return "unconfigured"
}

func pgwcAPNSessionMetrics(value config.PGWC, sessions []session.Session) ([]pgwapi.Metric, map[string]telemetry.PGWSubscribedRates) {
	counts := make(map[string]pgwcAPNCounts)
	for _, apn := range pgwcConfiguredAPNs(value) {
		counts[apn] = pgwcAPNCounts{}
	}
	for _, current := range sessions {
		apn := strings.ToLower(strings.TrimSpace(current.APN))
		if apn == "" {
			apn = "unmatched"
		}
		currentCounts := counts[apn]
		currentCounts.sessions++
		if current.State == session.StateDeleting {
			currentCounts.withdrawing++
		}
		if current.SubscribedRatePending() {
			currentCounts.rates.Pending++
			created := current.RateCommand.CreatedAt.Unix()
			if created > 0 && (currentCounts.rates.OldestPendingUnix == 0 || created < currentCounts.rates.OldestPendingUnix) {
				currentCounts.rates.OldestPendingUnix = created
			}
			if current.RateCommand.Phase == session.RateReportFailure && current.GxSessionID != "" {
				currentCounts.rates.WithdrawnAwaitingGx++
			}
		}
		currentCounts.bearers += len(current.DedicatedBearers)
		counts[apn] = currentCounts
	}

	apns := make([]string, 0, len(counts))
	for apn := range counts {
		apns = append(apns, apn)
	}
	sort.Strings(apns)
	metrics := make([]pgwapi.Metric, 0, len(apns)*6)
	rates := make(map[string]telemetry.PGWSubscribedRates, len(apns))
	for _, apn := range apns {
		rates[apn] = counts[apn].rates
		labels := map[string]string{"node": "pgw-c", "apn": apn}
		metrics = append(metrics,
			pgwapi.Metric{Name: "lodestar_pgw_subscribed_rate_oldest_pending_timestamp_seconds", Help: "Unix time of the oldest pending subscribed APN-AMBR change, or zero if none is pending.", Type: "gauge", Labels: labels, Value: float64(rates[apn].OldestPendingUnix)},
			pgwapi.Metric{Name: "lodestar_pgw_subscribed_rate_commands_pending", Help: "PDNs with a subscribed APN-AMBR change in progress.", Type: "gauge", Labels: labels, Value: float64(rates[apn].Pending)},
			pgwapi.Metric{Name: "lodestar_pgw_subscribed_rate_withdrawals_awaiting_gx", Help: "Withdrawn PDNs retaining a subscribed APN-AMBR failure report until PCRF acknowledgement.", Type: "gauge", Labels: labels, Value: float64(rates[apn].WithdrawnAwaitingGx)},
			pgwapi.Metric{Name: "lodestar_pgw_sgw_restart_withdrawals_pending", Help: "PGW-C PDNs retaining resources until restart withdrawal is confirmed.", Type: "gauge", Labels: labels, Value: float64(counts[apn].withdrawing)},
			pgwapi.Metric{Name: "pfcp_sessions_active", Help: "Active PGW-C sessions by APN.", Type: "gauge", Labels: labels, Value: float64(counts[apn].sessions)},
			pgwapi.Metric{Name: "lodestar_pgw_dedicated_bearers_active", Help: "Active dedicated EPS bearers owned by PGW-C, by APN.", Type: "gauge", Labels: labels, Value: float64(counts[apn].bearers)},
		)
	}
	return metrics, rates
}

func pgwcConfiguredAPNs(value config.PGWC) []string {
	seen := make(map[string]struct{}, len(value.APNProfiles)+1)
	for _, profile := range value.APNProfiles {
		if apn := strings.ToLower(strings.TrimSpace(profile.APN)); apn != "" {
			seen[apn] = struct{}{}
		}
	}
	if len(seen) == 0 {
		if apn := strings.ToLower(strings.TrimSpace(value.APN)); apn != "" {
			seen[apn] = struct{}{}
		}
	}
	apns := make([]string, 0, len(seen))
	for apn := range seen {
		apns = append(apns, apn)
	}
	sort.Strings(apns)
	return apns
}

// pgwcRestorationMetrics exports path management, restart handling and
// request-robustness counters in both single-worker and worker mode.
func pgwcRestoration(counters gateway.Counters, transport gtptransport.Counters, recovery uint8, paths []pathmgmt.PathState) telemetry.PGWC {
	return telemetry.PGWC{
		S6bRegistrations: counters.S6bRegistrations,
		S6bRefusals:      counters.S6bRefusals,
		S6bFailures:      counters.S6bFailures,
		S6bReleases:      counters.S6bReleases,

		ControlRequestsQueued: transport.QueuedRequests, ControlRequestDrops: transport.WorkerDrops + transport.QueueExpired,
		EchoRequests: counters.EchoRequests, EchoFailures: counters.EchoFailures,
		PathFailures: counters.PathFailures, PathsDown: counters.PathsDown, PeerRestarts: counters.PeerRestarts, RestartMarksPending: counters.RestartMarksPending,
		CreateReplacements: counters.CreateReplacements, PCOIgnored: counters.PCOIgnored,
		PathReleases: counters.PathReleases, PathReleasedPDNs: counters.PathReleasedPDNs, PathReleaseFailures: counters.PathReleaseFailures,
		ChangeNotifications: counters.ChangeNotifications, LocationReports: counters.LocationReports,
		Suspends: counters.Suspends, Resumes: counters.Resumes, SuspendedPDNs: counters.SuspendedPDNs,
		TraceActivations: counters.TraceActivations, TraceDeactivations: counters.TraceDeactivations, ActiveTraces: counters.ActiveTraces,
		TraceRecords: counters.TraceRecords, TraceRecordFailures: counters.TraceRecordFailures,
		ConnectionSetDeletes: counters.ConnectionSetDeletes, ConnectionSetPDNs: counters.ConnectionSetPDNs,
		ResourceCommands: counters.ResourceCommands, ResourceRefusals: counters.ResourceRefusals,
		PCSCFUpdates: counters.PCSCFUpdates, PCSCFReleases: counters.PCSCFReleases, PCSCFFailures: counters.PCSCFFailures,
		RecoveryCounter: recovery, Paths: paths,
		HandoversToWLAN: counters.HandoversToWLAN, HandoversTo3GPP: counters.HandoversTo3GPP, HandoverFailures: counters.HandoverFailures,
		LegReleases: counters.LegReleases, LegReleaseFailures: counters.LegReleaseFailures, LegReleasesPending: counters.LegReleasesPending,
		HandoverBearersRestored: counters.HandoverBearersRestored, HandoverBearersLost: counters.HandoverBearersLost,
	}
}

// pgwcAccessCounts counts the PDN connections of each access, so the NOC
// sees how many UEs use Wi-Fi (S2b, S2a) next to LTE (S5).
func pgwcAccessCounts(sessions []session.Session) map[string]uint64 {
	counts := map[string]uint64{session.AccessS5.String(): 0}
	for _, current := range sessions {
		counts[current.Access.String()]++
	}
	return counts
}

func pgwcAccessMetrics(counters telemetry.PGWC, labels map[string]string) []pgwapi.Metric {
	with := func(key, value string) map[string]string {
		out := make(map[string]string, len(labels)+1)
		for k, v := range labels {
			out[k] = v
		}
		out[key] = value
		return out
	}
	metrics := []pgwapi.Metric{
		{Name: "lodestar_pgw_handovers_total", Help: "PDN connections handed over between E-UTRAN and WLAN with their address kept (TS 23.402).", Type: "counter", Labels: with("direction", "to_wlan"), Value: float64(counters.HandoversToWLAN)},
		{Name: "lodestar_pgw_handovers_total", Help: "PDN connections handed over between E-UTRAN and WLAN with their address kept (TS 23.402).", Type: "counter", Labels: with("direction", "to_3gpp"), Value: float64(counters.HandoversTo3GPP)},
		{Name: "lodestar_pgw_handover_failures_total", Help: "Handover requests refused after the PDN connection was found: PGW-U, S6b or commit failure.", Type: "counter", Labels: labels, Value: float64(counters.HandoverFailures)},
		{Name: "lodestar_pgw_access_leg_releases_total", Help: "Access legs left by a handover and confirmed released by their SGW, ePDG or TWAN.", Type: "counter", Labels: labels, Value: float64(counters.LegReleases)},
		{Name: "lodestar_pgw_access_leg_release_failures_total", Help: "Access legs left by a handover forgotten without a confirmed release.", Type: "counter", Labels: labels, Value: float64(counters.LegReleaseFailures)},
		{Name: "lodestar_pgw_access_leg_releases_pending", Help: "Access legs left by a handover and not yet released.", Type: "gauge", Labels: labels, Value: float64(counters.LegReleasesPending)},
		{Name: "lodestar_pgw_handover_bearers_restored_total", Help: "Dedicated bearers set up again on the new access after a handover.", Type: "counter", Labels: labels, Value: float64(counters.HandoverBearersRestored)},
		{Name: "lodestar_pgw_handover_bearers_lost_total", Help: "Dedicated bearers the new access refused after a handover; their traffic stays on the default bearer.", Type: "counter", Labels: labels, Value: float64(counters.HandoverBearersLost)},
	}
	accesses := make([]string, 0, len(counters.PDNsByAccess))
	for access := range counters.PDNsByAccess {
		accesses = append(accesses, access)
	}
	sort.Strings(accesses)
	for _, access := range accesses {
		metrics = append(metrics, pgwapi.Metric{Name: "lodestar_pgw_pdn_connections", Help: "PDN connections by access reference point (S5, S2b, S2a).", Type: "gauge", Labels: with("access", access), Value: float64(counters.PDNsByAccess[access])})
	}
	return metrics
}

func pgwcRestorationMetrics(counters telemetry.PGWC, labels map[string]string) []pgwapi.Metric {
	metrics := []pgwapi.Metric{
		{Name: "lodestar_pgw_s6b_registrations_total", Help: "PDN connections registered with the 3GPP AAA server.", Type: "counter", Labels: labels, Value: float64(counters.S6bRegistrations)},
		{Name: "lodestar_pgw_s6b_refusals_total", Help: "PDN registrations refused by the 3GPP AAA server.", Type: "counter", Labels: labels, Value: float64(counters.S6bRefusals)},
		{Name: "lodestar_pgw_s6b_failures_total", Help: "PDN registrations without a usable AAA answer.", Type: "counter", Labels: labels, Value: float64(counters.S6bFailures)},
		{Name: "lodestar_pgw_s6b_releases_total", Help: "PDN connections marked for removal at the AAA server request.", Type: "counter", Labels: labels, Value: float64(counters.S6bReleases)},
		{Name: "lodestar_pgw_control_recovery_counter", Help: "Current advertised PGW-C GTPv2 recovery counter.", Type: "gauge", Labels: labels, Value: float64(counters.RecoveryCounter)},
		{Name: "lodestar_pgw_echo_requests_total", Help: "GTP-C Echo Requests sent to SGWs.", Type: "counter", Labels: labels, Value: float64(counters.EchoRequests)},
		{Name: "lodestar_pgw_control_requests_queued_total", Help: "S5-C requests that waited for a busy PGW-C worker.", Type: "counter", Labels: labels, Value: float64(counters.ControlRequestsQueued)},
		{Name: "lodestar_pgw_control_request_drops_total", Help: "S5-C requests dropped unanswered: every worker busy and the waiting room full, or waited too long.", Type: "counter", Labels: labels, Value: float64(counters.ControlRequestDrops)},
		{Name: "lodestar_pgw_echo_failures_total", Help: "GTP-C Echo Requests unanswered after retransmissions.", Type: "counter", Labels: labels, Value: float64(counters.EchoFailures)},
		{Name: "lodestar_pgw_path_failures_total", Help: "S5 GTP-C path failures detected.", Type: "counter", Labels: labels, Value: float64(counters.PathFailures)},
		{Name: "lodestar_pgw_paths_down", Help: "SGW peers currently in path failure.", Type: "gauge", Labels: labels, Value: float64(counters.PathsDown)},
		{Name: "lodestar_pgw_sgw_restart_marks_pending", Help: "SGW peers with incomplete restart journal or PDN marking.", Type: "gauge", Labels: labels, Value: float64(counters.RestartMarksPending)},
		{Name: "lodestar_pgw_peer_restarts_total", Help: "SGW restart-counter changes observed.", Type: "counter", Labels: labels, Value: float64(counters.PeerRestarts)},
		{Name: "lodestar_pgw_create_replacements_total", Help: "Stale PDNs replaced by a new Create Session.", Type: "counter", Labels: labels, Value: float64(counters.CreateReplacements)},
		{Name: "lodestar_pgw_pco_ignored_total", Help: "Unparseable UE PCO/ePCO containers skipped.", Type: "counter", Labels: labels, Value: float64(counters.PCOIgnored)},
		{Name: "lodestar_pgw_bearer_resource_commands_total", Help: "Bearer Resource Commands received (UE-requested bearer resources).", Type: "counter", Labels: labels, Value: float64(counters.ResourceCommands)},
		{Name: "lodestar_pgw_bearer_resource_refusals_total", Help: "Bearer Resource Commands refused with a failure indication.", Type: "counter", Labels: labels, Value: float64(counters.ResourceRefusals)},
		{Name: "lodestar_pgw_pcscf_restoration_updates_total", Help: "P-CSCF restorations that sent the UE a new P-CSCF list (TS 23.380).", Type: "counter", Labels: labels, Value: float64(counters.PCSCFUpdates)},
		{Name: "lodestar_pgw_pcscf_restoration_releases_total", Help: "P-CSCF restorations that released the PDN connection for reactivation.", Type: "counter", Labels: labels, Value: float64(counters.PCSCFReleases)},
		{Name: "lodestar_pgw_pcscf_restoration_failures_total", Help: "P-CSCF restorations not confirmed by the SGW or dropped.", Type: "counter", Labels: labels, Value: float64(counters.PCSCFFailures)},
		{Name: "lodestar_pgw_connection_set_deletes_total", Help: "Delete PDN Connection Set requests handled (TS 23.007 partial failure).", Type: "counter", Labels: labels, Value: float64(counters.ConnectionSetDeletes)},
		{Name: "lodestar_pgw_connection_set_withdrawn_pdns_total", Help: "PDN connections withdrawn because a peer connection set failed.", Type: "counter", Labels: labels, Value: float64(counters.ConnectionSetPDNs)},
		{Name: "lodestar_pgw_trace_activations_total", Help: "Subscriber trace sessions activated through the SGW (TS 32.422).", Type: "counter", Labels: labels, Value: float64(counters.TraceActivations)},
		{Name: "lodestar_pgw_trace_deactivations_total", Help: "Subscriber trace sessions deactivated.", Type: "counter", Labels: labels, Value: float64(counters.TraceDeactivations)},
		{Name: "lodestar_pgw_active_traces", Help: "PDN connections with an active subscriber trace.", Type: "gauge", Labels: labels, Value: float64(counters.ActiveTraces)},
		{Name: "lodestar_pgw_trace_records_total", Help: "Trace records written.", Type: "counter", Labels: labels, Value: float64(counters.TraceRecords)},
		{Name: "lodestar_pgw_trace_record_failures_total", Help: "Trace records that could not be written.", Type: "counter", Labels: labels, Value: float64(counters.TraceRecordFailures)},
		{Name: "lodestar_pgw_suspends_total", Help: "Suspend Notifications answered on S5 (CS fallback or SRVCC).", Type: "counter", Labels: labels, Value: float64(counters.Suspends)},
		{Name: "lodestar_pgw_resumes_total", Help: "Suspensions ended by Resume Notification or Modify Bearer.", Type: "counter", Labels: labels, Value: float64(counters.Resumes)},
		{Name: "lodestar_pgw_suspended_pdns", Help: "PDN connections whose UE is suspended.", Type: "gauge", Labels: labels, Value: float64(counters.SuspendedPDNs)},
		{Name: "lodestar_pgw_change_notifications_total", Help: "Change Notifications answered on S5 (location reporting).", Type: "counter", Labels: labels, Value: float64(counters.ChangeNotifications)},
		{Name: "lodestar_pgw_location_reports_total", Help: "UE locations queued for the PCRF from Change Notification or Modify Bearer.", Type: "counter", Labels: labels, Value: float64(counters.LocationReports)},
		{Name: "lodestar_pgw_path_failure_releases_total", Help: "Releases run because an S5 path stayed down past path_failure_release_after (TS 23.007 clause 20).", Type: "counter", Labels: labels, Value: float64(counters.PathReleases)},
		{Name: "lodestar_pgw_path_failure_released_pdns_total", Help: "PDN connections withdrawn because their S5 path stayed down.", Type: "counter", Labels: labels, Value: float64(counters.PathReleasedPDNs)},
		{Name: "lodestar_pgw_path_failure_release_failures_total", Help: "PDN connections a path failure release could not mark; retried while the path stays down.", Type: "counter", Labels: labels, Value: float64(counters.PathReleaseFailures)},
	}
	for _, path := range counters.Paths {
		up := 0.0
		if path.Up {
			up = 1
		}
		metrics = append(metrics, pgwapi.Metric{
			Name: "lodestar_pgw_gtpc_path_up", Help: "Latest completed Echo result (1 up, 0 down).", Type: "gauge",
			Labels: map[string]string{"node": "pgw-c", "interface": path.Interface, "peer": path.Peer.String()}, Value: up,
		})
	}
	return metrics
}
