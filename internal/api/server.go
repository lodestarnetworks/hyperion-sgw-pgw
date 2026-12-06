package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

type SnapshotProvider interface {
	Snapshot() telemetry.Snapshot
}

type Config struct {
	AllowedOrigins []string
}

func NewHandler(provider SnapshotProvider, config Config) http.Handler {
	if provider == nil {
		panic("api: nil snapshot provider")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthHandler(provider))
	mux.HandleFunc("GET /api/v1/dashboard", dashboardHandler(provider))
	mux.HandleFunc("GET /api/v1/sgwc", sgwcHandler(provider))
	mux.HandleFunc("GET /api/v1/sgwu", sgwuHandler(provider))
	mux.HandleFunc("GET /api/v1/events", eventsHandler(provider))
	mux.HandleFunc("GET /metrics", metricsHandler(provider))
	mux.HandleFunc("OPTIONS /", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	return securityHeaders(cors(config.AllowedOrigins, mux))
}

func dashboardHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, provider.Snapshot())
	}
}

func sgwcHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		snapshot := provider.Snapshot()
		writeJSON(w, http.StatusOK, struct {
			GeneratedAt time.Time      `json:"generatedAt"`
			Mode        string         `json:"mode"`
			Component   telemetry.SGWC `json:"component"`
		}{snapshot.GeneratedAt, snapshot.Mode, snapshot.SGWC})
	}
}

func sgwuHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		snapshot := provider.Snapshot()
		writeJSON(w, http.StatusOK, struct {
			GeneratedAt time.Time      `json:"generatedAt"`
			Mode        string         `json:"mode"`
			Component   telemetry.SGWU `json:"component"`
		}{snapshot.GeneratedAt, snapshot.Mode, snapshot.SGWU})
	}
}

func eventsHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		snapshot := provider.Snapshot()
		limit := 20
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 200 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 200"})
				return
			}
			limit = parsed
		}
		if len(snapshot.Events) > limit {
			snapshot.Events = snapshot.Events[:limit]
		}
		writeJSON(w, http.StatusOK, struct {
			GeneratedAt time.Time         `json:"generatedAt"`
			Mode        string            `json:"mode"`
			Events      []telemetry.Event `json:"events"`
		}{snapshot.GeneratedAt, snapshot.Mode, snapshot.Events})
	}
}

func healthHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		snapshot := provider.Snapshot()
		components := healthComponents(snapshot)
		status := healthState(components)
		code := http.StatusOK
		if status == "down" {
			code = http.StatusServiceUnavailable
		}
		writeJSON(w, code, map[string]any{
			"status":      status,
			"generatedAt": snapshot.GeneratedAt,
			"mode":        snapshot.Mode,
			"components":  components,
		})
	}
}

func healthComponents(snapshot telemetry.Snapshot) map[string]telemetry.State {
	if snapshot.Mode == "live-sgwu" {
		return map[string]telemetry.State{"sgw-u": snapshot.SGWU.State}
	}
	return map[string]telemetry.State{
		"sgw-c": snapshot.SGWC.State,
		"sgw-u": snapshot.SGWU.State,
	}
}

func healthState(components map[string]telemetry.State) string {
	for _, state := range components {
		if state == telemetry.StateDown {
			return "down"
		}
	}
	for _, state := range components {
		if state != telemetry.StateHealthy {
			return "degraded"
		}
	}
	return "healthy"
}

func metricsHandler(provider SnapshotProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		snapshot := provider.Snapshot()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		writeMetric(w, "sgw_next_sgwc_active_sessions", "Current SGW-C session contexts.", float64(snapshot.SGWC.ActiveSessions))
		writeMetric(w, "sgw_next_sgwc_active_bearers", "Current SGW-C EPS bearer contexts.", float64(snapshot.SGWC.ActiveBearers))
		writeMetric(w, "sgw_next_sgwc_active_transactions", "Current in-flight GTPv2-C transactions.", float64(snapshot.SGWC.ActiveTransactions))
		writeMetric(w, "sgw_next_sgwc_retransmissions_total", "Observed GTPv2-C retransmissions.", float64(snapshot.SGWC.Retransmissions))
		writeMetric(w, "sgw_next_sgwc_control_socket_drops_total", "Packets dropped by SGW-C GTPv2-C or PFCP kernel receive queues.", float64(snapshot.SGWC.ControlSocketDrops))
		writeCounter(w, "sgw_next_sgwc_control_requests_queued_total", "S11 and S5-C requests that waited for a busy SGW-C worker.", float64(snapshot.SGWC.ControlRequestsQueued))
		writeCounter(w, "sgw_next_sgwc_control_request_drops_total", "S11 and S5-C requests dropped unanswered: every worker busy and the waiting room full, or waited too long.", float64(snapshot.SGWC.ControlRequestDrops))
		writeCounter(w, "sgw_next_sgwc_peer_restarts_total", "MME or PGW GTPv2-C restart-counter changes observed by SGW-C.", float64(snapshot.SGWC.PeerRestarts))
		writeMetric(w, "sgw_next_sgwc_pending_subscribed_rate_commands", "Subscribed APN-AMBR commands waiting for a confirmed two-hop outcome.", float64(snapshot.SGWC.PendingSubscribedRates))
		writeMetric(w, "sgw_next_sgwc_pending_delete_command_bearers", "Dedicated bearers withheld from SGW-U replay pending the MME-triggered release outcome.", float64(snapshot.SGWC.PendingCommandBearers))
		writeMetric(w, "sgw_next_sgwc_peer_restart_purge_failures_total", "Peer-restart cleanup attempts that could not durably purge every stale control and user-plane session.", float64(snapshot.SGWC.PeerRestartPurgeFailures))
		writeMetric(w, "sgw_next_sgwc_delete_session_pgw_failures_total", "S11 Delete Sessions whose PGW leg failed or timed out; the SGW context was released but the PGW may still hold the PDN connection.", float64(snapshot.SGWC.DeletePGWFailures))
		writeMetric(w, "sgw_next_sgwc_mme_relocations_total", "S11 contexts moved to a new MME by a Modify Bearer carrying its Sender F-TEID (TAU or handover with MME change).", float64(snapshot.SGWC.MMERelocations))
		writeCounter(w, "sgw_next_sgwc_ddn_requests_total", "Downlink Data Notifications sent to the MME.", float64(snapshot.SGWC.DDNRequests))
		writeCounter(w, "sgw_next_sgwc_ddn_throttled_total", "Downlink data reports held because the UE was already being paged (TS 23.401 5.3.4.3).", float64(snapshot.SGWC.DDNThrottled))
		writeCounter(w, "sgw_next_sgwc_modify_relays_skipped_total", "PDN connections whose Modify Bearer was answered without an S5 relay because nothing the PGW tracks changed (TS 23.401 5.3.4.1).", float64(snapshot.SGWC.ModifyRelaysSkipped))
		writeCounter(w, "sgw_next_sgwc_modify_partial_total", "Modify Bearer answered with cause 17 because the PGW of some PDN connections failed; their bearers were marked for removal (TS 29.274 7.2.8).", float64(snapshot.SGWC.ModifyPartial))
		writeCounter(w, "sgw_next_sgwc_echo_requests_total", "GTP-C Echo Requests sent by SGW-C path management.", float64(snapshot.SGWC.EchoRequests))
		writeCounter(w, "sgw_next_sgwc_echo_failures_total", "GTP-C Echo Requests unanswered after retransmissions.", float64(snapshot.SGWC.EchoFailures))
		writeCounter(w, "sgw_next_sgwc_gtpu_path_failure_reports_total", "Remote GTP-U peers reported failed by the associated SGW-U.", float64(snapshot.SGWC.GTPUPathFailureReports))
		writeCounter(w, "sgw_next_sgwc_gtpu_path_recovery_reports_total", "Remote GTP-U peers reported recovered by the associated SGW-U.", float64(snapshot.SGWC.GTPUPathRecoveryReports))
		writeCounter(w, "sgw_next_sgwc_path_failures_total", "GTP-C path failures detected by SGW-C (S11 and S5).", float64(snapshot.SGWC.PathFailures))
		writeMetric(w, "sgw_next_sgwc_paths_down", "GTP-C peers currently in path failure.", float64(snapshot.SGWC.PathsDown))
		writeCounter(w, "sgw_next_sgwc_restart_notifications_total", "PDNs reported to the surviving peer after an MME or PGW restart.", float64(snapshot.SGWC.RestartNotifications))
		writeMetric(w, "sgw_next_sgwc_pending_pgw_restarts", "PGWs with new admission fenced pending restart cleanup and acknowledgement.", float64(snapshot.SGWC.PendingPGWRestarts))
		writeCounter(w, "sgw_next_sgwc_restart_notify_failures_total", "Restart notifications the surviving peer did not accept.", float64(snapshot.SGWC.RestartNotifyFailures))
		writeCounter(w, "sgw_next_sgwc_path_failure_releases_total", "Releases run because an S11 or S5 path stayed down past path_failure_release_after (TS 23.007 clause 20).", float64(snapshot.SGWC.PathReleases))
		writeCounter(w, "sgw_next_sgwc_path_failure_released_pdns_total", "PDN connections released because their S11 or S5 path stayed down.", float64(snapshot.SGWC.PathReleasedPDNs))
		writeCounter(w, "sgw_next_sgwc_overload_held_ddns_total", "Downlink Data Notifications held back because the MME reported overload (TS 29.274 clause 12.3).", float64(snapshot.SGWC.OverloadThrottled))
		writeMetric(w, "sgw_next_sgwc_overloaded_mmes", "MMEs with a valid overload report.", float64(snapshot.SGWC.OverloadedMMEs))
		writeCounter(w, "sgw_next_sgwc_bearer_resource_commands_total", "Bearer Resource Commands from the MME (UE-requested bearer resources).", float64(snapshot.SGWC.ResourceCommands))
		writeCounter(w, "sgw_next_sgwc_bearer_resource_command_failures_total", "Bearer Resource Commands answered with a failure indication.", float64(snapshot.SGWC.ResourceCommandFailures))
		writeCounter(w, "sgw_next_sgwc_connection_set_deletes_total", "Delete PDN Connection Set requests handled (TS 23.007 partial failure).", float64(snapshot.SGWC.ConnectionSetDeletes))
		writeCounter(w, "sgw_next_sgwc_connection_set_released_pdns_total", "PDN connections released because a peer connection set failed.", float64(snapshot.SGWC.ConnectionSetPDNs))
		writeCounter(w, "sgw_next_sgwc_connection_set_update_failures_total", "Update PDN Connection Set requests a PGW did not answer.", float64(snapshot.SGWC.ConnectionSetUpdateFails))
		writeCounter(w, "sgw_next_sgwc_trace_activations_total", "Subscriber trace sessions activated by the MME (TS 32.422).", float64(snapshot.SGWC.TraceActivations))
		writeCounter(w, "sgw_next_sgwc_trace_deactivations_total", "Subscriber trace sessions deactivated by the MME.", float64(snapshot.SGWC.TraceDeactivations))
		writeMetric(w, "sgw_next_sgwc_active_traces", "UEs with an active subscriber trace on this SGW.", float64(snapshot.SGWC.ActiveTraces))
		writeCounter(w, "sgw_next_sgwc_trace_records_total", "Trace records written.", float64(snapshot.SGWC.TraceRecords))
		writeCounter(w, "sgw_next_sgwc_trace_record_failures_total", "Trace records that could not be written.", float64(snapshot.SGWC.TraceRecordFailures))
		writeCounter(w, "sgw_next_sgwc_suspends_total", "Suspend Notifications from the MME (CS fallback or SRVCC to GERAN/UTRAN).", float64(snapshot.SGWC.Suspends))
		writeCounter(w, "sgw_next_sgwc_resumes_total", "Suspensions ended by Resume Notification or Modify Bearer.", float64(snapshot.SGWC.Resumes))
		writeCounter(w, "sgw_next_sgwc_suspend_relay_failures_total", "Suspend or Resume Notifications a PGW refused or did not answer.", float64(snapshot.SGWC.SuspendRelayFailures))
		writeCounter(w, "sgw_next_sgwc_suspended_downlink_discards_total", "Downlink reports for suspended UEs discarded instead of paging.", float64(snapshot.SGWC.SuspendedDrops))
		writeMetric(w, "sgw_next_sgwc_suspended_ues", "UEs whose EPS bearers the MME has suspended.", float64(snapshot.SGWC.SuspendedUEs))
		writeCounter(w, "sgw_next_sgwc_change_notifications_total", "Change Notifications relayed to the PGW and accepted (location reporting).", float64(snapshot.SGWC.ChangeNotifications))
		writeCounter(w, "sgw_next_sgwc_change_notification_failures_total", "Change Notifications a PGW refused or did not answer.", float64(snapshot.SGWC.ChangeNotifyFailures))
		writeCounter(w, "sgw_next_sgwc_indirect_forwarding_requests_total", "Create Indirect Data Forwarding Tunnel requests (S1-based handover).", float64(snapshot.SGWC.ForwardingRequests))
		writeCounter(w, "sgw_next_sgwc_indirect_forwarding_rejected_total", "Create Indirect Data Forwarding Tunnel requests refused.", float64(snapshot.SGWC.ForwardingRejected))
		writeCounter(w, "sgw_next_sgwc_indirect_forwarding_expired_total", "Indirect forwarding tunnel sets removed because the MME never deleted them.", float64(snapshot.SGWC.ForwardingExpired))
		writeMetric(w, "sgw_next_sgwc_indirect_forwarding_tunnels", "Indirect data forwarding tunnels currently installed.", float64(snapshot.SGWC.ForwardingTunnels))
		writeCounter(w, "sgw_next_sgwc_path_failure_release_failures_total", "PDN connections a path failure release could not release; each is retried while the path stays down.", float64(snapshot.SGWC.PathReleaseFailures))
		writeCounter(w, "sgw_next_sgwc_create_replacements_total", "Stale PDN connections replaced by a new Create Session.", float64(snapshot.SGWC.CreateReplacements))
		if len(snapshot.SGWC.Paths) > 0 {
			fmt.Fprintln(w, "# HELP sgw_next_sgwc_gtpc_path_up Latest completed Echo result (1 up, 0 down).")
			fmt.Fprintln(w, "# TYPE sgw_next_sgwc_gtpc_path_up gauge")
			for _, path := range snapshot.SGWC.Paths {
				up := 0
				if path.Up {
					up = 1
				}
				fmt.Fprintf(w, "sgw_next_sgwc_gtpc_path_up{interface=%q,peer=%q} %d\n", path.Interface, path.Peer.String(), up)
			}
		}
		durableState := 0.0
		if snapshot.SGWC.DurableStateEnabled {
			durableState = 1
		}
		tailRecovered := 0.0
		if snapshot.SGWC.StateTailRecovered {
			tailRecovered = 1
		}
		writeMetric(w, "sgw_next_sgwc_control_state_durable", "Durable SGW-C session ownership enabled (1 enabled, 0 volatile).", durableState)
		writeMetric(w, "sgw_next_sgwc_control_state_wal_bytes", "SGW-C durable journal size in bytes.", float64(snapshot.SGWC.StateWALBytes))
		writeMetric(w, "sgw_next_sgwc_control_state_wal_records_total", "SGW-C durable session transitions appended or recovered.", float64(snapshot.SGWC.StateWALRecords))
		writeMetric(w, "sgw_next_sgwc_control_state_starts_total", "SGW-C starts recorded in the durable journal.", float64(snapshot.SGWC.StateStarts))
		writeMetric(w, "sgw_next_sgwc_control_state_compactions_total", "Atomic SGW-C durable journal compactions completed by this process.", float64(snapshot.SGWC.StateCompactions))
		writeMetric(w, "sgw_next_sgwc_control_state_recovered_sessions", "SGW-C sessions recovered at this process start.", float64(snapshot.SGWC.RecoveredSessions))
		writeMetric(w, "sgw_next_sgwc_control_state_tail_recovered", "A partial final SGW-C journal record was safely truncated at this start.", tailRecovered)
		writeMetric(w, "sgw_next_sgwc_control_state_relocation_records", "MME relocation records (journal record format 2) in the SGW-C journal. SGW-C releases without MME relocation support refuse to start while it is non-zero; a clean stop or sgw-c --rewrite-wal-v1 folds them into snapshots.", float64(snapshot.SGWC.StateRelocationRecords))
		writeMetric(w, "sgw_next_sgwc_recovery_counter", "Current SGW-C GTPv2 recovery counter.", float64(snapshot.SGWC.RecoveryCounter))
		usageDurable := 0.0
		if snapshot.SGWC.PFCPUsageDurable {
			usageDurable = 1
		}
		usageTailRecovered := 0.0
		if snapshot.SGWC.PFCPUsageWALTailRecovered {
			usageTailRecovered = 1
		}
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_ledger_durable", "Durable SGW-C PFCP usage-report reconciliation enabled.", usageDurable)
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_checkpoints", "Current duplicate-detection checkpoints in the SGW-C usage ledger.", float64(snapshot.SGWC.PFCPUsageCheckpoints))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_reports_accepted_total", "PFCP usage reports durably accepted by SGW-C.", float64(snapshot.SGWC.PFCPUsageAccepted))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_reports_duplicate_total", "Duplicate PFCP usage reports safely acknowledged by SGW-C.", float64(snapshot.SGWC.PFCPUsageDuplicates))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_sequence_gaps_total", "Out-of-order PFCP usage reports rejected by SGW-C.", float64(snapshot.SGWC.PFCPUsageSequenceGaps))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_sequence_conflicts_total", "Altered duplicate PFCP usage reports rejected by SGW-C.", float64(snapshot.SGWC.PFCPUsageConflicts))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_uplink_packets_total", "Uplink packets reported by SGW-U and accepted by SGW-C.", float64(snapshot.SGWC.PFCPUsageUplinkPackets))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_downlink_packets_total", "Downlink packets reported by SGW-U and accepted by SGW-C.", float64(snapshot.SGWC.PFCPUsageDownlinkPackets))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_uplink_bytes_total", "Uplink bytes reported by SGW-U and accepted by SGW-C.", float64(snapshot.SGWC.PFCPUsageUplinkBytes))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_downlink_bytes_total", "Downlink bytes reported by SGW-U and accepted by SGW-C.", float64(snapshot.SGWC.PFCPUsageDownlinkBytes))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_ledger_wal_bytes", "Current SGW-C PFCP usage-ledger journal size.", float64(snapshot.SGWC.PFCPUsageWALBytes))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_ledger_wal_records_total", "Durable SGW-C PFCP usage-ledger records.", float64(snapshot.SGWC.PFCPUsageWALRecords))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_ledger_compactions_total", "Atomic SGW-C PFCP usage-ledger compactions.", float64(snapshot.SGWC.PFCPUsageWALCompactions))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_ledger_tail_recovered", "Whether a partial SGW-C usage-ledger tail was safely recovered at startup.", usageTailRecovered)
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_checkpoint_remove_failures_total", "Usage checkpoint tombstones that could not be persisted after session deletion.", float64(snapshot.SGWC.PFCPUsageRemoveFailures))
		writeMetric(w, "sgw_next_sgwc_pfcp_usage_immediate_failures_total", "Query URR or Session Deletion usage reports from the SGW-U that could not be decoded or recorded; that usage is missing from SGW-CDRs.", float64(snapshot.SGWC.PFCPUsageImmediateFailures))
		if records := snapshot.SGWC.CDR; records != nil {
			writeMetric(w, "sgw_next_sgwc_cdr_open_records", "PDN connections with an open SGW-CDR.", float64(records.OpenRecords))
			writeMetric(w, "sgw_next_sgwc_cdr_records_total", "SGW-CDRs written to CDR files, partial records included.", float64(records.Records))
			writeMetric(w, "sgw_next_sgwc_cdr_partial_records_total", "Partial SGW-CDRs closed by a volume, time or container limit.", float64(records.Partials))
			writeMetric(w, "sgw_next_sgwc_cdr_files_total", "TS 32.297 CDR files completed.", float64(records.Files))
			writeMetric(w, "sgw_next_sgwc_cdr_write_failures_total", "CDR encodings, journal writes or file writes that failed; records are retried.", float64(records.WriteFailures))
			writeMetric(w, "sgw_next_sgwc_cdr_usage_query_failures_total", "Container changes closed without fresh usage from the SGW-U.", float64(records.UsageQueryFailures))
			writeMetric(w, "sgw_next_sgwc_cdr_identity_missing_total", "CDRs written without an enabled identity because the identity vault could not provide it.", float64(records.IdentityMissing))
		}
		writeMetric(w, "sgw_next_sgwc_pending_paging", "Current DDNs awaiting bearer activation after acceptance or temporary rejection for mobility or a paging restriction.", float64(snapshot.SGWC.PendingPaging))
		writeDDNPagingHistograms(w, snapshot.SGWC.DDNPagingHistograms)
		fmt.Fprintf(w, "# HELP pfcp_association_state One-hot SGW-U PFCP association state.\n")
		fmt.Fprintf(w, "# TYPE pfcp_association_state gauge\n")
		for _, state := range []string{"associated", "grace", "reconciling", "unavailable"} {
			value := 0
			if snapshot.SGWU.PFCPAssociationPhase == state {
				value = 1
			}
			fmt.Fprintf(w, "pfcp_association_state{node=\"sgw-u\",state=\"%s\"} %d\n", state, value)
		}
		writeMetric(w, "pfcp_grace_seconds_remaining", "Seconds remaining before SGW-U PFCP grace expiry.", snapshot.SGWU.PFCPGraceSecondsRemaining)
		writeMetric(w, "sgw_next_sgwu_pfcp_grace_entries_total", "SGW-U PFCP grace entries.", float64(snapshot.SGWU.PFCPGraceEntries))
		writeMetric(w, "sgw_next_sgwu_pfcp_grace_expirations_total", "SGW-U PFCP grace expirations.", float64(snapshot.SGWU.PFCPGraceExpirations))
		writeMetric(w, "sgw_next_sgwu_pfcp_reconciliations_total", "Completed SGW-U PFCP reconciliations.", float64(snapshot.SGWU.PFCPReconciliations))
		writeMetric(w, "sgw_next_sgwu_pfcp_socket_drops_total", "Packets dropped by the SGW-U PFCP kernel receive queue.", float64(snapshot.SGWU.PFCPSocketDrops))
		writeMetric(w, "sgw_next_sgwu_pfcp_messages_received_total", "PFCP messages received by SGW-U.", float64(snapshot.SGWU.PFCPMessagesRX))
		writeMetric(w, "sgw_next_sgwu_pfcp_messages_sent_total", "PFCP messages sent by SGW-U.", float64(snapshot.SGWU.PFCPMessagesTX))
		writeMetric(w, "sgw_next_sgwu_pfcp_errors_total", "Malformed, timed-out, queue-dropped, or socket-dropped SGW-U PFCP messages.", float64(snapshot.SGWU.PFCPErrors))
		writeMetric(w, "sgw_next_sgwu_pfcp_sessions", "Current SGW-U PFCP sessions.", float64(snapshot.SGWU.PFCPSessions))
		writeMetric(w, "sgw_next_sgwu_load_metric", "Load this SGW-U advertises in PFCP Load Control Information, percent of max_sessions (TS 29.244 clause 6.2.3).", float64(snapshot.SGWU.LoadMetric))
		writeMetric(w, "sgw_next_sgwu_overload_reduction", "Signalling reduction this SGW-U asks for in PFCP Overload Control Information, percent (TS 29.244 clause 6.2.4).", float64(snapshot.SGWU.OverloadReduction))
		writeUserPlanes(w, snapshot.SGWC.UserPlanes)
		writeMetric(w, "sgw_next_sgwu_sessions_installed_total", "SGW-U sessions installed in this process.", float64(snapshot.SGWU.SessionsInstalledTotal))
		writeMetric(w, "sgw_next_sgwu_sessions_removed_total", "SGW-U sessions removed in this process.", float64(snapshot.SGWU.SessionsRemovedTotal))
		writeMetric(w, "sgw_next_sgwu_pdrs", "Installed SGW-U packet detection rules.", float64(snapshot.SGWU.PDRs))
		writeMetric(w, "sgw_next_sgwu_fars", "Installed SGW-U forwarding action rules.", float64(snapshot.SGWU.FARs))
		fmt.Fprintf(w, "# HELP sgw_next_sgwu_gtpu_bits_per_second Current GTP-U bit rate by direction.\n")
		fmt.Fprintf(w, "# TYPE sgw_next_sgwu_gtpu_bits_per_second gauge\n")
		fmt.Fprintf(w, "sgw_next_sgwu_gtpu_bits_per_second{direction=\"uplink\"} %d\n", snapshot.SGWU.UplinkBitsPerSecond)
		fmt.Fprintf(w, "sgw_next_sgwu_gtpu_bits_per_second{direction=\"downlink\"} %d\n", snapshot.SGWU.DownlinkBitsPerSecond)
		writeMetric(w, "sgw_next_sgwu_packets_per_second", "Current SGW-U packet forwarding rate.", float64(snapshot.SGWU.PacketsPerSecond))
		writeMetric(w, "sgw_next_sgwu_forwarded_packets_total", "GTP-U packets successfully forwarded by SGW-U in this process.", float64(snapshot.SGWU.ForwardedPackets))
		writeMetric(w, "sgw_next_sgwu_forwarded_bytes_total", "Inner GTP-U bytes successfully forwarded by SGW-U in this process.", float64(snapshot.SGWU.ForwardedBytes))
		lastTrafficTimestamp := float64(0)
		if snapshot.SGWU.LastTrafficAt != nil {
			lastTrafficTimestamp = float64(snapshot.SGWU.LastTrafficAt.Unix())
		}
		writeMetric(w, "sgw_next_sgwu_last_forwarded_packet_timestamp_seconds", "Unix timestamp of the most recently observed successfully forwarded GTP-U packet, or zero before first traffic.", lastTrafficTimestamp)
		writeDirectionalPacketMetrics(w, snapshot.SGWU)
		writeLatencyHistogram(w, "sgw_next_sgwu_processing_latency_seconds", "Internal SGW-U processing latency from ingress to successful egress.", snapshot.SGWU.LatencyHistogram)
		writeMetric(w, "sgw_next_sgwu_processing_latency_seconds_p50", "Approximate p50 internal SGW-U processing latency.", snapshot.SGWU.P50LatencyMillis/1_000)
		writeMetric(w, "sgw_next_sgwu_processing_latency_seconds_p99", "Approximate p99 internal SGW-U processing latency.", snapshot.SGWU.P99LatencyMillis/1_000)
		writeMetric(w, "sgw_next_sgwu_processing_latency_seconds_p999", "Approximate p99.9 internal SGW-U processing latency.", snapshot.SGWU.P999LatencyMillis/1_000)
		writeMetric(w, "sgw_next_sgwu_processing_latency_seconds_max", "Maximum observed internal SGW-U processing latency.", snapshot.SGWU.MaxLatencyMillis/1_000)
		writeMetric(w, "sgw_next_sgwu_forwarding_p95_milliseconds", "Approximate p95 SGW-U forwarding-handler latency for the active dataplane backend.", snapshot.SGWU.P95LatencyMillis)
		writeMetric(w, "sgw_next_sgwu_access_socket_drops_total", "Packets dropped by the SGW-U S1-U kernel receive queue.", float64(snapshot.SGWU.AccessSocketDrops))
		writeMetric(w, "sgw_next_sgwu_core_socket_drops_total", "Packets dropped by the SGW-U S5-U kernel receive queue.", float64(snapshot.SGWU.CoreSocketDrops))
		writeMetric(w, "sgw_next_sgwu_unknown_teids_total", "GTP-U packets received with an unknown TEID.", float64(snapshot.SGWU.UnknownTEIDs))
		writeMetric(w, "sgw_next_sgwu_drop_no_session_total", "GTP-U packets dropped because no PFCP session matched the TEID.", float64(snapshot.SGWU.UnknownTEIDs))
		writeMetric(w, "sgw_next_sgwu_drop_malformed_total", "Malformed GTP-U packets dropped by SGW-U.", float64(snapshot.SGWU.MalformedPackets))
		writeMetric(w, "sgw_next_sgwu_drop_queue_full_total", "Packets dropped by bounded SGW-U internal or transmit queues.", float64(snapshot.SGWU.QueueFullDrops))
		writeMetric(w, "sgw_next_sgwu_unauthorized_peers_total", "GTP-U packets dropped from non-allowlisted peer addresses.", float64(snapshot.SGWU.UnauthorizedPeers))
		writeMetric(w, "sgw_next_sgwu_downlink_reports_total", "Idle-downlink PFCP report triggers queued by the user plane.", float64(snapshot.SGWU.DownlinkReports))
		// Only the worker owns these counters. A combined controller scrape
		// must not duplicate a worker or synthesize zeros for an older one.
		if snapshot.Mode == "live-sgwu" && snapshot.SGWU.PagingReports != nil {
			writeDeferredPagingMetrics(w, snapshot.SGWU.PagingReports)
		}
		writeMetric(w, "sgw_next_sgwu_error_indications_total", "GTP-U Error Indications sent for unknown tunnel IDs.", float64(snapshot.SGWU.ErrorIndications))
		writeCounter(w, "sgw_next_sgwu_echo_requests_sent_total", "GTP-U path Echo Requests sent including retransmissions.", float64(snapshot.SGWU.PathEchoSent))
		writeCounter(w, "sgw_next_sgwu_echo_retransmits_total", "GTP-U Echo Requests retransmitted with the original sequence.", float64(snapshot.SGWU.PathEchoRetries))
		writeCounter(w, "sgw_next_sgwu_echo_responses_matched_total", "Validated GTP-U Echo Responses matched to pending probes.", float64(snapshot.SGWU.PathEchoReplies))
		writeCounter(w, "sgw_next_sgwu_path_failures_total", "GTP-U peer paths declared failed after all allowed retransmissions.", float64(snapshot.SGWU.PathEchoFailures))
		writeCounter(w, "sgw_next_sgwu_path_recoveries_total", "Failed GTP-U paths subsequently answering a probe.", float64(snapshot.SGWU.PathEchoRecoveries))
		writeMetric(w, "sgw_next_sgwu_paths_down", "Monitored GTP-U paths last observed down.", float64(snapshot.SGWU.PathEchoDown))
		writeCounter(w, "sgw_next_sgwu_path_reports_acknowledged_total", "Sxa Node Report transactions accepted for GTP-U paths.", float64(snapshot.SGWU.PathReportAcknowledged))
		writeCounter(w, "sgw_next_sgwu_path_reports_failed_total", "Sxa Node Report transactions not confirmed for GTP-U paths.", float64(snapshot.SGWU.PathReportFailed))
		writeCounter(w, "sgw_next_sgwu_echo_write_errors_total", "Local errors sending GTP-U Echo Requests.", float64(snapshot.SGWU.PathEchoWriteErrors))
		writeMetric(w, "sgw_next_sgwu_error_reports_sent_total", "PFCP Error Indication Reports acknowledged by the controller.", float64(snapshot.SGWU.ErrorReportsSent))
		writeMetric(w, "sgw_next_sgwu_error_reports_failed_total", "PFCP Error Indication Reports dropped from the queue or not acknowledged.", float64(snapshot.SGWU.ErrorReportsFailed))
		writeMetric(w, "sgw_next_sgwu_end_markers_total", "GTP-U End Marker packets sent after a control-plane path switch.", float64(snapshot.SGWU.EndMarkers))
		writeMetric(w, "sgw_next_sgwu_buffered_packets", "Packets currently retained for idle LTE bearers.", float64(snapshot.SGWU.BufferedPackets))
		writeMetric(w, "sgw_next_sgwu_buffered_bytes", "Bytes currently retained for idle LTE bearers.", float64(snapshot.SGWU.BufferedBytes))
		writeMetric(w, "sgw_next_sgwu_buffer_enqueued_total", "Downlink packets accepted into bounded bearer buffers.", float64(snapshot.SGWU.BufferEnqueued))
		writeMetric(w, "sgw_next_sgwu_buffer_flushed_total", "Buffered downlink packets released after access activation.", float64(snapshot.SGWU.BufferFlushed))
		writeMetric(w, "sgw_next_sgwu_buffer_expired_total", "Buffered downlink packets discarded after their hold time.", float64(snapshot.SGWU.BufferExpired))
		writeMetric(w, "sgw_next_sgwu_buffer_overflow_drops_total", "Downlink packets discarded by per-bearer or per-QCI buffer limits.", float64(snapshot.SGWU.BufferOverflowDrops))
		writeMetric(w, "sgw_next_sgwu_buffer_purged_total", "Buffered packets discarded by PFCP buffer disposal or session deletion.", float64(snapshot.SGWU.BufferPurged))
		writeMetric(w, "sgw_next_sgwu_fast_path_fallback_packets_total", "GTP-U packets deliberately passed from TCX to the portable SGW-U path.", float64(snapshot.SGWU.FastPathFallbacks))
		writeMetric(w, "sgw_next_sgwu_fast_path_route_misses_total", "TCX fast-path packets passed to the portable SGW-U because the kernel FIB had no resolved next hop or the frame exceeded the route MTU.", float64(snapshot.SGWU.FastPathRouteMisses))
		writeMetric(w, "sgw_next_sgwu_fast_path_forwarded_packets_total", "GTP-U packets forwarded by the TCX fast path.", float64(snapshot.SGWU.FastPathForwardedPackets))
		writeMetric(w, "sgw_next_sgwu_qer_gate_drops_total", "GTP-U packets rejected by a closed PFCP QER gate.", float64(snapshot.SGWU.QERGateDrops))
		writeMetric(w, "sgw_next_sgwu_qer_rate_drops_total", "GTP-U packets rejected by PFCP QER maximum-bitrate policing.", float64(snapshot.SGWU.QERRateDrops))
		writeMetric(w, "sgw_next_sgwu_urr_metered_packets_total", "Post-QER packets observed by PFCP usage reporting rules; telemetry only.", float64(snapshot.SGWU.URRMeteredPackets))
		writeMetric(w, "sgw_next_sgwu_urr_metered_bytes_total", "Post-QER bytes observed by PFCP usage reporting rules; telemetry only.", float64(snapshot.SGWU.URRMeteredBytes))
		writeMetric(w, "sgw_next_sgwu_urr_threshold_events_total", "Telemetry reporting thresholds crossed by PFCP usage reporting rules.", float64(snapshot.SGWU.URRThresholdEvents))
		writeMetric(w, "sgw_next_sgwu_urr_active_meters", "Active PFCP usage meters that have observed traffic.", float64(snapshot.SGWU.URRActiveMeters))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_generated_total", "PFCP usage reports generated by SGW-U.", float64(snapshot.SGWU.UsageReportsGenerated))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_sent_total", "PFCP usage reports acknowledged by SGW-C.", float64(snapshot.SGWU.UsageReportsSent))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_retried_total", "PFCP usage-report delivery retries by SGW-U.", float64(snapshot.SGWU.UsageReportsRetried))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_failed_total", "PFCP usage-report delivery attempts that failed.", float64(snapshot.SGWU.UsageReportsFailed))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_pending", "PFCP usage reports awaiting acknowledgement.", float64(snapshot.SGWU.UsageReportsPending))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_report_queue_full_total", "PFCP usage reports delayed by a full delivery queue.", float64(snapshot.SGWU.UsageReportQueueFull))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_counter_resets_total", "PFCP usage meters whose cumulative counters moved backwards.", float64(snapshot.SGWU.UsageCounterResets))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_tracked_urrs", "PFCP usage-reporting rules tracked by the report emitter.", float64(snapshot.SGWU.UsageTrackedURRs))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_reports_immediate_total", "PFCP usage reports returned in Query URR and Session Deletion Responses.", float64(snapshot.SGWU.UsageReportsImmediate))
		writeMetric(w, "sgw_next_sgwu_pfcp_usage_immediate_failures_total", "Query URR or Session Deletion usage reports that could not be measured or encoded; that usage is missing from SGW-CDRs.", float64(snapshot.SGWU.UsageImmediateFailures))
		writeMetric(w, "sgw_next_sgwu_fast_path_forwarded_bytes_total", "Inner GTP-U bytes forwarded by the TCX fast path.", float64(snapshot.SGWU.FastPathForwardedBytes))
		writeMetric(w, "sgw_next_sgwu_fast_path_sync_failures_total", "PFCP session changes that could not be installed in the TCX maps and remained on the portable path.", float64(snapshot.SGWU.FastPathSyncFailures))
		writeMetric(w, "sgw_next_sgwu_fast_path_rewrite_errors_total", "TCX packets dropped after a checksum or packet rewrite helper failed.", float64(snapshot.SGWU.FastPathRewriteErrors))
		writeMetric(w, "sgw_next_sgwu_fast_path_p95_milliseconds", "Sampled p95 TCX program parse, map lookup, and rewrite latency.", snapshot.SGWU.FastPathP95LatencyMillis)
		writeCounter(w, "sgw_next_sgwu_fast_path_xdp_egress_passes_total", "XDP-mode packets the XDP program owned but passed to the TCX program because their egress device cannot transmit XDP frames.", float64(snapshot.SGWU.FastPathXDPEgressPasses))
		writeMetric(w, "sgw_next_sgwu_fast_path_xdp_redirect_targets", "Devices the XDP program can currently redirect to (fast_path.mode: xdp).", float64(snapshot.SGWU.FastPathXDPRedirectTargets))
		writeCounter(w, "sgw_next_sgwu_fast_path_rate_drops_total", "Packets the kernel fast path dropped for a PFCP QER maximum bit rate; also in sgw_next_sgwu_qer_rate_drops_total.", float64(snapshot.SGWU.FastPathRateDrops))
		writeCounter(w, "sgw_next_sgwu_fast_path_missing_meters_total", "Kernel rules whose QER bucket was not staged; the packets took the portable path. Must remain zero.", float64(snapshot.SGWU.FastPathMissingMeters))
		writeCounter(w, "sgw_next_sgwu_fast_path_xdp_refresh_failures_total", "Failed refreshes of the XDP redirect targets; an unconfirmed device takes the TCX path.", float64(snapshot.SGWU.FastPathXDPRefreshFailures))
		writeMetric(w, "sgw_next_sgwu_runtime_heap_objects_bytes", "Bytes occupied by live and unswept Go heap objects.", float64(snapshot.SGWU.RuntimeHeapObjectsBytes))
		writeMetric(w, "sgw_next_sgwu_runtime_goroutines", "Current Go goroutine count.", float64(snapshot.SGWU.RuntimeGoroutines))
		writeMetric(w, "sgw_next_sgwu_runtime_gc_pause_seconds_p99", "Approximate cumulative p99 Go GC stop-the-world pause.", snapshot.SGWU.RuntimeGCPauseP99Millis/1_000)
		writeMetric(w, "sgw_next_sgwu_runtime_gc_pause_seconds_max", "Largest observed Go GC stop-the-world pause bucket.", snapshot.SGWU.RuntimeGCPauseMaxMillis/1_000)
		writeLatencyHistogram(w, "sgw_next_sgwu_runtime_gc_pause_seconds", "Go GC stop-the-world pause distribution.", snapshot.SGWU.RuntimeGCPauseHistogram)
		fmt.Fprintf(w, "# HELP sgw_next_sgwu_buffer_class_packets Current buffered packets by QCI pool; qci=0 is the default pool.\n")
		fmt.Fprintf(w, "# TYPE sgw_next_sgwu_buffer_class_packets gauge\n")
		fmt.Fprintf(w, "# HELP sgw_next_sgwu_buffer_class_bytes Current buffered bytes by QCI pool; qci=0 is the default pool.\n")
		fmt.Fprintf(w, "# TYPE sgw_next_sgwu_buffer_class_bytes gauge\n")
		for _, d := range snapshot.SGWU.Scheduler {
			fmt.Fprintf(w, "sgw_next_sgwu_scheduler_voice_reserved_bps{direction=%q} %d\n", d.Direction, d.VoiceReservedBPS)
			fmt.Fprintf(w, "sgw_next_sgwu_scheduler_voice_budget_bps{direction=%q} %d\n", d.Direction, d.VoiceBudgetBPS)
			fmt.Fprintf(w, "sgw_next_sgwu_scheduler_signalling_bps{direction=%q} %d\n", d.Direction, d.SignallingBPS)
			fmt.Fprintf(w, "sgw_next_sgwu_scheduler_capacity_bps{direction=%q} %d\n", d.Direction, d.CapacityBPS)
			for _, c := range d.Classes {
				fmt.Fprintf(w, "sgw_next_sgwu_scheduler_queued_packets{direction=%q,class=%q} %d\n", d.Direction, c.Class, c.QueuedPackets)
				fmt.Fprintf(w, "sgw_next_sgwu_scheduler_dequeued_packets_total{direction=%q,class=%q} %d\n", d.Direction, c.Class, c.DequeuedPackets)
				fmt.Fprintf(w, "sgw_next_sgwu_scheduler_overflow_packets_total{direction=%q,class=%q} %d\n", d.Direction, c.Class, c.OverflowPackets)
				fmt.Fprintf(w, "sgw_next_sgwu_scheduler_stale_packets_total{direction=%q,class=%q} %d\n", d.Direction, c.Class, c.StalePackets)
			}
		}
		for _, class := range snapshot.SGWU.BufferClasses {
			fmt.Fprintf(w, "sgw_next_sgwu_buffer_class_packets{qci=\"%d\"} %d\n", class.QCI, class.CurrentPackets)
			fmt.Fprintf(w, "sgw_next_sgwu_buffer_class_bytes{qci=\"%d\"} %d\n", class.QCI, class.CurrentBytes)
		}
	}
}

func writeDirectionalPacketMetrics(w http.ResponseWriter, snapshot telemetry.SGWU) {
	fmt.Fprintln(w, "# HELP sgw_next_sgwu_packets_total SGW-U packets by direction and ingress/egress stage, counted at the socket: they include the GTP-U path traffic in sgw_next_sgwu_path_packets_total.")
	fmt.Fprintln(w, "# TYPE sgw_next_sgwu_packets_total counter")
	for i, n := range snapshot.UplinkWorkerPackets {
		fmt.Fprintf(w, "sgw_next_sgwu_worker_rx_packets_total{direction=\"uplink\",worker=\"%d\"} %d\n", i, n)
	}
	for i, n := range snapshot.DownlinkWorkerPackets {
		fmt.Fprintf(w, "sgw_next_sgwu_worker_rx_packets_total{direction=\"downlink\",worker=\"%d\"} %d\n", i, n)
	}
	fmt.Fprintf(w, "sgw_next_sgwu_packets_total{direction=\"uplink\",stage=\"rx\"} %d\n", snapshot.UplinkRXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_packets_total{direction=\"uplink\",stage=\"tx\"} %d\n", snapshot.UplinkTXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_packets_total{direction=\"downlink\",stage=\"rx\"} %d\n", snapshot.DownlinkRXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_packets_total{direction=\"downlink\",stage=\"tx\"} %d\n", snapshot.DownlinkTXPackets)
	fmt.Fprintln(w, "# HELP sgw_next_sgwu_bytes_total SGW-U wire bytes by direction and ingress/egress stage.")
	fmt.Fprintln(w, "# TYPE sgw_next_sgwu_bytes_total counter")
	fmt.Fprintf(w, "sgw_next_sgwu_bytes_total{direction=\"uplink\",stage=\"rx\"} %d\n", snapshot.UplinkRXBytes)
	fmt.Fprintf(w, "sgw_next_sgwu_bytes_total{direction=\"uplink\",stage=\"tx\"} %d\n", snapshot.UplinkTXBytes)
	fmt.Fprintf(w, "sgw_next_sgwu_bytes_total{direction=\"downlink\",stage=\"rx\"} %d\n", snapshot.DownlinkRXBytes)
	fmt.Fprintf(w, "sgw_next_sgwu_bytes_total{direction=\"downlink\",stage=\"tx\"} %d\n", snapshot.DownlinkTXBytes)
	fmt.Fprintln(w, "# HELP sgw_next_sgwu_path_packets_total GTP-U path traffic (Echo, Error Indication, unsupported messages) by side and stage, TS 29.281 clause 7.2.")
	fmt.Fprintln(w, "# TYPE sgw_next_sgwu_path_packets_total counter")
	fmt.Fprintf(w, "sgw_next_sgwu_path_packets_total{side=\"access\",stage=\"rx\"} %d\n", snapshot.AccessPathRXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_path_packets_total{side=\"access\",stage=\"tx\"} %d\n", snapshot.AccessPathTXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_path_packets_total{side=\"core\",stage=\"rx\"} %d\n", snapshot.CorePathRXPackets)
	fmt.Fprintf(w, "sgw_next_sgwu_path_packets_total{side=\"core\",stage=\"tx\"} %d\n", snapshot.CorePathTXPackets)
}

func writeLatencyHistogram(w http.ResponseWriter, name, help string, buckets []telemetry.HistogramBucket) {
	fmt.Fprintf(w, "# HELP %s %s\n", name, help)
	fmt.Fprintf(w, "# TYPE %s histogram\n", name)
	if len(buckets) == 0 {
		fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} 0\n%s_count 0\n", name, name)
		return
	}
	for index, bucket := range buckets {
		if index == len(buckets)-1 {
			fmt.Fprintf(w, "%s_bucket{le=\"+Inf\"} %d\n", name, bucket.Count)
			continue
		}
		fmt.Fprintf(w, "%s_bucket{le=\"%g\"} %d\n", name, bucket.UpperBoundSeconds, bucket.Count)
	}
	fmt.Fprintf(w, "%s_count %d\n", name, buckets[len(buckets)-1].Count)
}

func writeDDNPagingHistograms(w http.ResponseWriter, histograms []telemetry.DDNPagingHistogram) {
	fmt.Fprintln(w, "# HELP ddn_to_paging_response_seconds Time from SGW-C DDN dispatch to successful S11 Modify Bearer completion.")
	fmt.Fprintln(w, "# TYPE ddn_to_paging_response_seconds histogram")
	for _, histogram := range histograms {
		labels := fmt.Sprintf("qci=\"%d\",enb=\"%s\"", histogram.QCI, escapeMetricLabel(histogram.ENB))
		for _, bucket := range histogram.Buckets {
			le := strconv.FormatFloat(bucket.UpperBoundSeconds, 'g', -1, 64)
			fmt.Fprintf(w, "ddn_to_paging_response_seconds_bucket{%s,le=\"%s\"} %d\n", labels, le, bucket.Count)
		}
		fmt.Fprintf(w, "ddn_to_paging_response_seconds_bucket{%s,le=\"+Inf\"} %d\n", labels, histogram.Count)
		fmt.Fprintf(w, "ddn_to_paging_response_seconds_sum{%s} %g\n", labels, histogram.SumSeconds)
		fmt.Fprintf(w, "ddn_to_paging_response_seconds_count{%s} %d\n", labels, histogram.Count)
	}
}

func escapeMetricLabel(value string) string {
	value = strings.ReplaceAll(value, "\\", "\\\\")
	value = strings.ReplaceAll(value, "\n", "\\n")
	return strings.ReplaceAll(value, "\"", "\\\"")
}

func writeMetric(w http.ResponseWriter, name, help string, value float64) {
	fmt.Fprintf(w, "# HELP %s %s\n", name, help)
	fmt.Fprintf(w, "# TYPE %s gauge\n", name)
	fmt.Fprintf(w, "%s %g\n", name, value)
}

func writeDeferredPagingMetrics(w http.ResponseWriter, reports *telemetry.PagingReports) {
	writeCounter(w, "sgw_next_sgwu_downlink_report_capacity_refusals_total", "Downlink report offers refused by the scheduler at capacity, including repeat offers and those later admitted.", float64(reports.ReportCapacityRefusals))
	paging := reports.DeferredPaging
	writeMetric(w, "sgw_next_sgwu_deferred_paging_offers", "Retained paging offers waiting for or undergoing a local admission check.", float64(paging.Pending))
	writeCounter(w, "sgw_next_sgwu_deferred_paging_offers_retained_total", "Distinct paging offers retained after a capacity refusal.", float64(paging.Retained))
	writeCounter(w, "sgw_next_sgwu_deferred_paging_offers_admitted_total", "Retained offers later admitted to the local PFCP report scheduler.", float64(paging.Admitted))
	writeCounter(w, "sgw_next_sgwu_deferred_paging_offers_removed_total", "Retained offers removed before scheduler admission.", float64(paging.Removed))
	writeCounter(w, "sgw_next_sgwu_downlink_report_datagrams_total", "Downlink PFCP Session Report Request datagrams successfully written to the local UDP socket, including retransmissions.", float64(reports.ReportDatagrams))
	writeCounter(w, "sgw_next_sgwu_downlink_reports_acknowledged_total", "Downlink PFCP report transactions with a matched, accepted Session Report Response.", float64(reports.ReportsAcknowledged))
}

func writeCounter(w http.ResponseWriter, name, help string, value float64) {
	fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s counter\n%s %g\n", name, help, name, name, value)
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func cors(allowedOrigins []string, next http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		allowed[strings.TrimRight(origin, "/")] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := strings.TrimRight(r.Header.Get("Origin"), "/")
		if origin != "" {
			if _, ok := allowed[origin]; ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Accept, Content-Type")
				w.Header().Set("Vary", "Origin")
			}
		}
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// writeUserPlanes renders the SGW-C's view of each SGW-U.
func writeUserPlanes(w http.ResponseWriter, planes []telemetry.SGWCUserPlane) {
	if len(planes) == 0 {
		return
	}
	family := func(name, help string, value func(telemetry.SGWCUserPlane) float64) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name)
		for _, plane := range planes {
			fmt.Fprintf(w, "%s{user_plane=%q,address=%q} %g\n", name, plane.Name, plane.Address, value(plane))
		}
	}
	family("sgw_next_sgwc_user_plane_associated", "SGW-U PFCP association state seen by the SGW-C (1 associated).", func(p telemetry.SGWCUserPlane) float64 { return boolFloat(p.Associated) })
	family("sgw_next_sgwc_user_plane_load_metric", "Load the SGW-U last reported in PFCP Load Control Information, percent; 0 until reported.", func(p telemetry.SGWCUserPlane) float64 { return float64(p.LoadMetric) })
	family("sgw_next_sgwc_user_plane_overload_reduction", "Signalling reduction the SGW-U currently asks for in PFCP Overload Control Information, percent.", func(p telemetry.SGWCUserPlane) float64 { return float64(p.OverloadReduction) })
	family("sgw_next_sgwc_user_plane_sessions", "PDN connections placed on the SGW-U.", func(p telemetry.SGWCUserPlane) float64 { return float64(p.Sessions) })
	fmt.Fprintf(w, "# HELP sgw_next_sgwc_user_plane_selections_total New PDN connections placed on the SGW-U since the SGW-C started.\n# TYPE sgw_next_sgwc_user_plane_selections_total counter\n")
	for _, plane := range planes {
		fmt.Fprintf(w, "sgw_next_sgwc_user_plane_selections_total{user_plane=%q,address=%q} %d\n", plane.Name, plane.Address, plane.Selections)
	}
	fmt.Fprintf(w, "# HELP sgw_next_sgwc_user_plane_failover_releases_total PDN connections released for reactivation because their SGW-U stayed lost (user_plane_failover_after).\n# TYPE sgw_next_sgwc_user_plane_failover_releases_total counter\n")
	for _, plane := range planes {
		fmt.Fprintf(w, "sgw_next_sgwc_user_plane_failover_releases_total{user_plane=%q,address=%q} %d\n", plane.Name, plane.Address, plane.FailoverReleases)
	}
	fmt.Fprintf(w, "# HELP sgw_next_sgwc_user_plane_failover_failures_total PDN connections of a lost SGW-U whose local release failed; retried while the SGW-U stays lost.\n# TYPE sgw_next_sgwc_user_plane_failover_failures_total counter\n")
	for _, plane := range planes {
		fmt.Fprintf(w, "sgw_next_sgwc_user_plane_failover_failures_total{user_plane=%q,address=%q} %d\n", plane.Name, plane.Address, plane.FailoverFailures)
	}
}

func boolFloat(v bool) float64 {
	if v {
		return 1
	}
	return 0
}
