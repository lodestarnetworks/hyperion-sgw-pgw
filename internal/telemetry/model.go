package telemetry

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	"time"
)

type State string

const (
	StateHealthy  State = "healthy"
	StateDegraded State = "degraded"
	StateDown     State = "down"
	StateStarting State = "starting"
)

type Severity string

const (
	SeverityInfo    Severity = "info"
	SeverityWarning Severity = "warning"
	SeverityError   Severity = "error"
)

type Peer struct {
	Name         string  `json:"name"`
	Interface    string  `json:"interface"`
	Address      string  `json:"address"`
	State        State   `json:"state"`
	RTTMillis    float64 `json:"rttMillis"`
	MissedEchoes uint64  `json:"missedEchoes"`
}

type Procedure struct {
	Name              string  `json:"name"`
	Requests          uint64  `json:"requests"`
	Successes         uint64  `json:"successes"`
	Failures          uint64  `json:"failures"`
	Active            uint64  `json:"active"`
	P95DurationMillis float64 `json:"p95DurationMillis"`
}

type HistogramBucket struct {
	UpperBoundSeconds float64 `json:"upperBoundSeconds"`
	Count             uint64  `json:"count"`
}

type DDNPagingHistogram struct {
	QCI        uint8             `json:"qci"`
	ENB        string            `json:"enb"`
	Count      uint64            `json:"count"`
	SumSeconds float64           `json:"sumSeconds"`
	Buckets    []HistogramBucket `json:"buckets"`
}

// SGITUN is present only for the portable PGW-U. An unavailable sample omits
// both absolute link counters, including when a previously readable link moves.
type SGITUN struct {
	ReadSuccess    bool               `json:"readSuccess"`
	DroppedPackets *TUNDroppedPackets `json:"droppedPackets,omitempty"`
}

type TUNDroppedPackets struct {
	RX uint64 `json:"rx"`
	TX uint64 `json:"tx"`
}

// PGWU reports aggregate packet handling results from the worker.
type PGWU struct {
	QuotaDrops             uint64        `json:"quotaDrops,omitempty"`
	SGITUN                 *SGITUN       `json:"sgiTun,omitempty"`
	SGIRouterSolicitations uint64        `json:"sgiRouterSolicitations,omitempty"`
	EndMarkersSent         uint64        `json:"endMarkersSent"`
	EndMarkerSendErrors    uint64        `json:"endMarkerSendErrors"`
	FastPath               *PGWUFastPath `json:"fastPath,omitempty"`
	// UsageReportsImmediate counts PFCP usage reports carried in Query URR
	// and Session Deletion responses; UsageImmediateFailures those that
	// could not be measured, so their usage is missing from charging.
	UsageReportsImmediate  uint64 `json:"usageReportsImmediate,omitempty"`
	UsageImmediateFailures uint64 `json:"usageImmediateFailures,omitempty"`
}

// PGWUFastPath reports the PGW-U TCX kernel fast path. Its packets and bytes
// are also included in the worker's totals; fallbacks and route misses went
// on through the portable path and are not losses.
type PGWUFastPath struct {
	Sessions        uint64 `json:"sessions"`
	UplinkPackets   uint64 `json:"uplinkPackets"`
	UplinkBytes     uint64 `json:"uplinkBytes"`
	DownlinkPackets uint64 `json:"downlinkPackets"`
	DownlinkBytes   uint64 `json:"downlinkBytes"`
	FallbackPackets uint64 `json:"fallbackPackets"`
	RouteMisses     uint64 `json:"routeMisses"`
	RateDrops       uint64 `json:"rateDrops"`
	RewriteErrors   uint64 `json:"rewriteErrors"`
	SyncFailures    uint64 `json:"syncFailures"`
	MissingState    uint64 `json:"missingState"`
	// XDP mode only: owned packets handed to the TCX stage because their
	// egress device cannot take XDP frames, current redirect targets, and
	// failed refreshes of that set.
	XDPEgressPasses          uint64 `json:"xdpEgressPasses,omitempty"`
	XDPRedirectTargets       uint64 `json:"xdpRedirectTargets,omitempty"`
	XDPRefreshFailures       uint64 `json:"xdpRefreshFailures,omitempty"`
	DedicatedUplinkPackets   uint64 `json:"dedicatedUplinkPackets,omitempty"`
	DedicatedDownlinkPackets uint64 `json:"dedicatedDownlinkPackets,omitempty"`
	DedicatedBearers         uint64 `json:"dedicatedBearers,omitempty"`
}

// PGWSubscribedRates counts unfinished subscription changes by APN (TS 23.401 §5.4.2.2).
type PGWSubscribedRates struct {
	OldestPendingUnix   int64  `json:"oldestPendingUnix"`
	Pending             uint64 `json:"pending"`
	WithdrawnAwaitingGx uint64 `json:"withdrawnAwaitingGx"`
}

// PGWCGy is online charging (Gy, TS 32.299) on a PGW-C. Uncontrolled
// sessions run without credit control after a failed OCS exchange under
// failure handling CONTINUE; dropped terminations are final usage the OCS
// never received.
type PGWCGy struct {
	Peers               uint64 `json:"peers"`
	PeersReady          uint64 `json:"peersReady"`
	Sessions            uint64 `json:"sessions"`
	Uncontrolled        uint64 `json:"uncontrolled"`
	Terminating         uint64 `json:"terminating"`
	RequestFailures     uint64 `json:"requestFailures"`
	Denied              uint64 `json:"denied"`
	ContinueFailures    uint64 `json:"continueFailures"`
	QuotaExhausted      uint64 `json:"quotaExhausted"`
	FinalUnits          uint64 `json:"finalUnits"`
	ReAuths             uint64 `json:"reAuths"`
	Aborts              uint64 `json:"aborts"`
	TerminationsDropped uint64 `json:"terminationsDropped"`
	ApplyFailures       uint64 `json:"applyFailures"`
}

// PGWCGx reports how the PGW-C handled its PCRF (TS 29.212). Lost sessions
// are Gx sessions the PCRF no longer holds after it restarted (clause 4.5.21).
type PGWCGx struct {
	PCRFRestarts           uint64 `json:"pcrfRestarts"`
	LostSessions           int64  `json:"lostSessions"`
	LostSessionsTotal      uint64 `json:"lostSessionsTotal"`
	SuppressedUpdates      uint64 `json:"suppressedUpdates"`
	RestartReleases        uint64 `json:"restartReleases"`
	RestartReleaseFailures uint64 `json:"restartReleaseFailures"`
	InitialRuleFailures    uint64 `json:"initialRuleFailures"`
	AccessReports          uint64 `json:"accessReports"`
}

// PGWCRadiusAccounting is SGi RADIUS accounting on a PGW-C (TS 29.061
// clause 16, RFC 2866). Acknowledged, Unconfirmed and QueueDrops keep the
// meaning they had in the Start/Stop-only client: requests a server
// confirmed, requests that ran out of attempts, and records lost before
// they could be sent. Pending records are journaled, not yet acknowledged.
type PGWCRadiusAccounting struct {
	Acknowledged    uint64 `json:"acknowledged"`
	Unconfirmed     uint64 `json:"unconfirmed"`
	QueueDrops      uint64 `json:"queueDrops"`
	Servers         uint64 `json:"servers"`
	ServersUp       uint64 `json:"serversUp"`
	Sessions        uint64 `json:"sessions"`
	Pending         uint64 `json:"pending"`
	Starts          uint64 `json:"starts"`
	Interims        uint64 `json:"interims"`
	Stops           uint64 `json:"stops"`
	Failures        uint64 `json:"failures"`
	IdentityMissing uint64 `json:"identityMissing"`
}

// ChargingRecords is a gateway's offline charging (TS 32.251 CDRs).
type ChargingRecords struct {
	OpenRecords     uint64 `json:"openRecords"`
	Records         uint64 `json:"records"`
	Partials        uint64 `json:"partials"`
	Files           uint64 `json:"files"`
	WriteFailures   uint64 `json:"writeFailures"`
	IdentityMissing uint64 `json:"identityMissing"`
	// UsageQueryFailures counts containers closed without fresh usage from
	// the user plane.
	UsageQueryFailures uint64 `json:"usageQueryFailures,omitempty"`
}

// PGWC is the control-plane telemetry served by each PGW-C process.
type PGWC struct {
	S6bReady         *bool  `json:"s6bReady,omitempty"`
	S6bBindings      uint64 `json:"s6bBindings,omitempty"`
	S6bRegistrations uint64 `json:"s6bRegistrations"`
	S6bRefusals      uint64 `json:"s6bRefusals"`
	S6bFailures      uint64 `json:"s6bFailures"`
	S6bReleases      uint64 `json:"s6bReleases"`

	GxReady              *bool                         `json:"gxReady,omitempty"`
	Gx                   *PGWCGx                       `json:"gx,omitempty"`
	Gy                   *PGWCGy                       `json:"gy,omitempty"`
	RadiusAccounting     *PGWCRadiusAccounting         `json:"radiusAccounting,omitempty"`
	CDR                  *ChargingRecords              `json:"cdr,omitempty"`
	SubscribedRatesByAPN map[string]PGWSubscribedRates `json:"subscribedRatesByAPN,omitempty"`
	RestartMarksPending  uint64                        `json:"restartMarksPending"`
	EchoRequests         uint64                        `json:"echoRequests"`
	EchoFailures         uint64                        `json:"echoFailures"`
	PathFailures         uint64                        `json:"pathFailures"`
	PathsDown            uint64                        `json:"pathsDown"`
	PeerRestarts         uint64                        `json:"peerRestarts"`
	CreateReplacements   uint64                        `json:"createReplacements"`
	PCOIgnored           uint64                        `json:"pcoIgnored"`
	PathReleases         uint64                        `json:"pathReleases"`
	PathReleasedPDNs     uint64                        `json:"pathReleasedPdns"`
	PathReleaseFailures  uint64                        `json:"pathReleaseFailures"`
	ChangeNotifications  uint64                        `json:"changeNotifications"`
	LocationReports      uint64                        `json:"locationReports"`
	Suspends             uint64                        `json:"suspends"`
	Resumes              uint64                        `json:"resumes"`
	SuspendedPDNs        uint64                        `json:"suspendedPdns"`
	TraceActivations     uint64                        `json:"traceActivations"`
	TraceDeactivations   uint64                        `json:"traceDeactivations"`
	ActiveTraces         uint64                        `json:"activeTraces"`
	TraceRecords         uint64                        `json:"traceRecords"`
	TraceRecordFailures  uint64                        `json:"traceRecordFailures"`
	ConnectionSetDeletes uint64                        `json:"connectionSetDeletes"`
	ConnectionSetPDNs    uint64                        `json:"connectionSetPdns"`
	ResourceCommands     uint64                        `json:"resourceCommands"`
	ResourceRefusals     uint64                        `json:"resourceRefusals"`
	PCSCFUpdates         uint64                        `json:"pcscfUpdates"`
	PCSCFReleases        uint64                        `json:"pcscfReleases"`
	PCSCFFailures        uint64                        `json:"pcscfFailures"`
	RecoveryCounter      uint8                         `json:"recoveryCounter"`
	Paths                []pathmgmt.PathState          `json:"paths"`
	// ControlRequestsQueued counts S5-C requests that waited for a busy
	// worker; ControlRequestDrops those dropped with every worker busy and
	// the waiting room full, or retired after waiting too long.
	ControlRequestsQueued uint64 `json:"controlRequestsQueued"`
	ControlRequestDrops   uint64 `json:"controlRequestDrops"`

	// Non-3GPP access (TS 23.402): PDN connections by access (S5, S2b,
	// S2a), handovers between E-UTRAN and WLAN, the release of the legs
	// they left, and the dedicated bearers set up again after them.
	PDNsByAccess            map[string]uint64 `json:"pdnsByAccess,omitempty"`
	HandoversToWLAN         uint64            `json:"handoversToWlan"`
	HandoversTo3GPP         uint64            `json:"handoversTo3gpp"`
	HandoverFailures        uint64            `json:"handoverFailures"`
	LegReleases             uint64            `json:"legReleases"`
	LegReleaseFailures      uint64            `json:"legReleaseFailures"`
	LegReleasesPending      uint64            `json:"legReleasesPending"`
	HandoverBearersRestored uint64            `json:"handoverBearersRestored"`
	HandoverBearersLost     uint64            `json:"handoverBearersLost"`
}

// SGWCUserPlane is one SGW-U as its SGW-C sees it: PFCP association and the
// load and overload it last reported (TS 29.244 clauses 6.2.3, 6.2.4).
type SGWCUserPlane struct {
	Name              string `json:"name"`
	Address           string `json:"address"`
	Associated        bool   `json:"associated"`
	LoadKnown         bool   `json:"loadKnown"`
	LoadMetric        uint8  `json:"loadMetric"`
	OverloadReduction uint8  `json:"overloadReduction"`
	Sessions          uint64 `json:"sessions"`
	Selections        uint64 `json:"selections"`
	FailoverReleases  uint64 `json:"failoverReleases"`
	FailoverFailures  uint64 `json:"failoverFailures"`
}

type SGWC struct {
	UserPlanes         []SGWCUserPlane      `json:"userPlanes,omitempty"`
	Paths              []pathmgmt.PathState `json:"paths"`
	State              State                `json:"state"`
	UptimeSeconds      uint64               `json:"uptimeSeconds"`
	ActiveSessions     uint64               `json:"activeSessions"`
	ActiveBearers      uint64               `json:"activeBearers"`
	ActiveTransactions uint64               `json:"activeTransactions"`
	Retransmissions    uint64               `json:"retransmissions"`
	ControlSocketDrops uint64               `json:"controlSocketDrops"`
	// ControlRequestsQueued counts S11 and S5-C requests that waited for a
	// busy worker; ControlRequestDrops those dropped with every worker busy
	// and the waiting room full, or retired after waiting too long.
	ControlRequestsQueued     uint64 `json:"controlRequestsQueued"`
	ControlRequestDrops       uint64 `json:"controlRequestDrops"`
	TransactionCollisions     uint64 `json:"transactionCollisions"`
	PeerRestarts              uint64 `json:"peerRestarts"`
	PendingSubscribedRates    uint64 `json:"pendingSubscribedRates"`
	PendingCommandBearers     uint64 `json:"pendingCommandBearers"`
	PeerRestartPurgeFailures  uint64 `json:"peerRestartPurgeFailures"`
	DeletePGWFailures         uint64 `json:"deletePgwFailures"`
	MMERelocations            uint64 `json:"mmeRelocations"`
	DDNRequests               uint64 `json:"ddnRequests"`
	DDNThrottled              uint64 `json:"ddnThrottled"`
	ModifyRelaysSkipped       uint64 `json:"modifyRelaysSkipped"`
	ModifyPartial             uint64 `json:"modifyPartial"`
	EchoRequests              uint64 `json:"echoRequests"`
	EchoFailures              uint64 `json:"echoFailures"`
	GTPUPathFailureReports    uint64 `json:"gtpuPathFailureReports"`
	GTPUPathRecoveryReports   uint64 `json:"gtpuPathRecoveryReports"`
	PathFailures              uint64 `json:"pathFailures"`
	PathsDown                 uint64 `json:"pathsDown"`
	RestartNotifications      uint64 `json:"restartNotifications"`
	RestartNotifyFailures     uint64 `json:"restartNotifyFailures"`
	PathReleases              uint64 `json:"pathReleases"`
	PathReleasedPDNs          uint64 `json:"pathReleasedPdns"`
	PathReleaseFailures       uint64 `json:"pathReleaseFailures"`
	ForwardingRequests        uint64 `json:"forwardingRequests"`
	ForwardingRejected        uint64 `json:"forwardingRejected"`
	ForwardingExpired         uint64 `json:"forwardingExpired"`
	ForwardingTunnels         uint64 `json:"forwardingTunnels"`
	ChangeNotifications       uint64 `json:"changeNotifications"`
	ChangeNotifyFailures      uint64 `json:"changeNotifyFailures"`
	Suspends                  uint64 `json:"suspends"`
	Resumes                   uint64 `json:"resumes"`
	SuspendRelayFailures      uint64 `json:"suspendRelayFailures"`
	SuspendedDrops            uint64 `json:"suspendedDrops"`
	SuspendedUEs              uint64 `json:"suspendedUes"`
	TraceActivations          uint64 `json:"traceActivations"`
	TraceDeactivations        uint64 `json:"traceDeactivations"`
	ActiveTraces              uint64 `json:"activeTraces"`
	TraceRecords              uint64 `json:"traceRecords"`
	TraceRecordFailures       uint64 `json:"traceRecordFailures"`
	ConnectionSetDeletes      uint64 `json:"connectionSetDeletes"`
	ConnectionSetPDNs         uint64 `json:"connectionSetPdns"`
	ConnectionSetUpdateFails  uint64 `json:"connectionSetUpdateFails"`
	ResourceCommands          uint64 `json:"resourceCommands"`
	ResourceCommandFailures   uint64 `json:"resourceCommandFailures"`
	OverloadThrottled         uint64 `json:"overloadThrottled"`
	OverloadedMMEs            uint64 `json:"overloadedMmes"`
	PendingPGWRestarts        uint64 `json:"pendingPGWRestarts"`
	CreateReplacements        uint64 `json:"createReplacements"`
	RecoveryCounter           uint8  `json:"recoveryCounter"`
	DurableStateEnabled       bool   `json:"durableStateEnabled"`
	StateWALBytes             uint64 `json:"stateWalBytes"`
	StateWALRecords           uint64 `json:"stateWalRecords"`
	StateStarts               uint64 `json:"stateStarts"`
	StateCompactions          uint64 `json:"stateCompactions"`
	RecoveredSessions         uint64 `json:"recoveredSessions"`
	StateTailRecovered        bool   `json:"stateTailRecovered"`
	StateRelocationRecords    uint64 `json:"stateRelocationRecords"`
	PFCPUsageDurable          bool   `json:"pfcpUsageDurable"`
	PFCPUsageCheckpoints      uint64 `json:"pfcpUsageCheckpoints"`
	PFCPUsageAccepted         uint64 `json:"pfcpUsageAccepted"`
	PFCPUsageDuplicates       uint64 `json:"pfcpUsageDuplicates"`
	PFCPUsageSequenceGaps     uint64 `json:"pfcpUsageSequenceGaps"`
	PFCPUsageConflicts        uint64 `json:"pfcpUsageConflicts"`
	PFCPUsageUplinkPackets    uint64 `json:"pfcpUsageUplinkPackets"`
	PFCPUsageDownlinkPackets  uint64 `json:"pfcpUsageDownlinkPackets"`
	PFCPUsageUplinkBytes      uint64 `json:"pfcpUsageUplinkBytes"`
	PFCPUsageDownlinkBytes    uint64 `json:"pfcpUsageDownlinkBytes"`
	PFCPUsageWALBytes         int64  `json:"pfcpUsageWalBytes"`
	PFCPUsageWALRecords       uint64 `json:"pfcpUsageWalRecords"`
	PFCPUsageWALCompactions   uint64 `json:"pfcpUsageWalCompactions"`
	PFCPUsageWALTailRecovered bool   `json:"pfcpUsageWalTailRecovered"`
	PFCPUsageRemoveFailures   uint64 `json:"pfcpUsageRemoveFailures"`
	// PFCPUsageImmediateFailures counts Query URR and Session Deletion usage
	// reports that could not be decoded or recorded; missing from SGW-CDRs.
	PFCPUsageImmediateFailures uint64               `json:"pfcpUsageImmediateFailures,omitempty"`
	PendingPaging              uint64               `json:"pendingPaging"`
	DDNPagingHistograms        []DDNPagingHistogram `json:"ddnPagingHistograms"`
	Peers                      []Peer               `json:"peers"`
	Procedures                 []Procedure          `json:"procedures"`
	// CDR is the SGW-CDR recorder, when cdr: is configured.
	CDR *ChargingRecords `json:"cdr,omitempty"`
}

type QCIUsage struct {
	QCI     uint8  `json:"qci"`
	Label   string `json:"label"`
	Bearers uint64 `json:"bearers"`
}

type BufferUsage struct {
	QCI            uint8  `json:"qci"`
	CurrentPackets uint64 `json:"currentPackets"`
	CurrentBytes   uint64 `json:"currentBytes"`
	Enqueued       uint64 `json:"enqueued"`
	Flushed        uint64 `json:"flushed"`
	Expired        uint64 `json:"expired"`
	OverflowDrops  uint64 `json:"overflowDrops"`
	Purged         uint64 `json:"purged"`
}

type SchedulerClass struct {
	Class           string `json:"class"`
	QueuedPackets   int    `json:"queuedPackets"`
	QueuedBytes     int    `json:"queuedBytes"`
	DequeuedPackets uint64 `json:"dequeuedPackets"`
	OverflowPackets uint64 `json:"overflowPackets"`
	StalePackets    uint64 `json:"stalePackets"`
}
type SchedulerDirection struct {
	TransmitWorkerPackets []uint64          `json:"transmitWorkerPackets"`
	Direction             string            `json:"direction"`
	CapacityBPS           uint64            `json:"capacityBps"`
	VoiceBudgetBPS        uint64            `json:"voiceBudgetBps"`
	VoiceReservedBPS      uint64            `json:"voiceReservedBps"`
	SignallingBPS         uint64            `json:"signallingBps"`
	Classes               [3]SchedulerClass `json:"classes"`
}

// DeferredPaging counts distinct offers, including the short interval while a
// removed FIFO head is being checked for admission. Counters reset on restart.
type DeferredPaging struct {
	Pending  uint64 `json:"pending"`
	Retained uint64 `json:"retained"`
	Admitted uint64 `json:"admitted"`
	Removed  uint64 `json:"removed"`
}

// PagingReports is present when this worker supplied paging observations.
// The embedded pointer preserves absence when decoding an older worker.
type PagingReports struct {
	DeferredPaging         DeferredPaging `json:"deferredPaging"`
	ReportCapacityRefusals uint64         `json:"reportCapacityRefusals"`
	ReportDatagrams        uint64         `json:"reportDatagrams"`
	ReportsAcknowledged    uint64         `json:"reportsAcknowledged"`
}

type SGWU struct {
	Scheduler []SchedulerDirection `json:"scheduler,omitempty"`

	// LoadMetric and OverloadReduction are what this SGW-U advertises in PFCP
	// load and overload control (TS 29.244 clauses 6.2.3, 6.2.4), percent.
	LoadMetric        uint8 `json:"loadMetric"`
	OverloadReduction uint8 `json:"overloadReduction"`

	UplinkWorkerPackets       []uint64   `json:"uplinkWorkerPackets,omitempty"`
	DownlinkWorkerPackets     []uint64   `json:"downlinkWorkerPackets,omitempty"`
	State                     State      `json:"state"`
	UptimeSeconds             uint64     `json:"uptimeSeconds"`
	PFCPAssociationState      State      `json:"pfcpAssociationState"`
	PFCPAssociationPhase      string     `json:"pfcpAssociationPhase"`
	PFCPGraceSecondsRemaining float64    `json:"pfcpGraceSecondsRemaining"`
	PFCPGraceEntries          uint64     `json:"pfcpGraceEntries"`
	PFCPGraceExpirations      uint64     `json:"pfcpGraceExpirations"`
	PFCPReconciliations       uint64     `json:"pfcpReconciliations"`
	PFCPSocketDrops           uint64     `json:"pfcpSocketDrops"`
	PFCPMessagesRX            uint64     `json:"pfcpMessagesRx"`
	PFCPMessagesTX            uint64     `json:"pfcpMessagesTx"`
	PFCPErrors                uint64     `json:"pfcpErrors"`
	PFCPSessions              uint64     `json:"pfcpSessions"`
	SessionsInstalledTotal    uint64     `json:"sessionsInstalledTotal"`
	SessionsRemovedTotal      uint64     `json:"sessionsRemovedTotal"`
	PDRs                      uint64     `json:"pdrs"`
	FARs                      uint64     `json:"fars"`
	QERs                      uint64     `json:"qers"`
	URRs                      uint64     `json:"urrs"`
	DataplaneMode             string     `json:"dataplaneMode"`
	UplinkBitsPerSecond       uint64     `json:"uplinkBitsPerSecond"`
	DownlinkBitsPerSecond     uint64     `json:"downlinkBitsPerSecond"`
	PacketsPerSecond          uint64     `json:"packetsPerSecond"`
	ForwardedPackets          uint64     `json:"forwardedPackets"`
	ForwardedBytes            uint64     `json:"forwardedBytes"`
	LastTrafficAt             *time.Time `json:"lastTrafficAt,omitempty"`
	DroppedPackets            uint64     `json:"droppedPackets"`
	UplinkRXPackets           uint64     `json:"uplinkRxPackets"`
	UplinkRXBytes             uint64     `json:"uplinkRxBytes"`
	UplinkTXPackets           uint64     `json:"uplinkTxPackets"`
	UplinkTXBytes             uint64     `json:"uplinkTxBytes"`
	DownlinkRXPackets         uint64     `json:"downlinkRxPackets"`
	DownlinkRXBytes           uint64     `json:"downlinkRxBytes"`
	DownlinkTXPackets         uint64     `json:"downlinkTxPackets"`
	DownlinkTXBytes           uint64     `json:"downlinkTxBytes"`
	PathEchoSent              uint64     `json:"pathEchoSent"`
	PathEchoRetries           uint64     `json:"pathEchoRetries"`
	PathEchoReplies           uint64     `json:"pathEchoReplies"`
	PathEchoFailures          uint64     `json:"pathEchoFailures"`
	PathEchoRecoveries        uint64     `json:"pathEchoRecoveries"`
	PathEchoDown              uint64     `json:"pathEchoDown"`
	PathReportAcknowledged    uint64     `json:"pathReportAcknowledged"`
	PathReportFailed          uint64     `json:"pathReportFailed"`
	PathEchoWriteErrors       uint64     `json:"pathEchoWriteErrors"`
	AccessPathRXPackets       uint64     `json:"accessPathRxPackets"`
	AccessPathTXPackets       uint64     `json:"accessPathTxPackets"`
	CorePathRXPackets         uint64     `json:"corePathRxPackets"`
	CorePathTXPackets         uint64     `json:"corePathTxPackets"`
	AccessSocketDrops         uint64     `json:"accessSocketDrops"`
	CoreSocketDrops           uint64     `json:"coreSocketDrops"`
	DropPercent               float64    `json:"dropPercent"`
	UnknownTEIDs              uint64     `json:"unknownTeids"`
	MalformedPackets          uint64     `json:"malformedPackets"`
	QueueFullDrops            uint64     `json:"queueFullDrops"`
	UnauthorizedPeers         uint64     `json:"unauthorizedPeers"`
	DownlinkReports           uint64     `json:"downlinkReports"`
	*PagingReports
	ErrorIndications         uint64        `json:"errorIndications"`
	ErrorReportsSent         uint64        `json:"errorReportsSent"`
	ErrorReportsFailed       uint64        `json:"errorReportsFailed"`
	EndMarkers               uint64        `json:"endMarkers"`
	BufferedPackets          uint64        `json:"bufferedPackets"`
	BufferedBytes            uint64        `json:"bufferedBytes"`
	BufferEnqueued           uint64        `json:"bufferEnqueued"`
	BufferFlushed            uint64        `json:"bufferFlushed"`
	BufferExpired            uint64        `json:"bufferExpired"`
	BufferOverflowDrops      uint64        `json:"bufferOverflowDrops"`
	BufferPurged             uint64        `json:"bufferPurged"`
	BufferClasses            []BufferUsage `json:"bufferClasses"`
	FastPathFallbacks        uint64        `json:"fastPathFallbacks"`
	FastPathRouteMisses      uint64        `json:"fastPathRouteMisses"`
	FastPathForwardedPackets uint64        `json:"fastPathForwardedPackets"`
	FastPathForwardedBytes   uint64        `json:"fastPathForwardedBytes"`
	FastPathSyncFailures     uint64        `json:"fastPathSyncFailures"`
	FastPathRewriteErrors    uint64        `json:"fastPathRewriteErrors"`
	FastPathP95LatencyMillis float64       `json:"fastPathP95LatencyMillis"`
	// XDP mode (fast_path.mode: xdp): owned packets passed to the TCX stage
	// because the egress device cannot transmit XDP frames, the devices XDP
	// can redirect to now, and failed refreshes of that set.
	FastPathXDPEgressPasses    uint64 `json:"fastPathXdpEgressPasses"`
	FastPathXDPRedirectTargets uint64 `json:"fastPathXdpRedirectTargets"`
	FastPathXDPRefreshFailures uint64 `json:"fastPathXdpRefreshFailures"`
	// Packets the kernel QER policer refused, and rules whose QER bucket
	// was missing (must stay 0).
	FastPathRateDrops       uint64            `json:"fastPathRateDrops"`
	FastPathMissingMeters   uint64            `json:"fastPathMissingMeters"`
	P95LatencyMillis        float64           `json:"p95LatencyMillis"`
	P50LatencyMillis        float64           `json:"p50LatencyMillis"`
	P99LatencyMillis        float64           `json:"p99LatencyMillis"`
	P999LatencyMillis       float64           `json:"p999LatencyMillis"`
	MaxLatencyMillis        float64           `json:"maxLatencyMillis"`
	LatencyHistogram        []HistogramBucket `json:"latencyHistogram"`
	RuntimeHeapObjectsBytes uint64            `json:"runtimeHeapObjectsBytes"`
	RuntimeGoroutines       uint64            `json:"runtimeGoroutines"`
	RuntimeGCPauseCount     uint64            `json:"runtimeGcPauseCount"`
	RuntimeGCPauseP99Millis float64           `json:"runtimeGcPauseP99Millis"`
	RuntimeGCPauseMaxMillis float64           `json:"runtimeGcPauseMaxMillis"`
	RuntimeGCPauseHistogram []HistogramBucket `json:"runtimeGcPauseHistogram"`
	QERGateDrops            uint64            `json:"qerGateDrops"`
	QERRateDrops            uint64            `json:"qerRateDrops"`
	URRMeteredPackets       uint64            `json:"urrMeteredPackets"`
	URRMeteredBytes         uint64            `json:"urrMeteredBytes"`
	URRThresholdEvents      uint64            `json:"urrThresholdEvents"`
	URRActiveMeters         uint64            `json:"urrActiveMeters"`
	UsageReportsGenerated   uint64            `json:"usageReportsGenerated"`
	UsageReportsSent        uint64            `json:"usageReportsSent"`
	UsageReportsRetried     uint64            `json:"usageReportsRetried"`
	UsageReportsFailed      uint64            `json:"usageReportsFailed"`
	UsageReportsPending     uint64            `json:"usageReportsPending"`
	// UsageReportsImmediate counts usage reports returned in Query URR and
	// Session Deletion Responses; UsageImmediateFailures those that could
	UsageReportsImmediate  uint64     `json:"usageReportsImmediate,omitempty"`
	UsageImmediateFailures uint64     `json:"usageImmediateFailures,omitempty"`
	UsageReportQueueFull   uint64     `json:"usageReportQueueFull"`
	UsageCounterResets     uint64     `json:"usageCounterResets"`
	UsageTrackedURRs       uint64     `json:"usageTrackedUrrs"`
	QCI                    []QCIUsage `json:"qci"`
}

type TrafficPoint struct {
	At                    time.Time `json:"at"`
	UplinkBitsPerSecond   uint64    `json:"uplinkBitsPerSecond"`
	DownlinkBitsPerSecond uint64    `json:"downlinkBitsPerSecond"`
	PacketsPerSecond      uint64    `json:"packetsPerSecond"`
}

type Event struct {
	ID        uint64            `json:"id"`
	At        time.Time         `json:"at"`
	Component string            `json:"component"`
	Severity  Severity          `json:"severity"`
	Kind      string            `json:"kind"`
	Summary   string            `json:"summary"`
	Context   map[string]string `json:"context,omitempty"`
}

type Snapshot struct {
	GeneratedAt time.Time      `json:"generatedAt"`
	Mode        string         `json:"mode"`
	SGWC        SGWC           `json:"sgwc"`
	SGWU        SGWU           `json:"sgwu"`
	History     []TrafficPoint `json:"history"`
	Events      []Event        `json:"events"`
}
