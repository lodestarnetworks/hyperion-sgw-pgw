package live

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

type ControlConfig struct {
	Started           time.Time
	Recovery          uint8
	MMEAddresses      []string
	PGWAddress        string
	SGWUAddress       string
	SGWUMetricsURL    string
	DurableState      bool
	RecoveredSessions uint64
	StateStats        func() session.WALStats
	// CDRStats, when set, reports the SGW-CDR recorder (NOC model sgwc.cdr).
	CDRStats func() *telemetry.ChargingRecords
	// UserPlanes are the SGW-Us after the first (pfcpClient, SGWUAddress).
	UserPlanes []UserPlaneSource
	// PrimaryUserPlane names the first SGW-U; empty means "primary".
	PrimaryUserPlane string
}

// UserPlaneSource is one additional SGW-U of the SGW-C.
type UserPlaneSource struct {
	Name, Address string
	Client        *pfcpclient.Client
}

type ControlProvider struct {
	config  ControlConfig
	gateway *gateway.Gateway
	pfcp    *pfcpclient.Client
	events  *EventLog
	store   *telemetry.Store
	http    *http.Client
}

func NewControlProvider(config ControlConfig, control *gateway.Gateway, pfcpClient *pfcpclient.Client, events *EventLog) *ControlProvider {
	if events == nil {
		events = NewEventLog(200)
	}
	provider := &ControlProvider{
		config: config, gateway: control, pfcp: pfcpClient, events: events,
		http: &http.Client{Timeout: 750 * time.Millisecond},
	}
	provider.store = telemetry.NewStore(telemetry.Snapshot{
		Mode: "live-lte", SGWC: telemetry.SGWC{State: telemetry.StateStarting},
		SGWU: telemetry.SGWU{State: telemetry.StateStarting, PFCPAssociationState: telemetry.StateStarting},
	})
	provider.sample(context.Background(), time.Now().UTC())
	return provider
}

func (p *ControlProvider) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case now := <-ticker.C:
			p.sample(ctx, now.UTC())
		case <-ctx.Done():
			return
		}
	}
}

func (p *ControlProvider) Snapshot() telemetry.Snapshot { return p.store.Snapshot() }

func (p *ControlProvider) sample(ctx context.Context, now time.Time) {
	previous := p.store.Snapshot()
	remote, remoteErr := p.fetchUser(ctx)
	if remoteErr == nil {
		previous.SGWU = remote.SGWU
		previous.History = remote.History
	} else {
		previous.SGWU.PagingReports = nil
	}
	sessions := p.gateway.Sessions()
	activeBearers := 0
	for _, current := range sessions {
		for _, bearer := range current.Bearers {
			if bearer.State == session.BearerActive {
				activeBearers++
			}
		}
	}
	counters := p.gateway.Counters()
	pagingHistograms, pendingPaging := p.gateway.PagingLatencyHistograms()
	ddnPaging := make([]telemetry.DDNPagingHistogram, 0, len(pagingHistograms))
	for _, histogram := range pagingHistograms {
		buckets := make([]telemetry.HistogramBucket, len(histogram.Buckets))
		for index, bucket := range histogram.Buckets {
			buckets[index] = telemetry.HistogramBucket{
				UpperBoundSeconds: bucket.UpperBoundSeconds,
				Count:             bucket.Count,
			}
		}
		ddnPaging = append(ddnPaging, telemetry.DDNPagingHistogram{
			QCI: histogram.QCI, ENB: histogram.ENB, Count: histogram.Count,
			SumSeconds: histogram.SumSeconds, Buckets: buckets,
		})
	}
	s11, s5 := p.gateway.TransportCounters()
	pfcpTransport := p.pfcp.TransportCounters()
	pathFailed, pathRecovered := p.pfcp.PathReportCounts()
	usage := p.pfcp.UsageLedgerStats()
	usageRemoveFailures := p.pfcp.UsageLedgerRemoveFailures()
	var cdrStats *telemetry.ChargingRecords
	if p.config.CDRStats != nil {
		cdrStats = p.config.CDRStats()
	}
	stateStats := session.WALStats{}
	if p.config.StateStats != nil {
		stateStats = p.config.StateStats()
	}
	_, associated := p.pfcp.Association()
	userPlanes := p.userPlanes()
	state := telemetry.StateHealthy
	if !associated || remoteErr != nil || previous.SGWU.State == telemetry.StateDown {
		state = telemetry.StateDegraded
	}
	peerState := telemetry.StateStarting
	if counters.CreateRequests > 0 {
		peerState = telemetry.StateHealthy
	}
	if counters.CreateRejected > 0 && counters.CreateAccepted == 0 {
		peerState = telemetry.StateDegraded
	}
	peers := make([]telemetry.Peer, 0, len(p.config.MMEAddresses)+2)
	for index, address := range p.config.MMEAddresses {
		name := "MME"
		if len(p.config.MMEAddresses) > 1 {
			name += " " + string(rune('A'+index))
		}
		peers = append(peers, telemetry.Peer{Name: name, Interface: "S11 / GTPv2-C", Address: address, State: peerState})
	}
	peers = append(peers,
		telemetry.Peer{Name: "PGW", Interface: "S5-C / GTPv2-C", Address: p.config.PGWAddress, State: peerState},
		telemetry.Peer{Name: "SGW-U", Interface: "Sxa / PFCP", Address: p.config.SGWUAddress, State: boolState(associated)},
	)
	paths := p.gateway.PathStates()
	peers = applyEchoStates(peers, paths)
	procedures := []telemetry.Procedure{
		procedure("Create Session", counters.CreateRequests, counters.CreateAccepted, counters.CreateRejected),
		procedure("Modify Bearer", counters.ModifyRequests, counters.ModifyAccepted, counters.ModifyRejected),
		procedure("Release Access Bearers", counters.ReleaseRequests, counters.ReleaseAccepted, counters.ReleaseRejected),
		procedure("Downlink Data Notification", counters.DDNRequests, counters.DDNAccepted, counters.DDNRejected),
		procedure("Create Dedicated Bearer", counters.CreateBearerRequests, counters.CreateBearerAccepted, counters.CreateBearerRejected),
		procedure("Update Bearer QoS", counters.UpdateBearerRequests, counters.UpdateBearerAccepted, counters.UpdateBearerRejected),
		procedure("Delete Dedicated Bearer", counters.DeleteBearerRequests, counters.DeleteBearerAccepted, counters.DeleteBearerRejected),
		procedure("Delete Session", counters.DeleteRequests, counters.DeleteAccepted, counters.DeleteRejected),
	}
	events := p.events.Snapshot()
	if remoteErr != nil {
		previous.SGWU.State = telemetry.StateDegraded
		previous.SGWU.PFCPAssociationState = boolState(associated)
	}
	p.store.Replace(telemetry.Snapshot{
		GeneratedAt: now, Mode: "live-lte",
		SGWC: telemetry.SGWC{
			State: state, UptimeSeconds: uptime(p.config.Started, now),
			UserPlanes:     userPlanes,
			ActiveSessions: uint64(len(sessions)), ActiveBearers: uint64(activeBearers),
			ActiveTransactions:     s11.ActiveTransactions + s5.ActiveTransactions,
			Retransmissions:        s11.Retransmitted + s5.Retransmitted,
			ControlSocketDrops:     s11.SocketDrops + s5.SocketDrops + pfcpTransport.SocketDrops,
			ControlRequestsQueued:  s11.QueuedRequests + s5.QueuedRequests,
			ControlRequestDrops:    s11.WorkerDrops + s11.QueueExpired + s5.WorkerDrops + s5.QueueExpired,
			TransactionCollisions:  s11.TransactionCollisions + s5.TransactionCollisions,
			PeerRestarts:           counters.PeerRestarts,
			PendingSubscribedRates: counters.PendingSubscribedRates, PendingCommandBearers: counters.PendingCommandBearers, PeerRestartPurgeFailures: counters.PeerRestartPurgeFailures,
			DeletePGWFailures:      counters.DeletePGWFailures,
			MMERelocations:         counters.MMERelocations,
			DDNRequests:            counters.DDNRequests,
			DDNThrottled:           counters.DDNThrottled,
			ModifyRelaysSkipped:    counters.ModifyRelaysSkipped,
			ModifyPartial:          counters.ModifyPartial,
			EchoRequests:           counters.EchoRequests,
			EchoFailures:           counters.EchoFailures,
			PathFailures:           counters.PathFailures,
			GTPUPathFailureReports: pathFailed, GTPUPathRecoveryReports: pathRecovered,
			PathsDown:             counters.PathsDown,
			RestartNotifications:  counters.RestartNotifications,
			RestartNotifyFailures: counters.RestartNotifyFailures,
			PathReleases:          counters.PathReleases,
			PathReleasedPDNs:      counters.PathReleasedPDNs,
			PathReleaseFailures:   counters.PathReleaseFailures,
			ForwardingRequests:    counters.ForwardingRequests,
			ForwardingRejected:    counters.ForwardingRejected,
			ForwardingExpired:     counters.ForwardingExpired,
			ForwardingTunnels:     counters.ForwardingTunnels,
			ChangeNotifications:   counters.ChangeNotifications,
			ChangeNotifyFailures:  counters.ChangeNotifyFailures,
			Suspends:              counters.Suspends,
			Resumes:               counters.Resumes,
			SuspendRelayFailures:  counters.SuspendRelayFailures,
			SuspendedDrops:        counters.SuspendedDrops,
			SuspendedUEs:          counters.SuspendedUEs,
			TraceActivations:      counters.TraceActivations,
			TraceDeactivations:    counters.TraceDeactivations,
			ActiveTraces:          counters.ActiveTraces,
			TraceRecords:          counters.TraceRecords,
			TraceRecordFailures:   counters.TraceRecordFailures,
			ConnectionSetDeletes:  counters.ConnectionSetDeletes, ConnectionSetPDNs: counters.ConnectionSetPDNs, ConnectionSetUpdateFails: counters.ConnectionSetUpdateFails,
			ResourceCommands: counters.ResourceCommands, ResourceCommandFailures: counters.ResourceCommandFailures,
			OverloadThrottled: counters.OverloadThrottled, OverloadedMMEs: counters.OverloadedMMEs,
			PendingPGWRestarts: counters.PendingPGWRestarts,
			CreateReplacements: counters.CreateReplacements,
			RecoveryCounter:    p.config.Recovery, DurableStateEnabled: p.config.DurableState,
			StateWALBytes: uint64(stateStats.Bytes), StateWALRecords: stateStats.DataRecords,
			StateStarts: stateStats.Starts, StateCompactions: stateStats.Compactions, StateRelocationRecords: stateStats.ExtendedRecords,
			RecoveredSessions:  p.config.RecoveredSessions,
			StateTailRecovered: stateStats.RecoveredTail,
			PFCPUsageDurable:   usage.Durable, PFCPUsageCheckpoints: usage.ActiveCheckpoints,
			PFCPUsageAccepted: usage.ReportsAccepted, PFCPUsageDuplicates: usage.ReportsDuplicate,
			PFCPUsageSequenceGaps: usage.SequenceGaps, PFCPUsageConflicts: usage.SequenceConflicts,
			PFCPUsageUplinkPackets: usage.UplinkPackets, PFCPUsageDownlinkPackets: usage.DownlinkPackets,
			PFCPUsageUplinkBytes: usage.UplinkBytes, PFCPUsageDownlinkBytes: usage.DownlinkBytes,
			PFCPUsageWALBytes: usage.WALBytes, PFCPUsageWALRecords: usage.WALRecords,
			PFCPUsageWALCompactions: usage.WALCompactions, PFCPUsageWALTailRecovered: usage.WALRecoveredTail,
			PFCPUsageRemoveFailures: usageRemoveFailures, PendingPaging: pendingPaging,
			PFCPUsageImmediateFailures: p.pfcp.ImmediateUsageFailures(), CDR: cdrStats,
			DDNPagingHistograms: ddnPaging, Peers: peers, Paths: paths, Procedures: procedures,
		},
		SGWU: previous.SGWU, History: previous.History, Events: events,
	})
}

func (p *ControlProvider) fetchUser(ctx context.Context) (telemetry.Snapshot, error) {
	base := strings.TrimRight(strings.TrimSpace(p.config.SGWUMetricsURL), "/")
	if base == "" {
		return telemetry.Snapshot{}, errors.New("SGW-U metrics URL is empty")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/dashboard", nil)
	if err != nil {
		return telemetry.Snapshot{}, err
	}
	response, err := p.http.Do(request)
	if err != nil {
		return telemetry.Snapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return telemetry.Snapshot{}, errors.New("SGW-U metrics endpoint is unavailable")
	}
	var snapshot telemetry.Snapshot
	if err := json.NewDecoder(response.Body).Decode(&snapshot); err != nil {
		return telemetry.Snapshot{}, err
	}
	return snapshot, nil
}

// Apply observed Echo outcomes to the existing NOC peer rows, including PGWs
// selected by an APN-specific S5 route.
func applyEchoStates(peers []telemetry.Peer, paths []pathmgmt.PathState) []telemetry.Peer {
	type key struct {
		iface string
		peer  netip.AddrPort
	}
	indices := make(map[key]int, len(peers))
	for i, peer := range peers {
		ep, err := netip.ParseAddrPort(peer.Address)
		if err != nil {
			ip, err := netip.ParseAddr(peer.Address)
			if err != nil {
				continue
			}
			ep = netip.AddrPortFrom(ip, 2123)
		}
		indices[key{peer.Interface, ep}] = i
	}
	for _, path := range paths {
		iface := path.Interface + " / GTPv2-C"
		state := telemetry.StateDown
		if path.Up {
			state = telemetry.StateHealthy
		}
		if i, ok := indices[key{iface, path.Peer}]; ok {
			peers[i].State = state
		} else {
			peers = append(peers, telemetry.Peer{Name: path.Interface + " peer", Interface: iface, Address: path.Peer.String(), State: state})
		}
	}
	return peers
}

func procedure(name string, requests, successes, failures uint64) telemetry.Procedure {
	return telemetry.Procedure{Name: name, Requests: requests, Successes: successes, Failures: failures}
}

func boolState(value bool) telemetry.State {
	if value {
		return telemetry.StateHealthy
	}
	return telemetry.StateDegraded
}

// userPlanes reports each SGW-U: association, reported load, and the PDN
// connections the gateway placed on it.
func (p *ControlProvider) userPlanes() []telemetry.SGWCUserPlane {
	primary := p.config.PrimaryUserPlane
	if primary == "" {
		primary = "primary"
	}
	sources := append([]UserPlaneSource{{Name: primary, Address: p.config.SGWUAddress, Client: p.pfcp}}, p.config.UserPlanes...)
	counts := make(map[string]gateway.UserPlaneState)
	if p.gateway != nil {
		for _, state := range p.gateway.UserPlaneStates() {
			counts[state.Name] = state
		}
	}
	out := make([]telemetry.SGWCUserPlane, 0, len(sources))
	for _, source := range sources {
		state := counts[source.Name]
		plane := telemetry.SGWCUserPlane{Name: source.Name, Address: source.Address,
			Sessions: state.Sessions, Selections: state.Selections, FailoverReleases: state.FailoverReleases, FailoverFailures: state.FailoverFailures}
		if source.Client != nil {
			_, plane.Associated = source.Client.Association()
			load := source.Client.LoadControl()
			plane.LoadKnown, plane.LoadMetric, plane.OverloadReduction = load.Known, load.Metric, load.Reduction
		}
		out = append(out, plane)
	}
	return out
}
