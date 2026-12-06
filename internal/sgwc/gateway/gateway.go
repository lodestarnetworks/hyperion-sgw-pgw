// Package gateway implements the SGW-C LTE S11, S5-C, and Sxa procedures.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstartup"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/keyedlock"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/tracing"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type UserPlane interface {
	Establish(context.Context, pfcpclient.Establishment) (pfcpclient.Session, error)
	ActivateDownlink(context.Context, *pfcpclient.Session, pfcpclient.Tunnel) error
	DeactivateDownlink(context.Context, *pfcpclient.Session) error
	DropBufferedPackets(context.Context, pfcpclient.Session) error
	AddBearer(context.Context, *pfcpclient.Session, pfcpclient.BearerPlan) error
	ActivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error
	SwitchBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error
	DeactivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error
	UpdateBearerQoS(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, uint8, uint8, bool, bool, uint64, uint64, ...pfcpclient.Bitrate) error
	RemoveBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error
	Delete(context.Context, pfcpclient.Session) error
}

type Config struct {
	HSSSubscribedAPNAMBR     bool
	G5LedgerPath             string
	MMEDedicatedBearerDelete bool
	CommandLedgerPath        string
	CommandLedgerIdentity    []byte
	S11Listen                netip.AddrPort
	S11Advertise             netip.Addr
	S5Listen                 netip.AddrPort
	S5Advertise              netip.Addr
	PGWControl               netip.AddrPort
	SGWRelocation            bool
	ModifyAccessBearers      bool
	PGWRestartNotification   bool
	RequireExplicitPGWRoute  bool
	PGWRoutes                map[string]netip.AddrPort
	AllowedPGWControlPeers   map[netip.Addr]netip.AddrPort
	SGWUAccessIP             netip.Addr
	SGWUCoreIP               netip.Addr
	AllowedMME               []netip.Addr
	InvertedMMEARP           []netip.Addr
	OrderedPeerRecovery      bool
	RecoveryCounter          uint8
	ProcedureTimeout         time.Duration
	// PrimaryUserPlane names and restricts the SGW-U passed to New, at
	// SGWUAccessIP and SGWUCoreIP; UserPlanes are further SGW-Us (T7).
	PrimaryUserPlane UserPlaneSelection
	UserPlanes       []UserPlaneConfig
	// UserPlaneFailoverAfter releases the PDN connections of an SGW-U whose
	// association stayed lost this long while another SGW-U is associated
	// (user_plane_failover.go); zero never releases. UserPlaneFailoverRate
	// paces it, PDN connections per second (default 20).
	UserPlaneFailoverAfter time.Duration
	UserPlaneFailoverRate  int
	// BearerProcedureTimeout bounds an S11 Create, Update or Delete Bearer;
	// zero selects the default (see bearerProcedureTimeout).
	BearerProcedureTimeout time.Duration
	ReconcileWorkers       int
	MMENotificationDelay   bool
	// EchoInterval is the GTP-C Echo Request period per peer; zero selects
	// pathmgmt.DefaultInterval and a negative value disables path management.
	EchoInterval        time.Duration
	SubscriberSalt      []byte
	Transport           gtptransport.Config
	PeerRecovery        map[string]uint8
	CommitPeerRecovery  func(string, uint8) error
	RestartIntents      []recoverystate.Notification
	CommitRestartIntent func(recoverystate.Notification) error
	OnEvent             func(Event)
	// ChargingObservers receive committed PDN connections and their user
	// location changes for SGW-CDRs (TS 32.251 clause 5.1.2.2.2).
	ChargingObservers []ChargingObserver

	// PathFailureReleaseAfter is the maximum path failure duration of TS
	// 23.007 clause 20: the PDN connections behind an S11 or S5 path that
	// stays down this long are released and the other peer is told. Zero
	// (the default) only raises the path alarm. It needs Echo path management.
	PathFailureReleaseAfter time.Duration
	// IndirectForwarding answers Create and Delete Indirect Data Forwarding
	// Tunnel for S1-based handover (TS 23.401 clause 5.5.1.2.2). Off, the
	// default, they get cause #68 Service not supported.
	IndirectForwarding bool
	// IndirectForwardingHold removes tunnels the MME never deletes; zero
	// selects two minutes.
	IndirectForwardingHold time.Duration
	// ChangeNotification relays Change Notification between MME and PGW
	// (TS 23.401 clause 5.9.2). Off, the default, it gets cause #68.
	ChangeNotification bool
	// SuspendNotification answers Suspend and Resume Notification (TS 23.272
	// clause 6.3) and stops paging a suspended UE. Off, both get cause #68.
	SuspendNotification bool
	// TraceDirectory, when set, accepts subscriber trace (TS 32.422) and
	// writes trace records there. Empty, trace requests are ignored.
	TraceDirectory string
	// FQCSID takes part in partial failure handling with PDN connection sets
	// (TS 23.007 clause 17). Off, connection set requests are declined.
	FQCSID bool
	// BearerResourceCommand relays UE-requested bearer resource changes
	// (TS 23.401 clause 5.4.5). Off, the command gets cause #68.
	BearerResourceCommand bool
	// OverloadControl honours an MME's Overload Control Information by
	// holding back Downlink Data Notifications (TS 29.274 clause 12.3).
	OverloadControl bool
}

type Event struct {
	Time       time.Time
	Severity   string
	Procedure  string
	Peer       netip.AddrPort
	Subscriber string
	Message    string
}

type Counters struct {
	PendingCommandBearers    uint64
	PendingSubscribedRates   uint64
	CreateRequests           uint64
	CreateAccepted           uint64
	CreateRejected           uint64
	CreateReplacements       uint64
	ModifyRequests           uint64
	ModifyAccepted           uint64
	ModifyRejected           uint64
	MMERelocations           uint64
	ReleaseRequests          uint64
	ReleaseAccepted          uint64
	ReleaseRejected          uint64
	DeleteRequests           uint64
	DeleteAccepted           uint64
	DeleteRejected           uint64
	DeletePGWFailures        uint64
	DownlinkReports          uint64
	DDNRequests              uint64
	DDNAccepted              uint64
	DDNRejected              uint64
	DDNPeerTEIDFallbacks     uint64
	DDNThrottled             uint64
	ModifyRelaysSkipped      uint64
	ModifyPartial            uint64
	S11PeerTEIDFallbacks     uint64
	Rejected                 uint64
	PeerRestarts             uint64
	PeerRestartPurgeFailures uint64
	EchoRequests             uint64
	EchoFailures             uint64
	PathFailures             uint64
	PathsDown                uint64
	RestartNotifications     uint64
	RestartNotifyFailures    uint64
	PendingPGWRestarts       uint64
	CreateBearerRequests     uint64
	CreateBearerAccepted     uint64
	CreateBearerRejected     uint64
	UpdateBearerRequests     uint64
	UpdateBearerAccepted     uint64
	UpdateBearerRejected     uint64
	DeleteBearerRequests     uint64
	DeleteBearerAccepted     uint64
	DeleteBearerRejected     uint64
	PathReleases             uint64
	PathReleasedPDNs         uint64
	PathReleaseFailures      uint64
	ForwardingRequests       uint64
	ForwardingRejected       uint64
	ForwardingExpired        uint64
	ForwardingTunnels        uint64
	ChangeNotifications      uint64
	ChangeNotifyFailures     uint64
	Suspends                 uint64
	Resumes                  uint64
	SuspendRelayFailures     uint64
	SuspendedDrops           uint64
	SuspendedUEs             uint64
	TraceActivations         uint64
	TraceDeactivations       uint64
	ActiveTraces             uint64
	TraceRecords             uint64
	TraceRecordFailures      uint64
	ConnectionSetDeletes     uint64
	ConnectionSetPDNs        uint64
	ConnectionSetUpdateFails uint64
	ResourceCommands         uint64
	ResourceCommandFailures  uint64
	OverloadThrottled        uint64
	OverloadedMMEs           uint64
}

type counterSet struct {
	createRequests           atomic.Uint64
	createAccepted           atomic.Uint64
	createRejected           atomic.Uint64
	createReplacements       atomic.Uint64
	modifyRequests           atomic.Uint64
	modifyAccepted           atomic.Uint64
	modifyRejected           atomic.Uint64
	mmeRelocations           atomic.Uint64
	releaseRequests          atomic.Uint64
	releaseAccepted          atomic.Uint64
	releaseRejected          atomic.Uint64
	deleteRequests           atomic.Uint64
	deleteAccepted           atomic.Uint64
	deleteRejected           atomic.Uint64
	deletePGWFailures        atomic.Uint64
	downlinkReports          atomic.Uint64
	ddnRequests              atomic.Uint64
	ddnAccepted              atomic.Uint64
	ddnRejected              atomic.Uint64
	ddnPeerTEIDFallbacks     atomic.Uint64
	ddnThrottled             atomic.Uint64
	modifyRelaysSkipped      atomic.Uint64
	modifyPartial            atomic.Uint64
	s11PeerTEIDFallbacks     atomic.Uint64
	rejected                 atomic.Uint64
	peerRestarts             atomic.Uint64
	peerRestartPurgeFailures atomic.Uint64
	restartNotifications     atomic.Uint64
	restartNotifyFailures    atomic.Uint64
	createBearerRequests     atomic.Uint64
	createBearerAccepted     atomic.Uint64
	createBearerRejected     atomic.Uint64
	updateBearerRequests     atomic.Uint64
	updateBearerAccepted     atomic.Uint64
	updateBearerRejected     atomic.Uint64
	deleteBearerRequests     atomic.Uint64
	deleteBearerAccepted     atomic.Uint64
	deleteBearerRejected     atomic.Uint64
	pathReleases             atomic.Uint64
	pathReleasedPDNs         atomic.Uint64
	pathReleaseFailures      atomic.Uint64
	forwardingRequests       atomic.Uint64
	forwardingRejected       atomic.Uint64
	forwardingExpired        atomic.Uint64
	changeNotifications      atomic.Uint64
	changeNotifyFailures     atomic.Uint64
	suspends                 atomic.Uint64
	resumes                  atomic.Uint64
	suspendRelayFailures     atomic.Uint64
	suspendedDrops           atomic.Uint64
	traceActivations         atomic.Uint64
	traceDeactivations       atomic.Uint64
	csidDeletes              atomic.Uint64
	csidReleasedPDNs         atomic.Uint64
	csidUpdateFailures       atomic.Uint64
	resourceCommands         atomic.Uint64
	resourceCommandFailures  atomic.Uint64
	overloadThrottled        atomic.Uint64
}

type Gateway struct {
	g5Life   sync.RWMutex
	g5Closed bool
	g5Slots  chan struct{}
	g5       *g5Ledger
	commands *commandLedger
	config   Config
	store    *session.Store
	up       UserPlane
	s11      *gtptransport.Endpoint
	s5       *gtptransport.Endpoint
	ids      *idAllocator
	locks    lockSet

	subscriberLocks lockSet
	prnPeers        sync.Map // S11 Node Features observed in the current MME incarnation
	admission       restartAdmissions
	mabrPeers       sync.Map // set of admitted S11 node addresses with current MABR support
	// bearerProcedures serialises PGW-initiated bearer procedures per PDN;
	// see stateHold.
	bearerProcedures keyedlock.Set
	// mmeOwnership protects the S11 endpoint across network-initiated
	// bearer transactions. A relocating MME takes its UE's key exclusively.
	mmeOwnership keyedlock.Set
	recoveryOps  keyedlock.Set
	recoveryMu   sync.Mutex
	recovery     map[peerKey]uint8
	paging       *pagingTracker
	ddn          *ddnGate
	mmeDelay     *mmeDelayPolicy
	relay        relayTracker
	s11Echo      *pathmgmt.Prober
	s5Echo       *pathmgmt.Prober
	paths        *pathmgmt.Releaser[peerKey]
	forwarding   forwardingTable
	suspended    suspendedUEs
	traces       tracing.Sessions[uint32]
	tracer       *tracing.Recorder
	csids        csidTable
	overload     mmeOverload
	counters     counterSet
	closeOnce    sync.Once
	// replayRound lists the sessions an SGW-U reconciliation has not replayed.
	replayRound replay.Round
	// planes are the SGW-Us; planes.list[0] is the one passed to New.
	planes *userPlanes
}

// sessionProber is implemented by the PFCP client: it confirms that the SGW-U
// still holds a session under the UP-SEID the SGW-C recorded.
type sessionProber interface {
	Probe(context.Context, pfcpclient.Session) error
}

type peerKey struct {
	side uint8
	node netip.Addr
}

const (
	gtpControlPort          uint16 = 2123
	defaultReconcileWorkers        = 64
	maxReconcileWorkers            = 1024
	maxPeerRecoveryEntries         = 4096
)

var prepareProcedureCode = controlstartup.Procedures(
	(*Gateway).handleS11,
	(*Gateway).createSession,
	parseCreateRequest,
	(*Gateway).deleteSession,
	(*Gateway).releasePDN,
)

func New(config Config, store *session.Store, userPlane UserPlane) (*Gateway, error) {
	prepareProcedureCode()
	if store == nil || userPlane == nil {
		return nil, errors.New("sgwc: session store and SGW-U client are required")
	}
	if !gtpv2.ControlBindFamily(config.S11Listen.Addr(), config.S11Advertise) ||
		!gtpv2.ControlBindFamily(config.S5Listen.Addr(), config.S5Advertise) ||
		!pfcp.SameEndpointFamily(config.S5Advertise, config.PGWControl.Addr()) || config.PGWControl.Port() == 0 ||
		!pfcp.EndpointAddress(config.SGWUAccessIP) || !pfcp.EndpointAddress(config.SGWUCoreIP) {
		return nil, errors.New("sgwc: matching S11 and S5-C socket families and assigned SGW-U addresses are required")
	}
	if len(config.AllowedMME) == 0 {
		return nil, errors.New("sgwc: at least one allowed MME address is required")
	}
	for index, addr := range config.AllowedMME {
		if !pfcp.SameEndpointFamily(config.S11Advertise, addr) {
			return nil, fmt.Errorf("sgwc: allowed MME address %d is outside the S11 socket family", index)
		}
		config.AllowedMME[index] = addr.Unmap()
	}
	if config.ProcedureTimeout <= 0 {
		return nil, errors.New("sgwc: procedure timeout must be positive")
	}
	if config.PathFailureReleaseAfter < 0 || config.PathFailureReleaseAfter > 0 && config.EchoInterval < 0 {
		return nil, errors.New("sgwc: path failure release needs a positive duration and Echo path management")
	}
	if config.ReconcileWorkers < 0 || config.ReconcileWorkers > maxReconcileWorkers {
		return nil, fmt.Errorf("sgwc: reconciliation workers must be between 1 and %d when set", maxReconcileWorkers)
	}
	if config.ReconcileWorkers == 0 {
		config.ReconcileWorkers = defaultReconcileWorkers
	}
	config.S11Advertise = config.S11Advertise.Unmap()
	config.S5Advertise = config.S5Advertise.Unmap()
	config.SGWUAccessIP = config.SGWUAccessIP.Unmap()
	config.SGWUCoreIP = config.SGWUCoreIP.Unmap()
	config.PGWControl = netip.AddrPortFrom(config.PGWControl.Addr().Unmap(), config.PGWControl.Port())
	routes := make(map[string]netip.AddrPort, len(config.PGWRoutes))
	for apn, address := range config.PGWRoutes {
		normalizedAPN := strings.ToLower(strings.TrimSpace(apn))
		if normalizedAPN == "" || !pfcp.SameEndpointFamily(config.S5Advertise, address.Addr()) || address.Port() == 0 {
			return nil, fmt.Errorf("sgwc: PGW route %q requires an APN and valid endpoint in the S5 socket family", apn)
		}
		if _, duplicate := routes[normalizedAPN]; duplicate {
			return nil, fmt.Errorf("sgwc: duplicate PGW route for APN %q", normalizedAPN)
		}
		routes[normalizedAPN] = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	}
	if list := config.AllowedPGWControlPeers; list != nil {
		for ip, endpoint := range list {
			if ip != endpoint.Addr() || endpoint.Port() == 0 || !pfcp.SameEndpointFamily(config.S5Advertise, ip) {
				return nil, errors.New("sgwc: invalid explicit PGW S5-C endpoint")
			}
		}
		if list[config.PGWControl.Addr()] != config.PGWControl {
			return nil, errors.New("sgwc: default PGW absent from S5-C allowlist")
		}
		for _, p := range routes {
			if list[p.Addr()] != p {
				return nil, errors.New("sgwc: APN PGW absent from S5-C allowlist")
			}
		}
		config.AllowedPGWControlPeers = maps.Clone(list)
	}
	config.PGWRoutes = routes
	if config.RequireExplicitPGWRoute && len(routes) == 0 {
		return nil, errors.New("sgwc: explicit routing requires at least one PGW route")
	}
	planes, err := newUserPlanes(UserPlaneConfig{UserPlaneSelection: config.PrimaryUserPlane, AccessIP: config.SGWUAccessIP, CoreIP: config.SGWUCoreIP, Plane: userPlane}, config.UserPlanes)
	if err != nil {
		return nil, err
	}
	if err := planes.validate(store.Snapshot()); err != nil {
		return nil, err
	}
	if len(planes.list) > 1 {
		userPlane = planeRouter{planes: planes}
	}
	gateway := &Gateway{
		config: config, store: store, up: userPlane, planes: planes, ids: newIDAllocator(),
		recovery: make(map[peerKey]uint8), paging: newPagingTracker(), ddn: newDDNGate(),
	}
	if config.MMENotificationDelay {
		updater, ok := userPlane.(barDelayUpdater)
		if !ok {
			return nil, errors.New("sgwc: MME notification delay requires a BAR updater")
		}
		gateway.mmeDelay = newMMEDelayPolicy(updater)
	}
	for rawKey, counter := range config.PeerRecovery {
		key, err := parsePeerRecoveryKey(rawKey)
		if err != nil {
			return nil, err
		}
		if previous, duplicate := gateway.recovery[key]; duplicate && previous != counter {
			return nil, fmt.Errorf("sgwc: conflicting recovered counters for %q", rawKey)
		}
		gateway.recovery[key] = counter
	}
	if err := gateway.restoreRestartIntents(); err != nil {
		return nil, err
	}
	if len(gateway.recovery) > maxPeerRecoveryEntries {
		return nil, fmt.Errorf("sgwc: recovered peer state exceeds %d entries", maxPeerRecoveryEntries)
	}
	reservedS11 := make(map[uint32]struct{})
	for _, recovered := range store.Snapshot() {
		if !gateway.allowedPGWBinding(recovered.PGWControl.IP) {
			return nil, errors.New("sgwc: retained PGW control owner absent from S5-C allowlist; restore original policy or drain its PDNs")
		}
		if gateway.mmeDelay != nil {
			gateway.mmeDelay.unknown(recovered.ID)
		}
		if _, exists := reservedS11[recovered.S11Control.TEID]; !exists {
			if !gateway.ids.reserveTEID(recovered.S11Control.TEID) {
				return nil, fmt.Errorf("sgwc: reserve recovered S11 TEID %d", recovered.S11Control.TEID)
			}
			reservedS11[recovered.S11Control.TEID] = struct{}{}
		}
		if !gateway.ids.reserveTEID(recovered.S5Control.TEID) {
			return nil, fmt.Errorf("sgwc: duplicate recovered S5 TEID %d", recovered.S5Control.TEID)
		}
		for _, bearer := range recovered.Bearers {
			if !gateway.ids.reserveTEID(bearer.SGWUAccess.TEID) || !gateway.ids.reserveTEID(bearer.SGWUCore.TEID) {
				return nil, fmt.Errorf("sgwc: duplicate recovered user-plane TEID in session %d bearer %d", recovered.ID, bearer.EBI)
			}
		}
		if !gateway.ids.reserveSEID(recovered.PFCPControlSEID) {
			return nil, fmt.Errorf("sgwc: duplicate recovered PFCP control SEID %d", recovered.PFCPControlSEID)
		}
	}
	s11Transport := config.Transport
	s11Transport.ActiveModifyTriggerReplayOnly = config.HSSSubscribedAPNAMBR
	if config.HSSSubscribedAPNAMBR {
		// Leave S11 workers available for the Service Request that may
		// complete a currently paged rate change.
		gateway.g5Slots = make(chan struct{}, max(1, config.Transport.MaxWorkers/2))
		s11Transport.RecoveredModifyOutcome = gateway.recoveredSubscribedOutcome
		s11Transport.RequestGeneration = gateway.g5RequestGeneration(true, s11Transport.RequestGeneration)
	}
	s11Transport.ActiveDeleteTriggerReplayOnly = config.MMEDedicatedBearerDelete
	for _, peer := range config.InvertedMMEARP {
		if !gateway.allowedMME(peer) {
			return nil, fmt.Errorf("sgwc: S11 ARP translation requires an allowed MME address, got %s", peer)
		}
	}
	s11Transport.InvertedPeerARP = config.InvertedMMEARP
	s11Transport.DiagnosticPeers = config.AllowedMME
	s11Transport.DiagnosticTEID = func(peer netip.AddrPort, teid uint32) uint32 {
		if _, owner, found := gateway.store.S11Owner(teid); found && owner.IP.Unmap() == peer.Addr() {
			return owner.TEID
		}
		return 0
	}
	s11, err := gtptransport.Listen(config.S11Listen, gateway.handleS11, s11Transport)
	if err != nil {
		return nil, err
	}
	gateway.s11 = s11
	s5Transport := config.Transport
	ledgerExists := false
	if config.CommandLedgerPath != "" {
		_, err := os.Lstat(config.CommandLedgerPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			_ = s11.Close()
			return nil, err
		}
		ledgerExists = err == nil
	}
	s5Transport.MatchModifyCommands = true
	s5Transport.ReplayModifyTrigger = gateway.replaySubscribedTrigger
	if config.HSSSubscribedAPNAMBR {
		s5Transport.RequestGeneration = gateway.g5RequestGeneration(false, s5Transport.RequestGeneration)
	}
	s5Transport.MatchDeleteCommands = config.MMEDedicatedBearerDelete || ledgerExists
	s5Transport.MatchResourceCommands = config.BearerResourceCommand
	s5Transport.DiagnosticTEID = func(peer netip.AddrPort, teid uint32) uint32 {
		if current, found := gateway.store.FindByS5TEID(teid); found && gateway.ownsPGWPeer(current, peer) {
			return current.PGWControl.TEID
		}
		return 0
	}
	s5Transport.DiagnosticPeers = []netip.Addr{config.PGWControl.Addr()}
	for ip := range config.AllowedPGWControlPeers {
		s5Transport.DiagnosticPeers = append(s5Transport.DiagnosticPeers, ip)
	}
	for _, route := range config.PGWRoutes {
		s5Transport.DiagnosticPeers = append(s5Transport.DiagnosticPeers, route.Addr())
	}
	s5, err := gtptransport.Listen(config.S5Listen, gateway.handleS5, s5Transport)
	if err != nil {
		_ = s11.Close()
		return nil, err
	}
	gateway.s5 = s5
	if err := gateway.restoreRestartSequences(); err != nil {
		_ = gateway.s11.Close()
		_ = gateway.s5.Close()
		return nil, err
	}
	if config.MMEDedicatedBearerDelete || ledgerExists {
		gateway.commands, err = openCommandLedger(config.CommandLedgerPath, config.CommandLedgerIdentity, time.Now())
		if err == nil {
			err = gateway.commands.pruneOrphaned(store)
		}
		if err != nil {
			_ = gateway.Close()
			return nil, err
		}
	}
	gateway.g5, err = openG5Ledger(config.G5LedgerPath, config.CommandLedgerIdentity, config.HSSSubscribedAPNAMBR, store)
	if err == nil && gateway.g5 != nil {
		for _, r := range gateway.g5.active() {
			owner, ok := store.Find(r.Binding.PDN)
			if !ok || !gateway.ownsPGWPeer(owner, r.S5Key.Peer) {
				err = errors.New("sgwc: restore original S5 peer or drain the subscribed APN-AMBR transaction")
				break
			}
			if _, err = s5.ReserveModifySequence(r.S5Key.Peer, r.S5Key.Seq); err != nil {
				break
			}
		}
	}
	if err != nil {
		_ = gateway.Close()
		return nil, err
	}
	if config.TraceDirectory != "" {
		if gateway.tracer, err = tracing.NewRecorder(config.TraceDirectory, "sgw"); err != nil {
			_ = gateway.Close()
			return nil, err
		}
	}
	gateway.paths = pathmgmt.NewReleaser(config.PathFailureReleaseAfter, gateway.releaseFailedPath)
	gateway.s11Echo, gateway.s5Echo = gateway.newPathProbers()
	return gateway, nil
}

func (g *Gateway) Serve(ctx context.Context) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	if g.mmeDelay != nil {
		done := make(chan struct{})
		go func() { defer close(done); g.runMMEDelays(child) }()
		defer func() { cancel(); <-done }()
	}
	// Snapshot inherited work before either socket can admit a command. A
	// fresh handler already owns its S5/S11 exchange through completion.
	recovered := g.g5.active()
	errorsChannel := make(chan error, 2)
	go func() { errorsChannel <- g.s11.Serve(child) }()
	go func() { errorsChannel <- g.s5.Serve(child) }()
	g.paths.Start(child)
	go g.s11Echo.Run(child)
	go g.s5Echo.Run(child)
	if g.config.UserPlaneFailoverAfter > 0 && len(g.planes.list) > 1 {
		done := make(chan struct{})
		go func() { defer close(done); g.runUserPlaneFailover(child) }()
		defer func() { cancel(); <-done }()
	}
	if g.config.HSSSubscribedAPNAMBR {
		done := make(chan struct{})
		go func() { defer close(done); g.recoverSubscribedCommands(child, recovered) }()
		defer func() { cancel(); <-done }()
	}
	err := <-errorsChannel
	cancel()
	_ = g.Close()
	if ctx.Err() != nil || err == nil {
		return nil
	}
	return err
}

func (g *Gateway) Close() error {
	var result error
	g.closeOnce.Do(func() {
		errS11 := g.s11.Close()
		errS5 := g.s5.Close()
		g.g5Life.Lock()
		g.g5Closed = true
		result = errors.Join(errS11, errS5, g.g5.close())
		g.g5Life.Unlock()
		if g.commands != nil {
			result = errors.Join(result, g.commands.journal.Close())
		}
		result = errors.Join(result, g.tracer.Close())
	})
	return result
}

func (g *Gateway) S11Addr() netip.AddrPort     { return g.s11.LocalAddr() }
func (g *Gateway) S5Addr() netip.AddrPort      { return g.s5.LocalAddr() }
func (g *Gateway) Sessions() []session.Session { return g.store.Snapshot() }

func (g *Gateway) Counters() Counters {
	s11Echo, s5Echo := g.s11Echo.Counters(), g.s5Echo.Counters()
	traceRecords, traceFailures := g.tracer.Counters()
	return Counters{PendingSubscribedRates: uint64(g.g5.pendingCount()), PendingCommandBearers: uint64(g.commands.pendingCount()),
		CreateRequests:           g.counters.createRequests.Load(),
		CreateAccepted:           g.counters.createAccepted.Load(),
		CreateRejected:           g.counters.createRejected.Load(),
		CreateReplacements:       g.counters.createReplacements.Load(),
		ModifyRequests:           g.counters.modifyRequests.Load(),
		ModifyAccepted:           g.counters.modifyAccepted.Load(),
		ModifyRejected:           g.counters.modifyRejected.Load(),
		MMERelocations:           g.counters.mmeRelocations.Load(),
		ReleaseRequests:          g.counters.releaseRequests.Load(),
		ReleaseAccepted:          g.counters.releaseAccepted.Load(),
		ReleaseRejected:          g.counters.releaseRejected.Load(),
		DeleteRequests:           g.counters.deleteRequests.Load(),
		DeleteAccepted:           g.counters.deleteAccepted.Load(),
		DeleteRejected:           g.counters.deleteRejected.Load(),
		DeletePGWFailures:        g.counters.deletePGWFailures.Load(),
		DownlinkReports:          g.counters.downlinkReports.Load(),
		DDNRequests:              g.counters.ddnRequests.Load(),
		DDNAccepted:              g.counters.ddnAccepted.Load(),
		DDNRejected:              g.counters.ddnRejected.Load(),
		DDNPeerTEIDFallbacks:     g.counters.ddnPeerTEIDFallbacks.Load(),
		DDNThrottled:             g.counters.ddnThrottled.Load(),
		ModifyRelaysSkipped:      g.counters.modifyRelaysSkipped.Load(),
		ModifyPartial:            g.counters.modifyPartial.Load(),
		S11PeerTEIDFallbacks:     g.counters.s11PeerTEIDFallbacks.Load(),
		Rejected:                 g.counters.rejected.Load(),
		PeerRestarts:             g.counters.peerRestarts.Load(),
		PeerRestartPurgeFailures: g.counters.peerRestartPurgeFailures.Load(),
		EchoRequests:             s11Echo.EchoRequests + s5Echo.EchoRequests,
		EchoFailures:             s11Echo.EchoFailures + s5Echo.EchoFailures,
		PathFailures:             s11Echo.PathFailures + s5Echo.PathFailures,
		PathsDown:                s11Echo.PathsDown + s5Echo.PathsDown,
		RestartNotifications:     g.counters.restartNotifications.Load(),
		RestartNotifyFailures:    g.counters.restartNotifyFailures.Load(),
		PendingPGWRestarts:       g.pendingPGWRestarts(),
		CreateBearerRequests:     g.counters.createBearerRequests.Load(),
		CreateBearerAccepted:     g.counters.createBearerAccepted.Load(),
		CreateBearerRejected:     g.counters.createBearerRejected.Load(),
		UpdateBearerRequests:     g.counters.updateBearerRequests.Load(),
		UpdateBearerAccepted:     g.counters.updateBearerAccepted.Load(),
		UpdateBearerRejected:     g.counters.updateBearerRejected.Load(),
		DeleteBearerRequests:     g.counters.deleteBearerRequests.Load(),
		DeleteBearerAccepted:     g.counters.deleteBearerAccepted.Load(),
		DeleteBearerRejected:     g.counters.deleteBearerRejected.Load(),
		PathReleases:             g.counters.pathReleases.Load(),
		PathReleasedPDNs:         g.counters.pathReleasedPDNs.Load(),
		PathReleaseFailures:      g.counters.pathReleaseFailures.Load(),
		ForwardingRequests:       g.counters.forwardingRequests.Load(),
		ForwardingRejected:       g.counters.forwardingRejected.Load(),
		ForwardingExpired:        g.counters.forwardingExpired.Load(),
		ForwardingTunnels:        g.forwarding.tunnels(),
		ChangeNotifications:      g.counters.changeNotifications.Load(),
		ChangeNotifyFailures:     g.counters.changeNotifyFailures.Load(),
		Suspends:                 g.counters.suspends.Load(),
		Resumes:                  g.counters.resumes.Load(),
		SuspendRelayFailures:     g.counters.suspendRelayFailures.Load(),
		SuspendedDrops:           g.counters.suspendedDrops.Load(),
		SuspendedUEs:             g.suspended.count(),
		TraceActivations:         g.counters.traceActivations.Load(),
		TraceDeactivations:       g.counters.traceDeactivations.Load(),
		ActiveTraces:             g.traces.Count(),
		TraceRecords:             traceRecords,
		TraceRecordFailures:      traceFailures,
		ConnectionSetDeletes:     g.counters.csidDeletes.Load(),
		ConnectionSetPDNs:        g.counters.csidReleasedPDNs.Load(),
		ConnectionSetUpdateFails: g.counters.csidUpdateFailures.Load(),
		ResourceCommands:         g.counters.resourceCommands.Load(),
		ResourceCommandFailures:  g.counters.resourceCommandFailures.Load(),
		OverloadThrottled:        g.counters.overloadThrottled.Load(),
		OverloadedMMEs:           g.overload.overloaded(time.Now()),
	}
}

func (g *Gateway) TransportCounters() (s11, s5 gtptransport.Counters) {
	return g.s11.Counters(), g.s5.Counters()
}

// PagingLatencyHistograms returns DDN-to-successful-Modify-Bearer latency by
// QCI and eNodeB, plus the current number of outstanding paging requests.
func (g *Gateway) PagingLatencyHistograms() ([]PagingLatencyHistogram, uint64) {
	return g.paging.snapshot(time.Now())
}

// PurgeAll removes stale local and SGW-U state after a detected SGW-U restart.
// PFCP deletion is best effort because the restarted peer commonly no longer
// has the old UP-SEIDs.
func (g *Gateway) PurgeAll(ctx context.Context, reason string) int {
	purged := 0
	for _, current := range g.store.Snapshot() {
		unlock := g.locks.lock(current.ID)
		latest, ok := g.store.Find(current.ID)
		if ok {
			opCtx, cancel := g.operationContext(ctx)
			_ = g.up.Delete(opCtx, pfcpSession(latest))
			cancel()
			if g.store.Delete(latest.ID, latest.Revision) == nil {
				g.paging.purgeSession(latest.ID)
				g.releaseIDs(latest)
				purged++
			}
		}
		unlock()
	}
	if purged > 0 {
		g.emit(Event{Severity: "warning", Procedure: "recovery", Message: fmt.Sprintf("purged %d sessions: %s", purged, reason)})
	}
	return purged
}

// ReconcileAll atomically replays each complete SGW-C PFCP session after an
// SGW-U restart or association outage. Every bearer in a PDN is included in a
// single Session Establishment so dedicated voice rules never disappear
// halfway through replay.
func (g *Gateway) ReconcileAll(ctx context.Context) (int, error) {
	return g.reconcile(ctx, g.store.Snapshot())
}

// ReconcileUserPlane replays the PDN connections placed on SGW-U name.
func (g *Gateway) ReconcileUserPlane(ctx context.Context, name string) (int, error) {
	var sessions []session.Session
	for _, s := range g.store.Snapshot() {
		if p := g.planes.of(s); p != nil && p.Name == name {
			sessions = append(sessions, s)
		}
	}
	return g.reconcile(ctx, sessions)
}

func (g *Gateway) reconcile(ctx context.Context, sessions []session.Session) (int, error) {
	if len(sessions) == 0 {
		return 0, ctx.Err()
	}
	workers := g.config.ReconcileWorkers
	if workers > len(sessions) {
		workers = len(sessions)
	}
	jobs := make(chan session.Session)
	var group sync.WaitGroup
	var reconciled atomic.Uint64
	var failuresMu sync.Mutex
	failureCount := 0
	failureSamples := make([]error, 0, 16)
	recordFailures := func(count int, err error) {
		failuresMu.Lock()
		failureCount += count
		if err != nil && len(failureSamples) < cap(failureSamples) {
			failureSamples = append(failureSamples, err)
		}
		failuresMu.Unlock()
	}
	for worker := 0; worker < workers; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for current := range jobs {
				done, err := g.reconcileSession(ctx, current)
				if err != nil {
					recordFailures(1, err)
				} else if done {
					reconciled.Add(1)
				}
			}
		}()
	}
	queued := 0
feed:
	for _, current := range sessions {
		select {
		case jobs <- current:
			queued++
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	if queued != len(sessions) {
		recordFailures(len(sessions)-queued, ctx.Err())
	}
	group.Wait()
	reconciledCount := int(reconciled.Load())
	var result error
	if failureCount != 0 {
		result = fmt.Errorf("%d of %d SGW-U session replays failed: %w", failureCount, len(sessions), errors.Join(failureSamples...))
	}
	if reconciledCount > 0 {
		g.emit(Event{Severity: "info", Procedure: "reconciliation", Message: fmt.Sprintf("replayed %d SGW-U sessions", reconciledCount)})
	}
	return reconciledCount, result
}

// BeginReconciliation starts a replay round over every current session. The
// heartbeat loop calls it each time the SGW-U association has been set up
// again. ReplayPending then replays the round until the SGW-U holds every
// session, and only then may the SGW-C send the Association Update.
func (g *Gateway) BeginReconciliation() {
	sessions := g.store.Snapshot()
	ids := make([]uint64, 0, len(sessions))
	for _, current := range sessions {
		ids = append(ids, current.ID)
	}
	g.replayRound.Begin(ids)
}

// ReplayPending replays, as complete PFCP Session Establishments, the sessions
// of the current round that the SGW-U does not hold yet. A session leaves the
// round once the SGW-U accepted its replay, or rejected it as a duplicate
// while still holding it under the recorded UP-SEID, or once it was deleted.
// Sessions the SGW-U reported absent before the Association Update are
// replayed after it.
func (g *Gateway) ReplayPending(ctx context.Context) (replay.Progress, error) {
	progress, err := g.replayRound.Run(ctx, g.config.ReconcileWorkers, g.replaySession)
	if replayed := progress.Replayed + progress.Present; replayed > 0 {
		g.emit(Event{Severity: "info", Procedure: "reconciliation", Message: fmt.Sprintf("replayed %d SGW-U sessions (%d already present), %d still pending", replayed, progress.Present, progress.Pending)})
	}
	if err != nil {
		return progress, fmt.Errorf("SGW-U replay: %w", err)
	}
	return progress, nil
}

// ReconciliationCompleted records that the SGW-U accepted the Association
// Update of the current round.
func (g *Gateway) ReconciliationCompleted() {
	g.replayRound.Complete()
	if g.mmeDelay != nil {
		g.mmeDelay.afterReplay()
	}
}

// ReconciliationStatus reports the current replay round.
func (g *Gateway) ReconciliationStatus() replay.Status { return g.replayRound.Status() }

func (g *Gateway) replaySession(ctx context.Context, id uint64, completed bool) (replay.Outcome, error) {
	unlock := g.locks.lock(id)
	defer unlock()
	latest, ok := g.store.Find(id)
	if !ok {
		return replay.Gone, nil
	}
	done, err := g.reconcileLocked(ctx, latest)
	if err == nil {
		if !done {
			return replay.Gone, nil
		}
		return replay.Replayed, nil
	}
	return replay.Classify(err, completed, func() error {
		prober, ok := g.up.(sessionProber)
		if !ok {
			return errors.New("SGW-U client cannot probe sessions")
		}
		opCtx, cancel := g.operationContext(ctx)
		defer cancel()
		return prober.Probe(opCtx, pfcpSession(latest))
	}), err
}

func (g *Gateway) reconcileSession(ctx context.Context, current session.Session) (bool, error) {
	unlock := g.locks.lock(current.ID)
	defer unlock()
	latest, ok := g.store.Find(current.ID)
	if !ok {
		return false, nil
	}
	return g.reconcileLocked(ctx, latest)
}

// reconcileLocked replays latest; the caller holds its session lock.
func (g *Gateway) reconcileLocked(ctx context.Context, latest session.Session) (bool, error) {
	if g.config.PGWRestartNotification && g.admission.blocked(latest.PGWControl.IP.Unmap()) {
		return false, nil
	}
	// Find returned a private snapshot. Omit only the exact dedicated
	// bearer whose S11 result is still ambiguous, keeping the default PDN
	// and other bearers in the authoritative PFCP graph.
	for ebi, b := range latest.Bearers {
		if g.commands.withheld(latest.ID, b) {
			delete(latest.Bearers, ebi)
		}
	}
	plan, err := reconciliationPlan(latest)
	if err != nil {
		return false, fmt.Errorf("session %d plan: %w", latest.ID, err)
	}
	opCtx, cancel := g.operationContext(ctx)
	userSession, err := g.up.Establish(opCtx, plan)
	cancel()
	if err != nil {
		return false, fmt.Errorf("session %d replay: %w", latest.ID, err)
	}
	if _, err := g.store.ReconcilePFCPUserSEID(latest.ID, latest.Revision, userSession.UPSEID); err != nil {
		// A newly allocated UP-SEID belongs only to this failed replay and can
		// be removed. An in-place reconciliation preserved the old UP-SEID;
		// deleting it would make a transient CP revision race destructive.
		if userSession.UPSEID != latest.PFCPUserSEID {
			opCtx, cancel = g.operationContext(ctx)
			_ = g.up.Delete(opCtx, userSession)
			cancel()
		}
		return false, fmt.Errorf("session %d commit: %w", latest.ID, err)
	}
	return true, nil
}

func reconciliationPlan(current session.Session) (pfcpclient.Establishment, error) {
	defaultEPSBearer := defaultBearer(current)
	if !defaultEPSBearer.Default {
		return pfcpclient.Establishment{}, errors.New("default bearer missing")
	}
	plan := pfcpclient.Establishment{
		CPSEID:        current.PFCPControlSEID,
		PDNType:       current.PDNType,
		OmitPDNType:   current.Relocation != "" && current.PDNType == 0,
		AccessLocal:   pfcpclient.Tunnel{TEID: defaultEPSBearer.SGWUAccess.TEID, IP: defaultEPSBearer.SGWUAccess.IP},
		CoreLocal:     pfcpclient.Tunnel{TEID: defaultEPSBearer.SGWUCore.TEID, IP: defaultEPSBearer.SGWUCore.IP},
		CoreRemote:    pfcpclient.Tunnel{TEID: defaultEPSBearer.PGWUser.TEID, IP: defaultEPSBearer.PGWUser.IP},
		Guaranteed:    pfcpclient.Bitrate{Uplink: defaultEPSBearer.UplinkGBR, Downlink: defaultEPSBearer.DownlinkGBR},
		UplinkBitrate: defaultEPSBearer.UplinkMBR, DownlinkBitrate: defaultEPSBearer.DownlinkMBR,
		QCI: defaultEPSBearer.QCI, ARP: defaultEPSBearer.ARP,
		PreemptionCapable: defaultEPSBearer.PreemptionCapable, PreemptionVulnerable: defaultEPSBearer.PreemptionVulnerable,
	}
	if defaultEPSBearer.State == session.BearerActive && defaultEPSBearer.ENBUser.TEID != 0 {
		plan.AccessRemote = &pfcpclient.Tunnel{TEID: defaultEPSBearer.ENBUser.TEID, IP: defaultEPSBearer.ENBUser.IP}
	}
	ebis := make([]int, 0, len(current.Bearers))
	for ebi, bearer := range current.Bearers {
		if !bearer.Default {
			ebis = append(ebis, int(ebi))
		}
	}
	sort.Ints(ebis)
	for _, rawEBI := range ebis {
		bearer := current.Bearers[uint8(rawEBI)]
		additional := pfcpclient.BearerPlan{
			Rules:         pfcpRules(bearer),
			AccessLocal:   pfcpclient.Tunnel{TEID: bearer.SGWUAccess.TEID, IP: bearer.SGWUAccess.IP},
			CoreLocal:     pfcpclient.Tunnel{TEID: bearer.SGWUCore.TEID, IP: bearer.SGWUCore.IP},
			CoreRemote:    pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP},
			Guaranteed:    pfcpclient.Bitrate{Uplink: bearer.UplinkGBR, Downlink: bearer.DownlinkGBR},
			UplinkBitrate: bearer.UplinkMBR, DownlinkBitrate: bearer.DownlinkMBR,
			QCI: bearer.QCI, ARP: bearer.ARP,
			PreemptionCapable: bearer.PreemptionCapable, PreemptionVulnerable: bearer.PreemptionVulnerable,
		}
		if bearer.State == session.BearerActive && bearer.ENBUser.TEID != 0 {
			additional.AccessRemote = &pfcpclient.Tunnel{TEID: bearer.ENBUser.TEID, IP: bearer.ENBUser.IP}
		}
		plan.AdditionalBearers = append(plan.AdditionalBearers, additional)
	}
	return plan, nil
}

// HandleDownlinkReport translates a standard PFCP Downlink Data Report from
// the SGW-U into an S11 Downlink Data Notification for an idle UE.
func (g *Gateway) HandleDownlinkReport(ctx context.Context, report pfcpclient.DownlinkReport) error {
	g.counters.downlinkReports.Add(1)
	current, ok := g.store.FindByPFCPControlSEID(report.CPSEID)
	if !ok {
		g.counters.ddnRejected.Add(1)
		return fmt.Errorf("DDN: PFCP session %d not found", report.CPSEID)
	}
	return g.notifyDownlinkReport(ctx, current.ID, func(current session.Session) session.Bearer {
		return bearerForDownlinkPDR(current, report.PDRID)
	}, true)
}

// resendDownlinkNotifications re-sends the DDNs still waiting for a user plane
// to the MME that has just taken over their S11 context. TS 23.401 clause
// 5.3.4.3 sends them only to the new MME; the old one's paging cannot succeed.
func (g *Gateway) resendDownlinkNotifications(ctx context.Context, pending []pagingRequestKey) {
	for _, key := range pending {
		_ = g.notifyDownlink(ctx, key.sessionID, func(current session.Session) session.Bearer {
			return current.Bearers[key.ebi]
		})
	}
}

// notifyDownlink sends one Downlink Data Notification for an idle bearer of a
// session to the MME that owns the session when the session lock is taken.
// pick selects the bearer from the session read under that lock.
func (g *Gateway) notifyDownlink(ctx context.Context, sessionID uint64, pick func(session.Session) session.Bearer) error {
	return g.notifyDownlinkReport(ctx, sessionID, pick, false)
}

func (g *Gateway) notifyDownlinkReport(ctx context.Context, sessionID uint64, pick func(session.Session) session.Bearer, fromUserPlane bool) error {
	unlock := g.locks.lock(sessionID)
	defer unlock()
	current, ok := g.store.Find(sessionID)
	if !ok {
		g.counters.ddnRejected.Add(1)
		return errors.New("DDN: session disappeared")
	}
	bearer := pick(current)
	if (current.State != session.StateIdle && current.State != session.StateActive) || bearer.State != session.BearerIdle {
		g.emit(Event{
			Severity: "info", Procedure: "ddn", Subscriber: current.SubscriberKey,
			Message: "stale downlink report ignored because bearer is no longer idle",
		})
		return nil
	}
	if bearer.EBI == 0 || current.MMEControl.TEID == 0 || !pfcp.EndpointAddress(current.MMEControl.IP) {
		g.counters.ddnRejected.Add(1)
		return errors.New("DDN: idle session has no valid MME control tunnel or default bearer")
	}
	if discarded, err := g.discardForSuspendedUE(ctx, current); discarded {
		return err
	}
	if held, err := g.holdBackDDN(ctx, current, bearer); held {
		return err
	}
	if fromUserPlane && g.mmeDelay != nil && g.applyMMEDelay(ctx, current) {
		// The SGW-U reoffers the buffered PDR against the new BAR deadline,
		// anchored to the first packet it actually retained.
		return nil
	}
	ebi, err := gtpv2.NewEBIIE(bearer.EBI, 0)
	if err != nil {
		g.counters.ddnRejected.Add(1)
		return fmt.Errorf("DDN: encode EBI: %w", err)
	}
	arp, err := gtpv2.NewARPIE(0, bearer.ARP, bearer.PreemptionCapable, bearer.PreemptionVulnerable)
	if err != nil {
		g.counters.ddnRejected.Add(1)
		return fmt.Errorf("DDN: encode ARP: %w", err)
	}
	ddnStarted := time.Now()
	ue := current.S11Control.TEID
	if !g.ddn.admit(ue, pagingRequestKey{sessionID: current.ID, ebi: bearer.EBI}, bearer.ARP, ddnStarted) {
		// The MME is already paging this UE for data of equal or higher
		// priority; the SGW-U keeps buffering until the UE answers.
		g.counters.ddnThrottled.Add(1)
		return nil
	}
	keepTracking := false
	defer func() {
		if !keepTracking {
			// Let the next downlink packet retry instead of waiting out the hold.
			g.ddn.cancel(ue, ddnStarted)
		}
	}()
	destination := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	g.counters.ddnRequests.Add(1)
	tracking := g.paging.start(current.ID, bearer.EBI, bearer.QCI, ddnStarted)
	defer func() {
		if tracking && !keepTracking {
			g.paging.cancel(current.ID, bearer.EBI)
		}
	}()
	opCtx, cancel := g.operationContext(ctx)
	response, err := g.s11.Do(opCtx, destination, gtpv2.Message{
		Header: gtpv2.Header{
			Version: gtpv2.Version, HasTEID: true,
			MessageType: gtpv2.MessageDownlinkDataNotification, TEID: current.MMEControl.TEID,
		},
		IEs: []gtpv2.IE{ebi, arp},
	})
	cancel()
	if err == nil && g.config.OverloadControl {
		g.overload.observe(destination.Addr().Unmap(), response, time.Now())
	}
	if err != nil {
		g.counters.ddnRejected.Add(1)
		g.emit(Event{
			Severity: "warning", Procedure: "ddn", Peer: destination,
			Subscriber: current.SubscriberKey, Message: "Downlink Data Notification failed: " + err.Error(),
		})
		return fmt.Errorf("DDN to MME %s: %w", destination, err)
	}
	fallback, err := g.acceptMMEResponseTEID(response, current, "ddn", destination)
	if err != nil {
		g.counters.ddnRejected.Add(1)
		return fmt.Errorf("DDN: %w", err)
	}
	if fallback {
		g.counters.ddnPeerTEIDFallbacks.Add(1)
	}
	causeIE, ok := response.Find(gtpv2.IECause, 0)
	if !ok {
		g.counters.ddnRejected.Add(1)
		return fmt.Errorf("DDN acknowledgement: %w", gtpv2.ErrMissingIE)
	}
	cause, err := causeIE.Cause()
	if err == nil && g.mmeDelay != nil && len(gtpv2.FindAllIEs(response.IEs, gtpv2.IECause, 0)) == 1 {
		g.mmeDelay.learn(destination.Addr(), response, ddnStarted)
	}
	if err != nil || cause.Value != gtpv2.CauseRequestAccepted {
		g.counters.ddnRejected.Add(1)
		if err != nil {
			return fmt.Errorf("DDN acknowledgement: %w", err)
		}
		if cause.Value == gtpv2.CauseUnableToPageUE {
			// The S11 transport has matched the peer, sequence and message
			// type; the response TEID was checked above. This session lock
			// has covered the entire transaction and fences a concurrent resume.
			if len(gtpv2.FindAllIEs(response.IEs, gtpv2.IECause, 0)) != 1 {
				return errors.New("DDN acknowledgement contains multiple causes")
			}
			if !whollyIdlePDN(current) {
				return nil
			}
			opCtx, cancel := g.operationContext(ctx)
			err := g.up.DropBufferedPackets(opCtx, pfcpSession(current))
			cancel()
			if err != nil {
				return fmt.Errorf("DDN unable to page UE: discard buffered downlink: %w", err)
			}
			g.paging.purgeSession(current.ID)
			g.emit(Event{Severity: "info", Procedure: "ddn", Peer: destination, Message: "MME could not page the UE; SGW-U confirmed this PDN's buffered packets were discarded"})
			return nil
		}
		if cause.Value == gtpv2.CauseTemporarilyRejectedHandover || cause.Value == gtpv2.CausePagingRestricted {
			// TS 23.401 5.3.4.3 treats stored paging restrictions and a
			// mobility procedure as temporary rejections. Keep the bounded
			// worker buffer and the episode available to a new MME owner.
			if len(gtpv2.FindAllIEs(response.IEs, gtpv2.IECause, 0)) != 1 {
				return errors.New("DDN acknowledgement contains multiple causes")
			}
			keepTracking = true
			g.emit(Event{
				Severity: "info", Procedure: "ddn", Peer: destination, Subscriber: current.SubscriberKey,
				Message: fmt.Sprintf("MME temporarily rejected paging with cause %d", cause.Value),
			})
			return nil
		}
		return fmt.Errorf("DDN acknowledgement rejected with cause %d", cause.Value)
	}

	g.counters.ddnAccepted.Add(1)
	keepTracking = true
	g.emit(Event{
		Severity: "info", Procedure: "ddn", Peer: destination,
		Subscriber: current.SubscriberKey, Message: "Downlink Data Notification acknowledged by MME",
	})
	return nil
}

// acceptMMEResponseTEID validates a response to an SGW-initiated S11
// transaction. 3GPP peers should address the response to the SGW's S11 TEID,
// but some deployed MMEs echo their own TEID. The transport has already bound
// this response to the exact destination address, port, sequence, and expected
// message type, so the peer TEID is accepted only for this known session.
func (g *Gateway) acceptMMEResponseTEID(response gtpv2.Message, current session.Session, procedure string, peer netip.AddrPort) (bool, error) {
	if !response.Header.HasTEID {
		return false, errors.New("MME response omitted its S11 TEID")
	}
	if response.Header.TEID == current.S11Control.TEID {
		return false, nil
	}
	if response.Header.TEID != current.MMEControl.TEID {
		return false, fmt.Errorf("MME response TEID %#x, expected SGW %#x or peer-compatible MME %#x", response.Header.TEID, current.S11Control.TEID, current.MMEControl.TEID)
	}
	g.counters.s11PeerTEIDFallbacks.Add(1)
	g.emit(Event{
		Severity: "warning", Procedure: procedure, Peer: peer,
		Subscriber: current.SubscriberKey, Message: "MME echoed its own S11 TEID in an SGW-initiated response; accepted in compatibility mode",
	})
	return true, nil
}

func (g *Gateway) handleS11(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	if g.config.OverloadControl && g.allowedMME(peer.Addr().Unmap()) {
		g.overload.observe(peer.Addr().Unmap(), request, time.Now())
	}
	switch request.Header.MessageType {
	case gtpv2.MessageTraceSessionActivation, gtpv2.MessageTraceSessionDeactivation:
		if g.allowedMME(peer.Addr().Unmap()) {
			g.traceSession(peer, request)
		}
		return nil, nil
	}
	response, err := g.serveS11(ctx, peer, request)
	g.traceS11(request, response)
	return response, err
}

func (g *Gateway) serveS11(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	if !g.allowedMME(peer.Addr().Unmap()) {
		g.counters.rejected.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "s11", Peer: peer, Message: "request from non-allowlisted MME dropped"})
		return nil, nil
	}
	if request.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest {
		return g.deleteConnectionSet(ctx, peer, request, 0), nil
	}
	if request.Header.MessageType == gtpv2.MessageDownlinkDataNotificationFailureIndication {
		g.handlePagingFailure(ctx, peer, request)
		return nil, nil
	}
	if err := g.observeRecovery(ctx, 0, peer, request); err != nil {
		g.counters.rejected.Add(1)
		g.emit(Event{Severity: "error", Procedure: "recovery", Peer: peer, Message: "peer restart purge incomplete; request withheld for retry"})
		return nil, nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageEchoRequest:
		g.observeMMEFeatures(peer, request)
		response := g.echoResponse()
		if features := g.s11NodeFeatures(); features != 0 {
			response.IEs = append(response.IEs, gtpv2.IE{Type: gtpv2.IENodeFeatures, Value: []byte{features}})
		}
		return response, nil
	case gtpv2.MessageCreateSessionRequest:
		g.counters.createRequests.Add(1)
		return g.createSession(ctx, peer, request), nil
	case gtpv2.MessageModifyBearerRequest:
		g.counters.modifyRequests.Add(1)
		response := g.modifyBearer(ctx, peer, request)
		if cause, err := messageCause(*response); err == nil && cause == gtpv2.CauseRequestAccepted {
			g.resumeOnReturn(request.Header.TEID)
			g.updateMMEConnectionSet(request)
		}
		return response, nil
	case gtpv2.MessageModifyAccessBearersRequest:
		return g.modifyAccessBearers(ctx, peer, request), nil
	case gtpv2.MessageModifyBearerCommand:
		if g.config.HSSSubscribedAPNAMBR {
			return g.subscribedAMBRCommand(ctx, peer, request), nil
		}
		_, mme, owned := g.store.S11Owner(request.Header.TEID)
		if !owned || mme.IP.Unmap() != peer.Addr().Unmap() {
			return subscribedFailure(0, gtpv2.CauseContextNotFound), nil
		}
		return subscribedFailure(mme.TEID, gtpv2.CauseServiceNotSupported), nil
	case gtpv2.MessageDeleteBearerCommand:
		if g.config.MMEDedicatedBearerDelete {
			return g.deleteBearerCommand(ctx, peer, request), nil
		}
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true), nil
	case gtpv2.MessageReleaseAccessBearersRequest:
		g.counters.releaseRequests.Add(1)
		return g.releaseAccessBearers(ctx, peer, request), nil
	case gtpv2.MessageChangeNotificationRequest:
		return g.changeNotification(ctx, peer, request), nil
	case gtpv2.MessageBearerResourceCommand:
		return g.bearerResourceCommand(ctx, peer, request), nil
	case gtpv2.MessageSuspendNotification, gtpv2.MessageResumeNotification:
		return g.suspendNotification(ctx, peer, request), nil
	case gtpv2.MessageCreateIndirectDataForwardingTunnelRequest:
		return g.createIndirectForwarding(ctx, peer, request), nil
	case gtpv2.MessageDeleteIndirectDataForwardingTunnelRequest:
		return g.deleteIndirectForwarding(ctx, peer, request), nil
	case gtpv2.MessageDeleteSessionRequest:
		g.counters.deleteRequests.Add(1)
		return g.deleteSession(ctx, peer, request), nil
	default:
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true), nil
	}
}

func (g *Gateway) handleS5(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	response, err := g.serveS5(ctx, peer, request)
	g.traceS5(request, response)
	return response, err
}

func (g *Gateway) serveS5(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	allowed := g.configuredPGWPeer(peer)
	if request.Header.HasTEID {
		if current, found := g.store.FindByS5TEID(request.Header.TEID); found {
			allowed = g.ownsPGWPeer(current, peer)
		}
	}
	if !allowed {
		g.counters.rejected.Add(1)
		return nil, nil
	}
	if request.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest {
		return g.deleteConnectionSet(ctx, peer, request, 1), nil
	}
	if err := g.observeRecovery(ctx, 1, peer, request); err != nil {
		g.counters.rejected.Add(1)
		g.emit(Event{Severity: "error", Procedure: "recovery", Peer: peer, Message: "peer restart purge incomplete; request withheld for retry"})
		return nil, nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageEchoRequest:
		return g.echoResponse(), nil
	case gtpv2.MessageCreateBearerRequest:
		g.counters.createBearerRequests.Add(1)
		return g.createBearer(ctx, peer, request), nil
	case gtpv2.MessageUpdateBearerRequest:
		g.counters.updateBearerRequests.Add(1)
		return g.updateBearer(ctx, peer, request), nil
	case gtpv2.MessageDeleteBearerRequest:
		g.counters.deleteBearerRequests.Add(1)
		return g.deleteBearer(ctx, peer, request), nil
	default:
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, false), nil
	}
}

func (g *Gateway) pgwControlForAPN(apn string) netip.AddrPort {
	if peer, ok := g.config.PGWRoutes[strings.ToLower(strings.TrimSpace(apn))]; ok {
		return peer
	}
	return g.config.PGWControl
}

// An explicitly provisioned home FQDN and its short APN refer to the same
// PDN. Restrict aliasing to a complete operator suffix and matching routes.
func (g *Gateway) admittedAPN(apn string) (string, bool) {
	if !g.config.RequireExplicitPGWRoute {
		return apn, true
	}
	name := strings.ToLower(strings.TrimSpace(apn))
	peer, ok := g.config.PGWRoutes[name]
	if !ok {
		return "", false
	}
	labels := strings.Split(name, ".")
	n := len(labels)
	if n >= 4 && labels[n-1] == "gprs" && operatorLabel(labels[n-2], "mcc") && operatorLabel(labels[n-3], "mnc") {
		short := strings.Join(labels[:n-3], ".")
		if g.config.PGWRoutes[short] == peer {
			return short, true
		}
	}
	return name, true
}

func operatorLabel(label, kind string) bool {
	return len(label) == 6 && label[:3] == kind && label[3] >= '0' && label[3] <= '9' &&
		label[4] >= '0' && label[4] <= '9' && label[5] >= '0' && label[5] <= '9'
}

func (g *Gateway) allowedPGWBinding(ip netip.Addr) bool {
	if len(g.config.AllowedPGWControlPeers) == 0 {
		return true
	}
	_, ok := g.config.AllowedPGWControlPeers[ip]
	return ok
}

func (g *Gateway) ownsPGWPeer(s session.Session, p netip.AddrPort) bool {
	return (len(g.config.AllowedPGWControlPeers) == 0 || g.config.AllowedPGWControlPeers[p.Addr()] == p) &&
		(g.pgwControlPeer(s.PGWControl.IP) == p || g.pgwControlForAPN(s.APN) == p)
}

// pgwControlPeer resolves the control F-TEID advertised by a PGW so inbound
// bearer requests can be checked against durable session ownership. The APN
// route remains the outbound transaction endpoint because multi-homed PGWs
// can advertise an address different from the socket that sources responses.
func (g *Gateway) pgwControlPeer(address netip.Addr) netip.AddrPort {
	address = address.Unmap()
	if endpoint, ok := g.config.AllowedPGWControlPeers[address]; ok {
		return endpoint
	}
	if g.config.PGWControl.Addr() == address {
		return g.config.PGWControl
	}
	for _, peer := range g.config.PGWRoutes {
		if peer.Addr() == address {
			return peer
		}
	}
	return netip.AddrPortFrom(address, gtpControlPort)
}

func (g *Gateway) configuredPGWPeer(peer netip.AddrPort) bool {
	if len(g.config.AllowedPGWControlPeers) != 0 {
		return g.config.AllowedPGWControlPeers[peer.Addr()] == peer
	}
	if peer == g.config.PGWControl {
		return true
	}
	for _, candidate := range g.config.PGWRoutes {
		if peer == candidate {
			return true
		}
	}
	return false
}

func (g *Gateway) echoResponse() *gtpv2.Message {
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
	}
}

func (g *Gateway) unsupportedResponse(request gtpv2.Message, s11 bool) *gtpv2.Message {
	teid := uint32(0)
	if request.Header.HasTEID {
		if s11 {
			if current, found := g.store.FindByS11TEID(request.Header.TEID); found {
				teid = current.MMEControl.TEID
			}
		} else if current, found := g.store.FindByS5TEID(request.Header.TEID); found {
			teid = current.PGWControl.TEID
		}
	}
	return gtptransport.UnsupportedResponse(request, teid)
}

func (g *Gateway) allowedMME(peer netip.Addr) bool {
	for _, allowed := range g.config.AllowedMME {
		if peer == allowed {
			return true
		}
	}
	return false
}

func (g *Gateway) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, g.config.ProcedureTimeout)
}

// bearerProcedureTimeout bounds an S11 Create, Update or Delete Bearer. The MME
// answers only after the UE has accepted the NAS procedure (T3485, T3486 and
// T3495 are 8 s) and possibly after paging it. The PGW-C waits longer still,
// so this SGW's own answer reaches it in time.
const bearerProcedureTimeout = 10 * time.Second

func (g *Gateway) bearerOperationContext(parent context.Context) (context.Context, context.CancelFunc) {
	timeout := g.config.BearerProcedureTimeout
	if timeout <= 0 {
		timeout = max(g.config.ProcedureTimeout, bearerProcedureTimeout)
	}
	return context.WithTimeout(parent, timeout)
}

func (g *Gateway) subscriberKey(imsi string) string {
	hash := sha256.New()
	_, _ = hash.Write(g.config.SubscriberSalt)
	_, _ = hash.Write([]byte(imsi))
	return hex.EncodeToString(hash.Sum(nil)[:12])
}

func (g *Gateway) emit(event Event) {
	if g.config.OnEvent == nil {
		return
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	g.config.OnEvent(event)
}

func (g *Gateway) observeRecovery(ctx context.Context, side uint8, peer netip.AddrPort, request gtpv2.Message) error {
	recoveryIE, ok := request.Find(gtpv2.IERecovery, 0)
	if !ok {
		return nil
	}
	counter, err := recoveryIE.Recovery()
	if err != nil {
		return nil
	}
	// Diagnostic Echo can originate from the node address on an ephemeral
	// socket with its own counter. Answer it without changing serving state.
	if request.Header.MessageType == gtpv2.MessageEchoRequest && peer.Port() != gtpControlPort {
		return nil
	}
	key := peerKey{side: side, node: peer.Addr().Unmap()}
	// Serialize Recovery by interface and node, including all 128 IPv6 bits.
	digest := sha256.Sum256([]byte(key.String()))
	defer g.recoveryOps.Lock(binary.BigEndian.Uint64(digest[:8]))()
	g.recoveryMu.Lock()
	previous, existed := g.recovery[key]
	if !existed {
		defer g.recoveryMu.Unlock()
		if len(g.recovery) >= maxPeerRecoveryEntries {
			g.counters.peerRestartPurgeFailures.Add(1)
			return fmt.Errorf("peer recovery state capacity %d reached", maxPeerRecoveryEntries)
		}
		if err := g.commitPeerRecovery(key, counter); err != nil {
			g.counters.peerRestartPurgeFailures.Add(1)
			return err
		}
		g.recovery[key] = counter
		return nil
	}
	g.recoveryMu.Unlock()
	if previous == counter {
		return g.finishPGWRestart(key, counter)
	}
	if g.config.OrderedPeerRecovery && !gtpv2.NewerRecovery(previous, counter) {
		return nil
	}
	if side == 0 {
		g.prnPeers.Delete(key.node)
	}
	notification, err := g.preparePGWRestart(ctx, key, counter)
	if err != nil {
		g.counters.restartNotifyFailures.Add(1)
		g.counters.peerRestartPurgeFailures.Add(1)
		return err
	}
	if side == 0 && g.mmeDelay != nil {
		g.mmeDelay.set(peer.Addr(), 0, time.Now())
	}
	g.emit(Event{Severity: "warning", Procedure: "recovery", Peer: peer, Message: "peer recovery counter changed; purging stale sessions"})
	var purgeErr error
	ownsSession := func(current session.Session) bool {
		if side == 0 {
			return current.MMEControl.IP.Unmap() == key.node
		}
		return current.PGWControl.IP.Unmap() == key.node
	}
	purged := make([]session.Session, 0)
	for _, current := range g.store.Snapshot() {
		if !ownsSession(current) {
			continue
		}
		unlock := g.locks.lock(current.ID)
		latest, found := g.store.Find(current.ID)
		// An inter-MME relocation may have completed since the snapshot.
		if found && ownsSession(latest) {
			opCtx, cancel := g.operationContext(ctx)
			deleteErr := g.up.Delete(opCtx, pfcpSession(latest))
			cancel()
			if deleteErr != nil {
				purgeErr = errors.Join(purgeErr, fmt.Errorf("delete user-plane session %d: %w", latest.ID, deleteErr))
				unlock()
				continue
			}
			if err := g.store.Delete(latest.ID, latest.Revision); err != nil {
				purgeErr = errors.Join(purgeErr, fmt.Errorf("delete control session %d: %w", latest.ID, err))
				unlock()
				continue
			}
			g.paging.purgeSession(latest.ID)
			g.releaseIDs(latest)
			if _, batched := notification.MMEs[latest.MMEControl.IP.Unmap()]; batched && latest.S11Control.IP.Unmap() == g.config.S11Advertise {
				// The durable node-level procedure owns this peer group.
			} else {
				purged = append(purged, latest)
			}
		}
		unlock()
	}
	// The restarted peer has lost these PDNs, but the peer on the other side of
	// this SGW still holds them (TS 23.007): tell it, without holding up the
	// request that revealed the restart.
	g.notifyAfterPeerRestart(ctx, side, purged)
	if purgeErr != nil {
		g.counters.peerRestartPurgeFailures.Add(1)
		return purgeErr
	}
	if err := g.confirmPGWRestart(ctx, notification); err != nil {
		g.counters.restartNotifyFailures.Add(1)
		g.counters.peerRestartPurgeFailures.Add(1)
		return err
	}
	if err := g.commitPeerRecovery(key, counter); err != nil {
		g.counters.peerRestartPurgeFailures.Add(1)
		return err
	}
	g.recoveryMu.Lock()
	g.recovery[key] = counter
	g.recoveryMu.Unlock()
	if err := g.finishPGWRestart(key, counter); err != nil {
		return err
	}
	g.counters.peerRestarts.Add(1)
	return nil
}

func (g *Gateway) commitPeerRecovery(key peerKey, counter uint8) error {
	if g.config.CommitPeerRecovery == nil {
		return nil
	}
	if err := g.config.CommitPeerRecovery(key.String(), counter); err != nil {
		return fmt.Errorf("persist peer recovery counter: %w", err)
	}
	return nil
}

func (key peerKey) String() string {
	name := "s11"
	if key.side == 1 {
		name = "s5"
	}
	return name + "|" + netip.AddrPortFrom(key.node, gtpControlPort).String()
}

func parsePeerRecoveryKey(raw string) (peerKey, error) {
	sideName, rawPeer, ok := strings.Cut(raw, "|")
	if !ok || sideName != "s11" && sideName != "s5" {
		return peerKey{}, fmt.Errorf("sgwc: invalid recovered peer key %q", raw)
	}
	peer, err := netip.ParseAddrPort(rawPeer)
	if err != nil || !pfcp.EndpointAddress(peer.Addr()) || peer.Port() == 0 || peer.String() != rawPeer {
		return peerKey{}, fmt.Errorf("sgwc: invalid recovered peer endpoint %q", rawPeer)
	}
	side := uint8(0)
	if sideName == "s5" {
		side = 1
	}
	return peerKey{side: side, node: peer.Addr()}, nil
}

func subscriberLockKey(subscriber string) uint64 {
	hash := sha256.Sum256([]byte(subscriber))
	return binary.BigEndian.Uint64(hash[:8])
}

func pfcpSession(current session.Session) pfcpclient.Session {
	bearer := defaultBearer(current)
	out := pfcpclient.Session{
		CPSEID:      current.PFCPControlSEID,
		UPSEID:      current.PFCPUserSEID,
		BARID:       bearer.QCI,
		AccessLocal: pfcpclient.Tunnel{TEID: bearer.SGWUAccess.TEID, IP: bearer.SGWUAccess.IP},
		CoreLocal:   pfcpclient.Tunnel{TEID: bearer.SGWUCore.TEID, IP: bearer.SGWUCore.IP},
		CoreRemote:  pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP},
	}
	if bearer.ENBUser.TEID != 0 {
		out.AccessRemote = &pfcpclient.Tunnel{TEID: bearer.ENBUser.TEID, IP: bearer.ENBUser.IP}
	}
	return out
}

func defaultBearer(current session.Session) session.Bearer {
	for _, bearer := range current.Bearers {
		if bearer.Default {
			return bearer
		}
	}
	return session.Bearer{}
}

func bearerForDownlinkPDR(current session.Session, pdrID uint16) session.Bearer {
	for _, bearer := range current.Bearers {
		if bearer.Rules.DownlinkPDR == pdrID {
			return bearer
		}
	}
	return defaultBearer(current)
}

func (g *Gateway) releaseIDs(current session.Session) {
	if g.mmeDelay != nil {
		g.mmeDelay.forget(current.ID)
	}
	teids := []uint32{current.S5Control.TEID}
	for _, bearer := range current.Bearers {
		teids = append(teids, bearer.SGWUAccess.TEID, bearer.SGWUCore.TEID)
	}
	if _, _, shared := g.store.S11Owner(current.S11Control.TEID); !shared {
		teids = append(teids, current.S11Control.TEID)
		g.ddn.forget(current.S11Control.TEID)
		g.suspended.set(current.S11Control.TEID, false)
		g.endTrace(current.S11Control.TEID)
	}
	g.ids.releaseTEIDs(teids...)
	g.ids.releaseSEID(current.PFCPControlSEID)
	g.releaseForwardingTEIDs(g.forwarding.dropSession(current.ID))
	g.csids.forget(current.ID)
}
