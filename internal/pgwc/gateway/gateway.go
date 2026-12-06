// Package gateway implements the PGW-C LTE S5-C and Sxb procedures.
package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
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
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/tracing"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type UserPlane interface {
	Establish(context.Context, pfcpclient.Establishment) (pfcpclient.Session, error)
	UpdateRemote(context.Context, *pfcpclient.Session, pfcpclient.Tunnel) error
	UpdateBearerRemote(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error
	AddBearer(context.Context, *pfcpclient.Session, pfcpclient.BearerPlan) error
	UpdateBearerQoS(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, uint8, uint8, uint64, uint64) error
	RemoveBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error
	Delete(context.Context, pfcpclient.Session) error
}

type Config struct {
	// Only decode peer-provided ULI when the initial Gx profile needs it.
	SendInitialEUTRANLocation bool

	HSSSubscribedAPNAMBR     bool
	ReportBearerLoss         bool
	MMEDedicatedBearerDelete bool
	InterSGWEndMarkers       bool
	PeerRecovery             PeerRecoveryJournal
	AllocateChargingID       func() (uint32, error)
	PolicyPeer               PolicyPeer
	// Credit is online charging (Gy); nil when no APN is online charged.
	Credit CreditControl
	// ChargingObservers follow PDN connections for RADIUS accounting and
	// charging records.
	ChargingObservers   []ChargingObserver
	S5Listen            netip.AddrPort
	S5Advertise         netip.Addr
	PGWUUserIP          netip.Addr
	PGWUQCI1UserIP      netip.Addr
	Workers             []Worker
	AllowedSGW          []netip.Addr
	APN                 string
	DNSIPv4             []netip.Addr
	DNSIPv6             []netip.Addr
	PCSCFIPv6           []netip.Addr
	PCSCFIPv4           []netip.Addr
	IPv4LinkMTU         uint16
	APNAMBRUplinkBPS    uint64
	APNAMBRDownlinkBPS  uint64
	APNProfiles         []APNProfile
	OrderedPeerRecovery bool
	RecoveryCounter     uint8
	ProcedureTimeout    time.Duration
	// BearerProcedureTimeout bounds an S5 Create, Update or Delete Bearer;
	// zero selects the default (see bearerProcedureTimeout).
	BearerProcedureTimeout time.Duration
	ReconcileWorkers       int
	// EchoInterval is the GTP-C Echo Request period per SGW; zero selects
	// pathmgmt.DefaultInterval and a negative value disables path management.
	EchoInterval   time.Duration
	SubscriberSalt []byte
	Transport      gtptransport.Config
	OnEvent        func(Event)

	// SuspendNotification answers S5 Suspend and Resume Notification (TS
	// 23.272 clause 6.3). Off, both get cause #68.
	SuspendNotification bool
	// TraceDirectory, when set, accepts subscriber trace (TS 32.422) and
	// writes trace records there. Empty, trace requests are ignored.
	TraceDirectory string
	// FQCSID takes part in partial failure handling with PDN connection sets
	// (TS 23.007 clause 17). Off, connection set requests are declined.
	FQCSID bool
	// BearerResourceCommand answers UE-requested bearer resource changes by
	// local policy for PDN connections without Gx (TS 23.401 clause 5.4.5).
	// Off, the command gets cause #68.
	BearerResourceCommand bool
	// PCSCFRestoration hands UEs a new P-CSCF list when a P-CSCF fails (TS
	// 23.380 clause 5.4): on a Modify Bearer Request with the PCRI flag, or
	// through the policy API. Off by default: PCRI is ignored.
	PCSCFRestoration bool

	// ChangeNotification answers S5 Change Notification and reports the
	// locations it and Modify Bearer carry to a LocationReporter policy peer
	// (TS 23.401 clause 5.9.2). Off, Change Notification gets cause #68.
	ChangeNotification bool

	// PathFailureReleaseAfter is the maximum path failure duration of TS
	// 23.007 clause 20: the PDN connections of an SGW whose S5 path stays
	// down this long are withdrawn as after an SGW restart. Zero (the
	// default) only raises the path alarm. It needs Echo path management.
	PathFailureReleaseAfter time.Duration

	// AllowedEPDG lists the ePDGs whose S2b sessions this PGW serves
	// (untrusted WLAN, TS 23.402 clause 7). Empty, S2b is off.
	AllowedEPDG []netip.Addr
	// AllowedTWAN lists the TWANs whose S2a sessions this PGW serves
	// (trusted WLAN, TS 23.402 clause 16). Empty, S2a is off.
	AllowedTWAN []netip.Addr
	// AccessAuthorizer is the S6b client (TS 29.273 clause 9). Nil, S6b is
	// off. S6bThreeGPPAccess also registers PDN connections on S5.
	AccessAuthorizer  AccessAuthorizer
	S6bThreeGPPAccess bool
}

// APNProfile binds one served APN to its own IPAM pool and UE-facing PCO/QoS
// policy. Pool ownership must never be shared between profiles.
type APNProfile struct {
	InterSGWEndMarkers bool
	GxDedicatedRules   *bool
	APN                string
	Pool               *ipam.Pool
	PrefixPool         *ipam.PrefixPool
	DNSIPv4            []netip.Addr
	DNSIPv6            []netip.Addr
	PCSCFIPv6          []netip.Addr
	PCSCFIPv4          []netip.Addr
	IPv4LinkMTU        uint16
	APNAMBRUplinkBPS   uint64
	APNAMBRDownlinkBPS uint64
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
	CreateRequests       uint64
	CreateAccepted       uint64
	CreateRejected       uint64
	CreateReplacements   uint64
	ModifyRequests       uint64
	ModifyAccepted       uint64
	ModifyRejected       uint64
	DeleteRequests       uint64
	DeleteAccepted       uint64
	DeleteRejected       uint64
	CreateBearerRequests uint64
	CreateBearerAccepted uint64
	CreateBearerRejected uint64
	UpdateBearerRequests uint64
	UpdateBearerAccepted uint64
	UpdateBearerRejected uint64
	DeleteBearerRequests uint64
	DeleteBearerAccepted uint64
	DeleteBearerRejected uint64
	Rejected             uint64
	PeerRestarts         uint64
	RestartMarksPending  uint64
	EchoRequests         uint64
	EchoFailures         uint64
	PathFailures         uint64
	PathsDown            uint64
	PCOIgnored           uint64
	PathReleases         uint64
	PathReleasedPDNs     uint64
	PathReleaseFailures  uint64
	ChangeNotifications  uint64
	LocationReports      uint64
	Suspends             uint64
	Resumes              uint64
	SuspendedPDNs        uint64
	TraceActivations     uint64
	TraceDeactivations   uint64
	ActiveTraces         uint64
	TraceRecords         uint64
	TraceRecordFailures  uint64
	ConnectionSetDeletes uint64
	ConnectionSetPDNs    uint64
	ResourceCommands     uint64
	ResourceRefusals     uint64

	PCSCFUpdates  uint64
	PCSCFReleases uint64
	PCSCFFailures uint64

	// Handovers between E-UTRAN and WLAN (TS 23.402 clauses 8.2 and 8.6),
	// the release of the legs they left, and the dedicated bearers set up
	// again on the new access.
	HandoversToWLAN         uint64
	HandoversTo3GPP         uint64
	HandoverFailures        uint64
	LegReleases             uint64
	LegReleaseFailures      uint64
	LegReleasesPending      uint64
	HandoverBearersRestored uint64
	HandoverBearersLost     uint64

	// S6b (TS 29.273 clause 9): PDN connections registered with, refused
	// by, or not answered by the 3GPP AAA server, and released at its
	// request.
	S6bRegistrations uint64
	S6bRefusals      uint64
	S6bFailures      uint64
	S6bReleases      uint64
}

type counterSet struct {
	createRequests       atomic.Uint64
	createAccepted       atomic.Uint64
	createRejected       atomic.Uint64
	createReplacements   atomic.Uint64
	modifyRequests       atomic.Uint64
	modifyAccepted       atomic.Uint64
	modifyRejected       atomic.Uint64
	deleteRequests       atomic.Uint64
	deleteAccepted       atomic.Uint64
	deleteRejected       atomic.Uint64
	createBearerRequests atomic.Uint64
	createBearerAccepted atomic.Uint64
	createBearerRejected atomic.Uint64
	updateBearerRequests atomic.Uint64
	updateBearerAccepted atomic.Uint64
	updateBearerRejected atomic.Uint64
	deleteBearerRequests atomic.Uint64
	deleteBearerAccepted atomic.Uint64
	deleteBearerRejected atomic.Uint64
	rejected             atomic.Uint64
	peerRestarts         atomic.Uint64
	pcoIgnored           atomic.Uint64
	pathReleases         atomic.Uint64
	pathReleasedPDNs     atomic.Uint64
	pathReleaseFailures  atomic.Uint64
	changeNotifications  atomic.Uint64
	locationReports      atomic.Uint64
	suspends             atomic.Uint64
	resumes              atomic.Uint64
	traceActivations     atomic.Uint64
	traceDeactivations   atomic.Uint64
	connectionSetDeletes atomic.Uint64
	connectionSetPDNs    atomic.Uint64
	resourceCommands     atomic.Uint64
	resourceRefusals     atomic.Uint64

	pcscfUpdates  atomic.Uint64
	pcscfReleases atomic.Uint64
	pcscfFailures atomic.Uint64

	handoversToWLAN         atomic.Uint64
	handoversTo3GPP         atomic.Uint64
	handoverFailures        atomic.Uint64
	legReleases             atomic.Uint64
	legReleaseFailures      atomic.Uint64
	handoverBearersRestored atomic.Uint64
	handoverBearersLost     atomic.Uint64

	s6bRegistrations atomic.Uint64
	s6bRefusals      atomic.Uint64
	s6bFailures      atomic.Uint64
	s6bReleases      atomic.Uint64
}

const (
	defaultReconcileWorkers = 64
	maxReconcileWorkers     = 1024
)

type Gateway struct {
	rateWork   sync.Map // unfinished subscribed rate commands by PDN ID
	config     Config
	store      *session.Store
	profiles   map[string]APNProfile
	up         UserPlane
	byUserIP   map[netip.Addr]*Worker
	nextWorker atomic.Uint64
	s5         *gtptransport.Endpoint
	suspended  suspendedPDNs
	traces     tracing.Sessions[uint64]
	tracer     *tracing.Recorder
	csids      csidTable
	paths      *pathmgmt.Releaser[netip.Addr]
	ids        *idAllocator
	locks      lockSet

	subscriberLocks lockSet
	policyReleases  keyedlock.Set
	// bearerProcedures serialises PGW-initiated bearer procedures per PDN;
	// see stateHold.
	bearerProcedures   keyedlock.Set
	peers              map[netip.Addr]*peerGate
	withdrawals        map[netip.Addr]*sync.Map
	lossReports        sync.Map // PDN ID -> journaled dynamic command awaiting Gx delivery
	commandWithdrawals sync.Map // PDN ID -> confirmed dedicated delete awaiting Sxb or WAL
	counters           counterSet
	closeOnce          sync.Once
	// replayRound lists the sessions a PGW-U reconciliation has not replayed.
	replayRound replay.Round
	// pcscf records what each UE asked of the P-CSCF in its PCO, and
	// pcscfQueue carries PCRI-triggered restorations (PCSCFRestoration).
	pcscf      pcscfTable
	pcscfQueue chan uint64

	// echoes runs Echo path management per access: S5 first, then S2b and
	// S2a when ePDGs or TWANs are configured. All share the S5-C socket.
	echoes []accessEcho
	// legs holds the PDN connections whose access leg left by a handover
	// is not yet released.
	legs legReleases
}

// sessionProber is implemented by the PFCP client: it confirms that the PGW-U
// still holds a session under the UP-SEID the PGW-C recorded.
type sessionProber interface {
	Probe(context.Context, pfcpclient.Session) error
}

var prepareProcedureCode = controlstartup.Procedures(
	(*Gateway).handleS5,
	(*Gateway).createSession,
	(*Gateway).parseCreateRequest,
	(*Gateway).deleteSession,
)

func New(config Config, store *session.Store, pool *ipam.Pool, userPlane UserPlane) (*Gateway, error) {
	prepareProcedureCode()
	if store == nil || userPlane == nil {
		return nil, errors.New("pgwc: session store and PGW-U client are required")
	}
	if !gtpv2.ControlBindFamily(config.S5Listen.Addr(), config.S5Advertise) || !pfcp.EndpointAddress(config.PGWUUserIP) {
		return nil, errors.New("pgwc: matching S5-C socket addresses and assigned PGW-U address are required")
	}
	if len(config.AllowedSGW) == 0 {
		return nil, errors.New("pgwc: at least one allowed SGW-C address is required")
	}
	for index, address := range config.AllowedSGW {
		if !pfcp.SameEndpointFamily(config.S5Advertise, address) {
			return nil, fmt.Errorf("pgwc: allowed SGW-C address %d is outside the bound S5 socket family", index)
		}
		config.AllowedSGW[index] = address.Unmap()
	}
	if err := validateAccessPeers(&config); err != nil {
		return nil, err
	}
	if config.ProcedureTimeout <= 0 {
		return nil, errors.New("pgwc: procedure timeout must be positive")
	}
	if config.PathFailureReleaseAfter < 0 || config.PathFailureReleaseAfter > 0 && config.EchoInterval < 0 {
		return nil, errors.New("pgwc: path failure release needs a positive duration and Echo path management")
	}
	if config.ReconcileWorkers < 0 || config.ReconcileWorkers > maxReconcileWorkers {
		return nil, fmt.Errorf("pgwc: reconciliation workers must be between 1 and %d when set", maxReconcileWorkers)
	}
	if config.ReconcileWorkers == 0 {
		config.ReconcileWorkers = defaultReconcileWorkers
	}
	profiles, err := normalizeAPNProfiles(&config, pool)
	if err != nil {
		return nil, err
	}
	// Reject unusable PCO values now: at run time a PCO build error is treated
	// as a malformed UE container and skipped (see parseCreateRequest).
	for apn, profile := range profiles {
		policy := gtpv2.PCOResponseProfile{
			DNSIPv4: profile.DNSIPv4, PCSCFIPv4: profile.PCSCFIPv4, IPv4LinkMTU: profile.IPv4LinkMTU,
			DNSIPv6: profile.DNSIPv6, PCSCFIPv6: profile.PCSCFIPv6,
		}
		if _, err := gtpv2.BuildPCOResponse(gtpv2.PCO{}, policy); err != nil {
			return nil, fmt.Errorf("pgwc: APN %q PCO values: %w", apn, err)
		}
	}
	config.S5Advertise = config.S5Advertise.Unmap()
	config.PGWUUserIP = config.PGWUUserIP.Unmap()
	if config.PGWUQCI1UserIP.IsValid() {
		if !pfcp.SameEndpointFamily(config.PGWUUserIP, config.PGWUQCI1UserIP) {
			return nil, errors.New("pgwc: QCI 1 PGW-U address must match its S5-U socket family")
		}
		config.PGWUQCI1UserIP = config.PGWUQCI1UserIP.Unmap()
		if config.PGWUQCI1UserIP == config.PGWUUserIP {
			return nil, errors.New("pgwc: QCI 1 PGW-U address must differ from the default address")
		}
	} else {
		config.PGWUQCI1UserIP = config.PGWUUserIP
	}
	gateway := &Gateway{
		config: config, store: store, profiles: profiles, up: userPlane,
		ids: newIDAllocator(),
	}
	if len(config.Workers) > 0 {
		if len(profiles) != 1 {
			return nil, errors.New("pgwc: worker pool requires exactly one APN profile")
		}
		gateway.byUserIP = make(map[netip.Addr]*Worker, len(config.Workers))
		for i := range config.Workers {
			worker := &config.Workers[i]
			profile := config.APNProfiles[0]
			if (worker.Pool == nil) != (profile.Pool == nil) || (worker.PrefixPool == nil) != (profile.PrefixPool == nil) {
				return nil, errors.New("pgwc: worker address families disagree with the APN profile")
			}
			if !pfcp.SameEndpointFamily(config.PGWUUserIP, worker.UserIP) || (worker.Pool == nil && worker.PrefixPool == nil) || worker.Plane == nil || worker.Admit == nil || gateway.byUserIP[worker.UserIP] != nil {
				return nil, errors.New("pgwc: invalid or duplicate user-plane worker")
			}
			for _, assigned := range gateway.byUserIP {
				if assigned.Pool != nil && worker.Pool != nil && assigned.Pool.Prefix().Overlaps(worker.Pool.Prefix()) || assigned.PrefixPool != nil && worker.PrefixPool != nil && assigned.PrefixPool.Prefix().Overlaps(worker.PrefixPool.Prefix()) {
					return nil, errors.New("pgwc: overlapping worker pools")
				}
			}
			gateway.byUserIP[worker.UserIP] = worker
		}
	}
	for _, recovered := range store.Snapshot() {
		if recovered.RateCommand != nil {
			if !config.HSSSubscribedAPNAMBR || !gateway.allowedSGW(recovered.RateCommand.Peer.Addr()) || (config.PolicyPeer != nil) != (recovered.GxSessionID != "") {
				return nil, errors.New("pgwc: unresolved subscribed rate command requires its original policy profile and SGW peer")
			}
			gateway.rateWork.Store(recovered.ID, recovered.RateCommand.CreatedAt)
		}
		if command := recovered.BearerCommand; command != nil {
			dynamic := config.PolicyPeer != nil
			if !config.MMEDedicatedBearerDelete || !gateway.allowedSGW(recovered.SGWControl.IP) || command.Dynamic != dynamic || dynamic && !config.ReportBearerLoss {
				return nil, errors.New("pgwc: unresolved dedicated delete command requires its original policy profile and SGW peer")
			}
		}
		if recovered.Switch != nil && (!gateway.profiles[recovered.APN].InterSGWEndMarkers || !gateway.allowedSGW(recovered.Switch.Control.IP) || !gateway.allowedSGW(recovered.SGWControl.IP)) {
			return nil, errors.New("pgwc: unresolved SGW relocation requires the enabled marker profile and both SGW peers")
		}
		if c := recovered.BearerCommand; c != nil && c.Dynamic && !c.Confirmed {
			gateway.lossReports.Store(recovered.ID, *c)
		}
		if cmd := recovered.BearerCommand; cmd != nil && cmd.Confirmed {
			gateway.commandWithdrawals.Store(recovered.ID, commandWithdrawal{Original: *cmd})
		}
		profile, served := gateway.profiles[strings.ToLower(strings.TrimSpace(recovered.APN))]
		if !served || gateway.ownerPool(profile, recovered) == nil || len(gateway.byUserIP) == 0 && recovered.PGWUser.IP != gateway.config.PGWUUserIP {
			return nil, fmt.Errorf("pgwc: recovered session %d has an incompatible APN, UE address or PGW-U owner", recovered.ID)
		}
		// Release WLAN PDN connections before removing their ePDG or TWAN
		// from the configuration (see deploy/release/non3gpp-access.txt).
		if access, ok := gateway.accessOf(recovered.SGWControl.IP); recovered.Access.NonThreeGPP() && (!ok || access != recovered.Access) {
			return nil, fmt.Errorf("pgwc: recovered %s session %d needs its access peer in the configuration", recovered.Access, recovered.ID)
		}
		if !gateway.ids.reserveTEID(recovered.PGWControl.TEID) || !gateway.ids.reserveTEID(recovered.PGWUser.TEID) {
			return nil, fmt.Errorf("pgwc: duplicate recovered local TEID in session %d", recovered.ID)
		}
		for _, bearer := range recovered.DedicatedBearers {
			if expected, err := gateway.dedicatedUserIP(recovered.PGWUser.IP, bearer.QCI); err != nil || bearer.PGWUser.IP.Unmap() != expected {
				return nil, fmt.Errorf("pgwc: recovered session %d has an incompatible dedicated-bearer user-plane address", recovered.ID)
			}
			if !gateway.ids.reserveTEID(bearer.PGWUser.TEID) {
				return nil, fmt.Errorf("pgwc: duplicate recovered dedicated-bearer TEID in session %d", recovered.ID)
			}
		}
		if !gateway.ids.reserveSEID(recovered.PFCPControlSEID) {
			return nil, fmt.Errorf("pgwc: duplicate recovered PFCP control SEID %d", recovered.PFCPControlSEID)
		}
		if recovered.PreviousAccess != nil {
			gateway.legs.add(recovered.ID)
		}
	}
	if err := gateway.initPeerRecovery(); err != nil {
		return nil, err
	}
	s5Transport := config.Transport
	s5Transport.RequestGeneration = gateway.requestGeneration
	s5Transport.ActiveModifyTriggerReplayOnly = config.HSSSubscribedAPNAMBR
	s5Transport.DiagnosticPeers = config.AllowedSGW
	s5Transport.DiagnosticTEID = gateway.sgwReplyTEID
	endpoint, err := gtptransport.Listen(config.S5Listen, gateway.handleS5, s5Transport)
	if err != nil {
		return nil, err
	}
	gateway.s5 = endpoint
	if config.TraceDirectory != "" {
		if gateway.tracer, err = tracing.NewRecorder(config.TraceDirectory, "pgw"); err != nil {
			_ = endpoint.Close()
			return nil, err
		}
	}
	gateway.paths = pathmgmt.NewReleaser(config.PathFailureReleaseAfter, gateway.releaseFailedPath)
	if config.PCSCFRestoration {
		gateway.pcscfQueue = make(chan uint64, 4096)
	}
	gateway.echoes = []accessEcho{{session.AccessS5, gateway.newPathProber(session.AccessS5)}}
	if len(config.AllowedEPDG) > 0 {
		gateway.echoes = append(gateway.echoes, accessEcho{session.AccessS2b, gateway.newPathProber(session.AccessS2b)})
	}
	if len(config.AllowedTWAN) > 0 {
		gateway.echoes = append(gateway.echoes, accessEcho{session.AccessS2a, gateway.newPathProber(session.AccessS2a)})
	}
	return gateway, nil
}

type accessEcho struct {
	access session.Access
	prober *pathmgmt.Prober
}

// PathStates returns the latest completed Echo observations of every access.
func (g *Gateway) PathStates() []pathmgmt.PathState {
	var states []pathmgmt.PathState
	for _, echo := range g.echoes {
		states = append(states, echo.prober.Paths(echo.access.String())...)
	}
	return states
}

func (g *Gateway) echoCounters() pathmgmt.Counters {
	var total pathmgmt.Counters
	for _, echo := range g.echoes {
		c := echo.prober.Counters()
		total.EchoRequests += c.EchoRequests
		total.EchoFailures += c.EchoFailures
		total.PathFailures += c.PathFailures
		total.PathsDown += c.PathsDown
	}
	return total
}

// newPathProber sends periodic Echo Requests to every allowed peer of one
// access: SGWs on S5, ePDGs on S2b (TS 29.274 clause 7.1, TS 23.007 clause
// 20). Echo Responses feed the Recovery IE restart detection, so a restarted
// peer is noticed within one interval even when it sends this PGW nothing.
func (g *Gateway) newPathProber(access session.Access) *pathmgmt.Prober {
	name := access.String()
	return pathmgmt.New(pathmgmt.Config{
		Transport: g.s5, Interval: g.config.EchoInterval, Recovery: g.config.RecoveryCounter,
		// Only peers that currently own sessions, so an idle allowlisted
		// peer does not raise path alarms.
		Peers: func() []netip.AddrPort {
			seen := make(map[netip.Addr]struct{})
			peers := make([]netip.AddrPort, 0, len(g.config.AllowedSGW))
			for _, current := range g.store.Snapshot() {
				peer := current.SGWControl.IP.Unmap()
				if _, duplicate := seen[peer]; duplicate || !peer.IsValid() {
					continue
				}
				if served, ok := g.accessOf(peer); !ok || served != access {
					continue
				}
				seen[peer] = struct{}{}
				peers = append(peers, netip.AddrPortFrom(peer, 2123))
			}
			return peers
		},
		OnResponse: g.observeRecovery,
		OnPathChange: func(peer netip.AddrPort, up bool) {
			g.paths.Changed(peer.Addr().Unmap(), up)
			if up {
				g.emit(Event{Severity: "info", Procedure: "path", Peer: peer, Message: name + " path restored"})
				return
			}
			g.emit(Event{Severity: "warning", Procedure: "path", Peer: peer, Message: name + " path failure: Echo Request unanswered after retransmissions"})
		},
	})
}

func normalizeAPNProfiles(config *Config, legacyPool *ipam.Pool) (map[string]APNProfile, error) {
	profiles := append([]APNProfile(nil), config.APNProfiles...)
	if len(profiles) == 0 {
		if legacyPool == nil {
			return nil, errors.New("pgwc: a legacy address pool or APN profiles are required")
		}
		profiles = []APNProfile{{
			InterSGWEndMarkers: config.InterSGWEndMarkers, APN: config.APN, Pool: legacyPool, DNSIPv4: config.DNSIPv4, PCSCFIPv4: config.PCSCFIPv4,
			IPv4LinkMTU: config.IPv4LinkMTU, APNAMBRUplinkBPS: config.APNAMBRUplinkBPS,
			APNAMBRDownlinkBPS: config.APNAMBRDownlinkBPS,
		}}
	} else if legacyPool != nil {
		return nil, errors.New("pgwc: APN profiles cannot be combined with a legacy address pool")
	}
	out := make(map[string]APNProfile, len(profiles))
	prefixes := make([]netip.Prefix, 0, len(profiles))
	for index := range profiles {
		profile := profiles[index]
		profile.APN = strings.ToLower(strings.TrimSpace(profile.APN))
		if profile.APN == "" || len(profile.APN) > 100 || strings.ContainsAny(profile.APN, " \t\r\n") {
			return nil, fmt.Errorf("pgwc: APN profile %d has an invalid APN", index)
		}
		if profile.Pool == nil && profile.PrefixPool == nil {
			return nil, fmt.Errorf("pgwc: APN profile %q has no address pool", profile.APN)
		}
		if _, exists := out[profile.APN]; exists {
			return nil, fmt.Errorf("pgwc: duplicate APN profile %q", profile.APN)
		}
		for existing := range out {
			if matchesAPN(profile.APN, existing) || matchesAPN(existing, profile.APN) {
				return nil, fmt.Errorf("pgwc: ambiguous APN profiles %q and %q", profile.APN, existing)
			}
		}
		var assigned []netip.Prefix
		if profile.Pool != nil {
			assigned = append(assigned, profile.Pool.Prefix())
		}
		if profile.PrefixPool != nil {
			assigned = append(assigned, profile.PrefixPool.Prefix())
		}
		for _, prefix := range assigned {
			for _, other := range prefixes {
				if prefix.Overlaps(other) {
					return nil, fmt.Errorf("pgwc: APN profile %q has an overlapping address pool", profile.APN)
				}
			}
			prefixes = append(prefixes, prefix)
		}
		if len(profile.DNSIPv6) > 2 || len(profile.PCSCFIPv6) > gtpv2.MaxPCSCFAddresses {
			return nil, fmt.Errorf("pgwc: APN %q has too many IPv6 PCO servers", profile.APN)
		}
		for _, addresses := range [][]netip.Addr{profile.DNSIPv6, profile.PCSCFIPv6} {
			for _, addr := range addresses {
				if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
					return nil, fmt.Errorf("pgwc: APN %q has an invalid IPv6 PCO server", profile.APN)
				}
			}
		}
		var err error
		profile.DNSIPv4, err = normalizeProfileIPv4(profile.DNSIPv4, "DNS server", true)
		if err != nil {
			return nil, fmt.Errorf("pgwc: APN profile %q: %w", profile.APN, err)
		}
		profile.PCSCFIPv4, err = normalizeProfileIPv4(profile.PCSCFIPv4, "P-CSCF", false)
		if err != nil {
			return nil, fmt.Errorf("pgwc: APN profile %q: %w", profile.APN, err)
		}
		if profile.IPv4LinkMTU != 0 && (profile.IPv4LinkMTU < 1280 || profile.IPv4LinkMTU > 1500) {
			return nil, fmt.Errorf("pgwc: APN profile %q IPv4 link MTU must be between 1280 and 1500 bytes", profile.APN)
		}
		if profile.APNAMBRUplinkBPS != 0 || profile.APNAMBRDownlinkBPS != 0 {
			if _, err := gtpv2.NewAMBRIE(0, profile.APNAMBRUplinkBPS, profile.APNAMBRDownlinkBPS); err != nil {
				return nil, fmt.Errorf("pgwc: APN profile %q has invalid APN-AMBR: %w", profile.APN, err)
			}
		}
		profiles[index] = profile
		out[profile.APN] = profile
	}
	config.APNProfiles = profiles
	return out, nil
}

func normalizeProfileIPv4(addresses []netip.Addr, purpose string, requireTwo bool) ([]netip.Addr, error) {
	// The strict runtime configuration requires two DNS servers. The gateway
	// layer also supports direct embedders and tests which intentionally omit
	// UE-facing PCO policy, so an empty list remains valid here.
	if requireTwo && len(addresses) != 0 && len(addresses) != 2 {
		return nil, fmt.Errorf("exactly two IPv4 %ss are required", purpose)
	}
	if !requireTwo && len(addresses) > gtpv2.MaxPCSCFAddresses {
		return nil, fmt.Errorf("at most %d IPv4 %s addresses are supported", gtpv2.MaxPCSCFAddresses, purpose)
	}
	out := make([]netip.Addr, len(addresses))
	for index, address := range addresses {
		if !address.Is4() || address.IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("%s %d is not usable IPv4", purpose, index)
		}
		out[index] = address.Unmap()
	}
	return out, nil
}

func (g *Gateway) profileForRequestedAPN(requested string) (APNProfile, bool) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	if profile, ok := g.profiles[requested]; ok {
		return profile, true
	}
	for configured, profile := range g.profiles {
		if matchesAPN(requested, configured) {
			return profile, true
		}
	}
	return APNProfile{}, false
}

// GxDedicatedRulesAllowed controls admission of new named PCC rules on a
// serving APN. Only the profile flag decides: an unset flag allows none. The
// configuration loader resolves the flag (config.PGWCAPNProfile.GxDedicatedRulesEnabled).
func (g *Gateway) GxDedicatedRulesAllowed(apn string) bool {
	profile, ok := g.profiles[apn]
	return ok && profile.GxDedicatedRules != nil && *profile.GxDedicatedRules
}

func (g *Gateway) Serve(ctx context.Context) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	g.paths.Start(child)
	for _, echo := range g.echoes {
		go echo.prober.Run(child)
	}
	var jobs sync.WaitGroup
	if g.config.HSSSubscribedAPNAMBR {
		jobs.Go(func() { g.runSubscribedRates(child) })
	}
	if g.config.MMEDedicatedBearerDelete {
		jobs.Go(func() { g.runCommandWithdrawals(child) })
		if g.config.ReportBearerLoss {
			jobs.Go(func() { g.runBearerLossReports(child) })
		}
	}
	if g.pcscfQueue != nil {
		for range 4 {
			jobs.Go(func() { g.runPCSCFRestorations(child) })
		}
	}
	jobs.Go(func() { g.runLegReleases(child) })
	for worker, queue := range g.withdrawals {
		jobs.Add(1)
		go func() { defer jobs.Done(); g.runWithdrawals(child, worker, queue) }()
	}
	defer func() { cancel(); jobs.Wait() }()
	return g.s5.Serve(child)
}

func (g *Gateway) Close() error {
	var result error
	g.closeOnce.Do(func() { result = errors.Join(g.s5.Close(), g.tracer.Close()) })
	return result
}

func (g *Gateway) S5Addr() netip.AddrPort                   { return g.s5.LocalAddr() }
func (g *Gateway) Sessions() []session.Session              { return g.store.Snapshot() }
func (g *Gateway) TransportCounters() gtptransport.Counters { return g.s5.Counters() }

func (g *Gateway) Counters() Counters {
	echo := g.echoCounters()
	traceRecords, traceFailures := g.tracer.Counters()
	return Counters{
		CreateRequests: g.counters.createRequests.Load(), CreateAccepted: g.counters.createAccepted.Load(), CreateRejected: g.counters.createRejected.Load(), CreateReplacements: g.counters.createReplacements.Load(),
		ModifyRequests: g.counters.modifyRequests.Load(), ModifyAccepted: g.counters.modifyAccepted.Load(), ModifyRejected: g.counters.modifyRejected.Load(),
		DeleteRequests: g.counters.deleteRequests.Load(), DeleteAccepted: g.counters.deleteAccepted.Load(), DeleteRejected: g.counters.deleteRejected.Load(),
		CreateBearerRequests: g.counters.createBearerRequests.Load(), CreateBearerAccepted: g.counters.createBearerAccepted.Load(), CreateBearerRejected: g.counters.createBearerRejected.Load(),
		UpdateBearerRequests: g.counters.updateBearerRequests.Load(), UpdateBearerAccepted: g.counters.updateBearerAccepted.Load(), UpdateBearerRejected: g.counters.updateBearerRejected.Load(),
		DeleteBearerRequests: g.counters.deleteBearerRequests.Load(), DeleteBearerAccepted: g.counters.deleteBearerAccepted.Load(), DeleteBearerRejected: g.counters.deleteBearerRejected.Load(),
		Rejected: g.counters.rejected.Load(), PeerRestarts: g.counters.peerRestarts.Load(), RestartMarksPending: g.unfinishedRestartPeers(),
		EchoRequests: echo.EchoRequests, EchoFailures: echo.EchoFailures, PathFailures: echo.PathFailures, PathsDown: echo.PathsDown,
		PCOIgnored:   g.counters.pcoIgnored.Load(),
		PathReleases: g.counters.pathReleases.Load(), PathReleasedPDNs: g.counters.pathReleasedPDNs.Load(), PathReleaseFailures: g.counters.pathReleaseFailures.Load(),
		ChangeNotifications: g.counters.changeNotifications.Load(), LocationReports: g.counters.locationReports.Load(),
		Suspends: g.counters.suspends.Load(), Resumes: g.counters.resumes.Load(), SuspendedPDNs: g.suspended.count(),
		TraceActivations: g.counters.traceActivations.Load(), TraceDeactivations: g.counters.traceDeactivations.Load(), ActiveTraces: g.traces.Count(),
		TraceRecords: traceRecords, TraceRecordFailures: traceFailures,
		ConnectionSetDeletes: g.counters.connectionSetDeletes.Load(), ConnectionSetPDNs: g.counters.connectionSetPDNs.Load(),
		ResourceCommands: g.counters.resourceCommands.Load(), ResourceRefusals: g.counters.resourceRefusals.Load(),
		PCSCFUpdates: g.counters.pcscfUpdates.Load(), PCSCFReleases: g.counters.pcscfReleases.Load(), PCSCFFailures: g.counters.pcscfFailures.Load(),
		HandoversToWLAN: g.counters.handoversToWLAN.Load(), HandoversTo3GPP: g.counters.handoversTo3GPP.Load(), HandoverFailures: g.counters.handoverFailures.Load(),
		LegReleases: g.counters.legReleases.Load(), LegReleaseFailures: g.counters.legReleaseFailures.Load(), LegReleasesPending: g.legs.count(),
		HandoverBearersRestored: g.counters.handoverBearersRestored.Load(), HandoverBearersLost: g.counters.handoverBearersLost.Load(),
		S6bRegistrations: g.counters.s6bRegistrations.Load(), S6bRefusals: g.counters.s6bRefusals.Load(), S6bFailures: g.counters.s6bFailures.Load(), S6bReleases: g.counters.s6bReleases.Load(),
	}
}

func (g *Gateway) handleS5(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	switch request.Header.MessageType {
	case gtpv2.MessageTraceSessionActivation, gtpv2.MessageTraceSessionDeactivation:
		if g.allowedSGW(peer.Addr().Unmap()) {
			g.traceSession(netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port()), request)
		}
		return nil, nil
	}
	response, err := g.serveS5(ctx, peer, request)
	g.traceS5(request, response)
	return response, err
}

func (g *Gateway) serveS5(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	access, allowed := g.accessOf(peer.Addr())
	if !allowed {
		g.counters.rejected.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "s5", Peer: peer, Message: "request from non-allowlisted SGW-C, ePDG or TWAN dropped"})
		return nil, nil
	}
	if access.NonThreeGPP() && !nonThreeGPPRequest(request.Header.MessageType) {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request), nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageDeletePDNConnectionSetRequest, gtpv2.MessageUpdatePDNConnectionSetRequest:
		return g.connectionSet(peer, request), nil
	}
	// TS 23.007: check the SGW-C's restart counter in every request that
	// carries one, before acting on it. The first Create Session after an
	// SGW-C restart then purges the lost PDNs before the new one is built;
	// checking only Echo let the next Echo purge the new PDN as well.
	generation, dispatched := gtptransport.DispatchGeneration(ctx)
	if dispatched && generation != g.requestGeneration(peer, request) {
		return nil, nil
	}
	release, err := g.acceptPeer(peer, request)
	if err != nil {
		return nil, err
	}
	defer release()
	if dispatched && generation != g.requestGeneration(peer, request) {
		return nil, nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageEchoRequest:
		return g.echoResponse(), nil
	case gtpv2.MessageModifyBearerCommand:
		if g.config.HSSSubscribedAPNAMBR {
			return g.subscribedRateCommand(ctx, peer, request), nil
		}
		return g.unsupportedResponse(request), nil
	case gtpv2.MessageBearerResourceCommand:
		return g.bearerResourceCommand(ctx, peer, request), nil
	case gtpv2.MessageDeleteBearerCommand:
		if g.config.MMEDedicatedBearerDelete {
			return g.deleteBearerCommand(ctx, peer, request), nil
		}
		g.counters.rejected.Add(1)
		return gtptransport.UnsupportedResponse(request, g.sgwReplyTEID(peer, request.Header.TEID)), nil
	case gtpv2.MessageCreateSessionRequest:
		g.counters.createRequests.Add(1)
		return g.createSession(ctx, peer, request), nil
	case gtpv2.MessageModifyBearerRequest:
		g.counters.modifyRequests.Add(1)
		return g.modifyBearer(ctx, peer, request), nil
	case gtpv2.MessageDeleteSessionRequest:
		g.counters.deleteRequests.Add(1)
		return g.deleteSession(ctx, peer, request), nil
	case gtpv2.MessageChangeNotificationRequest:
		return g.changeNotification(peer, request), nil
	case gtpv2.MessageSuspendNotification, gtpv2.MessageResumeNotification:
		return g.suspendNotification(peer, request), nil
	default:
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request), nil
	}
}

func (g *Gateway) echoResponse() *gtpv2.Message {
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
	}
}

func (g *Gateway) unsupportedResponse(request gtpv2.Message) *gtpv2.Message {
	teid := uint32(0)
	if current, found := g.store.FindByControlTEID(request.Header.TEID); found {
		teid = current.SGWControl.TEID
	}
	return gtptransport.UnsupportedResponse(request, teid)
}

func (g *Gateway) sgwReplyTEID(peer netip.AddrPort, teid uint32) uint32 {
	if current, found := g.store.FindByControlTEID(teid); found && current.SGWControl.IP.Unmap() == peer.Addr() {
		return current.SGWControl.TEID
	}
	return 0
}

func (g *Gateway) allowedSGW(peer netip.Addr) bool {
	for _, allowed := range g.config.AllowedSGW {
		if peer == allowed {
			return true
		}
	}
	return false
}

func (g *Gateway) operationContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, g.config.ProcedureTimeout)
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

// ReconcileAll replays authoritative PGW-C state after a confirmed PGW-U
// restart. Existing GTP-C and UE addressing remain stable; only UP-SEIDs are
// replaced.
func (g *Gateway) ReconcileAll(ctx context.Context) (int, error) {
	return g.ReconcileWorker(ctx, netip.Addr{})
}

// ReconcileWorker replays only the durable sessions owned by a restarted user plane.
func (g *Gateway) ReconcileWorker(ctx context.Context, userIP netip.Addr) (int, error) {
	sessions := g.store.Snapshot()
	if userIP.IsValid() {
		filtered := sessions[:0]
		for _, s := range sessions {
			if s.PGWUser.IP == userIP {
				filtered = append(filtered, s)
			}
		}
		sessions = filtered
	}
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
		result = fmt.Errorf("%d of %d PGW-U session replays failed: %w", failureCount, len(sessions), errors.Join(failureSamples...))
	}
	if reconciledCount > 0 {
		g.emit(Event{Severity: "info", Procedure: "reconciliation", Message: fmt.Sprintf("replayed %d PGW-U sessions", reconciledCount)})
	}
	return reconciledCount, result
}

// BeginReconciliation starts a replay round over every current session. The
// single-PGW-U heartbeat loop calls it each time the association has been set
// up again. ReplayPending then replays the round until the PGW-U holds every
// session, and only then may the PGW-C send the Association Update.
func (g *Gateway) BeginReconciliation() {
	sessions := g.store.Snapshot()
	ids := make([]uint64, 0, len(sessions))
	for _, current := range sessions {
		ids = append(ids, current.ID)
	}
	g.replayRound.Begin(ids)
}

// ReplayPending replays, as complete PFCP Session Establishments, the sessions
// of the current round that the PGW-U does not hold yet. A session leaves the
// round once the PGW-U accepted its replay, or rejected it as a duplicate
// while still holding it under the recorded UP-SEID, or once it was deleted.
// Sessions the PGW-U reported absent before the Association Update are
// replayed after it.
func (g *Gateway) ReplayPending(ctx context.Context) (replay.Progress, error) {
	progress, err := g.replayRound.Run(ctx, g.config.ReconcileWorkers, g.replaySession)
	if replayed := progress.Replayed + progress.Present; replayed > 0 {
		g.emit(Event{Severity: "info", Procedure: "reconciliation", Message: fmt.Sprintf("replayed %d PGW-U sessions (%d already present), %d still pending", replayed, progress.Present, progress.Pending)})
	}
	if err != nil {
		return progress, fmt.Errorf("PGW-U replay: %w", err)
	}
	return progress, nil
}

// ReconciliationCompleted records that the PGW-U accepted the Association
// Update of the current round.
func (g *Gateway) ReconciliationCompleted() { g.replayRound.Complete() }

// ReconciliationStatus reports the current replay round.
func (g *Gateway) ReconciliationStatus() replay.Status { return g.replayRound.Status() }

func (g *Gateway) replaySession(ctx context.Context, id uint64, completed bool) (replay.Outcome, error) {
	unlock := g.locks.lock(id)
	latest, ok := g.store.Find(id)
	if !ok {
		unlock()
		return replay.Gone, nil
	}
	if latest.State == session.StateDeleting {
		unlock()
		if err := g.withdrawMarked(ctx, id, latest.PGWUser.IP, true); err != nil {
			var missing *targetRestoreError
			if errors.As(err, &missing) {
				return replay.Classify(missing.error, completed, nil), err
			}
			return replay.Failed, err
		}
		return replay.Gone, nil
	}
	if _, ok := g.pendingAPNRate(latest.GxSessionID); ok {
		unlock()
		g.prepareRateReplay(ctx, latest)
		unlock = g.locks.lock(id)
		latest, ok = g.store.Find(id)
		if !ok {
			unlock()
			return replay.Gone, nil
		}
	}
	if latest.State == session.StateDeleting {
		unlock()
		if err := g.withdrawMarked(ctx, id, latest.PGWUser.IP, true); err != nil {
			var missing *targetRestoreError
			if errors.As(err, &missing) {
				return replay.Classify(missing.error, completed, nil), err
			}
			return replay.Failed, err
		}
		return replay.Gone, nil
	}
	if latest.Switch != nil {
		unlock()
		return g.replaySwitch(ctx, id, completed)
	}
	if g.releasingPolicy(latest) || withdrawingSubscribedRate(latest) {
		unlock()
		if err := g.removePolicyPlane(ctx, latest); err != nil {
			return replay.Failed, err
		}
		return replay.Gone, nil
	}
	defer unlock()
	done, err := g.reconcileLocked(ctx, latest)
	if err == nil {
		if !done {
			return replay.Gone, nil
		}
		return replay.Replayed, nil
	}
	// A release may have been accepted during a failed ordinary replay.
	if g.releasingPolicy(latest) || withdrawingSubscribedRate(latest) {
		return replay.Failed, err
	}
	if latest.BearerCommand != nil && (latest.BearerCommand.Confirmed || latest.BearerCommand.Dynamic) {
		return replay.Classify(err, completed, nil), err
	}
	if _, ok := g.pendingAPNRate(latest.GxSessionID); ok {
		return replay.Classify(err, completed, nil), err
	}
	return replay.Classify(err, completed, func() error {
		prober, ok := g.plane(latest).(sessionProber)
		if !ok {
			return errors.New("PGW-U client cannot probe sessions")
		}
		opCtx, cancel := g.operationContext(ctx)
		defer cancel()
		return prober.Probe(opCtx, userPlaneSession(latest))
	}), err
}

func (g *Gateway) reconcileSession(ctx context.Context, current session.Session) (bool, error) {
	g.prepareRateReplay(ctx, current)
	unlock := g.locks.lock(current.ID)
	latest, ok := g.store.Find(current.ID)
	if !ok {
		unlock()
		return false, nil
	}
	if latest.State == session.StateDeleting {
		unlock()
		return false, g.withdrawMarked(ctx, latest.ID, latest.PGWUser.IP, true)
	}
	if latest.Switch != nil {
		unlock()
		outcome, err := g.replaySwitch(ctx, latest.ID, false)
		return outcome == replay.Replayed || outcome == replay.Present, err
	}
	if g.releasingPolicy(latest) || withdrawingSubscribedRate(latest) {
		unlock()
		return false, g.removePolicyPlane(ctx, latest)
	}
	defer unlock()
	return g.reconcileLocked(ctx, latest)
}

// reconcileLocked replays latest; the caller holds its session lock.
func (g *Gateway) reconcileLocked(ctx context.Context, latest session.Session) (bool, error) {
	if rate, ok := g.pendingAPNRate(latest.GxSessionID); ok {
		latest.APNAMBRUplinkBPS = rate.Uplink
		latest.APNAMBRDownlinkBPS = rate.Downlink
	}
	if c := latest.RateCommand; c != nil && c.Phase == session.RateEnforce {
		// The access confirmed the grant. A missing worker must be rebuilt
		// with the confirmed absolute rate, never briefly with the old limit.
		latest.APNAMBRUplinkBPS, latest.APNAMBRDownlinkBPS = c.GrantedUL, c.GrantedDL
	}
	plan, err := userPlaneEstablishment(latest)
	if err != nil {
		return false, fmt.Errorf("session %d durable bearer state: %w", latest.ID, err)
	}
	if g.chargingRebuild(&plan, latest) {
		// The PGW-U keeps a charged session closed after its own restart and
		// refuses an in-place replay: its spend since the last report is
		// gone (TS 29.244 clause 5.2.2.2). Replace it with closed quotas,
		// collecting any final usage, then re-authorise with the OCS.
		if err := g.removePolicyPlane(ctx, latest); err != nil {
			return false, fmt.Errorf("session %d charged replay: %w", latest.ID, err)
		}
	}
	opCtx, cancel := g.operationContext(ctx)
	userSession, err := g.plane(latest).Establish(opCtx, plan)
	cancel()
	if err != nil {
		return false, fmt.Errorf("session %d replay: %w", latest.ID, err)
	}
	if plan.QuotaURR != 0 {
		g.config.Credit.Reauthorise(latest.PFCPControlSEID)
	}
	reconciled, err := g.store.ReconcilePFCPUserSEID(latest.ID, latest.Revision, userSession.UPSEID)
	if err != nil {
		// Do not delete a stable in-place reconciliation after a concurrent CP
		// revision change; only a newly allocated UP-SEID belongs to this attempt.
		if userSession.UPSEID != latest.PFCPUserSEID {
			opCtx, cancel = g.operationContext(ctx)
			_ = g.plane(latest).Delete(opCtx, userSession)
			cancel()
		}
		return false, fmt.Errorf("session %d commit: %w", latest.ID, err)
	}
	if command := reconciled.BearerCommand; command != nil && command.Confirmed {
		if err := g.finishConfirmedCommand(reconciled); err != nil {
			return false, err
		}
	}
	return true, nil
}

// All committed PDN withdrawals converge here after the store records deletion.
func (g *Gateway) releaseResources(current session.Session) {
	g.suspended.set(current.ID, false)
	if job, ok := g.traces.Stop(current.ID, nil); ok {
		g.tracer.End(job.Reference)
	}
	g.csids.forget(current.ID)
	g.rateWork.Delete(current.ID)
	g.commandWithdrawals.Delete(current.ID)
	g.lossReports.Delete(current.ID)
	if current.GxSessionID != "" && g.config.PolicyPeer != nil {
		g.config.PolicyPeer.Release(current.GxSessionID)
	}
	if g.config.Credit != nil {
		// The PGW-U deletion delivered the final usage first (CCR-T).
		g.config.Credit.Released(current.PFCPControlSEID)
	}
	for _, observer := range g.config.ChargingObservers {
		observer.PDNEnded(current.PFCPControlSEID)
	}
	if current.AAASessionID != "" && g.config.AccessAuthorizer != nil {
		g.config.AccessAuthorizer.Terminate(current.AAASessionID, AccessLogout)
	}
	if profile, ok := g.profiles[strings.ToLower(strings.TrimSpace(current.APN))]; ok {
		if pool := g.ownerPool(profile, current); pool != nil {
			pool.release(pdnLease{Owner: leaseOwner(current.SubscriberKey, current.APN), Addr: current.UEIPv4, Prefix: current.UEIPv6Prefix})
		}
	}
	teids := []uint32{current.PGWControl.TEID, current.PGWUser.TEID}
	for _, bearer := range current.DedicatedBearers {
		teids = append(teids, bearer.PGWUser.TEID)
	}
	g.ids.release(teids, current.PFCPControlSEID)
}

// TS 29.244 §6.3.4 identifies the session on the owning PFCP association by
// its UP SEID. The client verifies the CP SEID in the successful response.
func userPlaneDeletion(current *session.Session) pfcpclient.Session {
	return pfcpclient.Session{CPSEID: current.PFCPControlSEID, UPSEID: current.PFCPUserSEID}
}

func userPlaneSession(current session.Session) pfcpclient.Session {
	out := pfcpclient.Session{
		HasAPNAMBR: current.APNAMBRUplinkBPS != 0 || current.APNAMBRDownlinkBPS != 0,
		CPSEID:     current.PFCPControlSEID, UPSEID: current.PFCPUserSEID, UEIPv4: current.UEIPv4, UEIPv6Prefix: current.UEIPv6Prefix,
		Local:  pfcpclient.Tunnel{TEID: current.PGWUser.TEID, IP: current.PGWUser.IP},
		Remote: pfcpclient.Tunnel{TEID: current.SGWUser.TEID, IP: current.SGWUser.IP}, DefaultRules: pfcpclient.DefaultRuleIDs(),
	}
	for _, ebi := range sortedDedicatedEBIs(current) {
		bearer := current.DedicatedBearers[ebi]
		out.Bearers = append(out.Bearers, pfcpclient.Bearer{
			Rules: pfcpRuleIDs(bearer.Rules),

			Local:         pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP},
			Remote:        pfcpclient.Tunnel{TEID: bearer.SGWUser.TEID, IP: bearer.SGWUser.IP},
			UplinkBitrate: bearer.UplinkMBR, DownlinkBitrate: bearer.DownlinkMBR, QCI: bearer.QCI, ARP: bearer.ARP,
		})
	}
	return out
}

func userPlaneEstablishment(current session.Session) (pfcpclient.Establishment, error) {
	out := pfcpclient.Establishment{
		DefaultGateClosed: current.DefaultRule.Closed,
		CPSEID:            current.PFCPControlSEID, UEIPv4: current.UEIPv4, UEIPv6Prefix: current.UEIPv6Prefix,
		Local:         pfcpclient.Tunnel{TEID: current.PGWUser.TEID, IP: current.PGWUser.IP},
		Remote:        pfcpclient.Tunnel{TEID: current.SGWUser.TEID, IP: current.SGWUser.IP},
		UplinkBitrate: current.UplinkMBR, DownlinkBitrate: current.DownlinkMBR,
		APNAMBRUplinkBPS: current.APNAMBRUplinkBPS, APNAMBRDownlinkBPS: current.APNAMBRDownlinkBPS,
		QCI: current.QCI, ARP: current.ARP,
	}
	for _, ebi := range sortedDedicatedEBIs(current) {
		// A confirmed TS 23.401 section 5.4.4.2 deletion survives Sxb restart.
		if c := current.BearerCommand; c != nil && c.Confirmed && c.EBI == ebi {
			continue
		}
		bearer := current.DedicatedBearers[ebi]
		tft, err := gtpv2.ParseBearerTFT(bearer.TFT)
		if err != nil {
			return pfcpclient.Establishment{}, fmt.Errorf("bearer EBI %d TFT: %w", ebi, err)
		}
		out.AdditionalBearers = append(out.AdditionalBearers, pfcpclient.BearerPlan{
			GateClosed:    current.BearerCommand != nil && current.BearerCommand.Dynamic && current.BearerCommand.EBI == ebi,
			Rules:         pfcpRuleIDs(bearer.Rules),
			Local:         pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP},
			Remote:        pfcpclient.Tunnel{TEID: bearer.SGWUser.TEID, IP: bearer.SGWUser.IP},
			UplinkBitrate: bearer.UplinkMBR, DownlinkBitrate: bearer.DownlinkMBR,
			QCI: bearer.QCI, ARP: bearer.ARP, TFT: tft,
		})
	}
	return out, nil
}

func sortedDedicatedEBIs(current session.Session) []uint8 {
	ebis := make([]uint8, 0, len(current.DedicatedBearers))
	for ebi := range current.DedicatedBearers {
		ebis = append(ebis, ebi)
	}
	sort.Slice(ebis, func(i, j int) bool { return ebis[i] < ebis[j] })
	return ebis
}

func pfcpRuleIDs(ids session.RuleIDs) pfcpclient.RuleIDs {
	return pfcpclient.RuleIDs{
		UplinkPDRs: append([]uint16(nil), ids.UplinkPDRs...), DownlinkPDRs: append([]uint16(nil), ids.DownlinkPDRs...),
		UplinkFAR: ids.UplinkFAR, DownlinkFAR: ids.DownlinkFAR, QER: ids.QER, URR: ids.URR,
	}
}

func sessionRuleIDs(ids pfcpclient.RuleIDs) session.RuleIDs {
	return session.RuleIDs{
		UplinkPDRs: append([]uint16(nil), ids.UplinkPDRs...), DownlinkPDRs: append([]uint16(nil), ids.DownlinkPDRs...),
		UplinkFAR: ids.UplinkFAR, DownlinkFAR: ids.DownlinkFAR, QER: ids.QER, URR: ids.URR,
	}
}

func subscriberLockKey(subscriber string) uint64 {
	hash := sha256.Sum256([]byte(subscriber))
	return binary.BigEndian.Uint64(hash[:8])
}

func leaseOwner(subscriber, apn string) string { return subscriber + "\x00" + strings.ToLower(apn) }
