// Package pfcpserver implements the PGW-U side of the LTE Sxb interface.
package pfcpserver

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstartup"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// EndMarkerSender serializes actual downlink socket writes with route publication.
// Preparation must not send anything. The returned send runs only after commit.
type EndMarkerSender interface {
	LockPathSwitch(upSEID uint64) (unlock func(), available bool)
	PrepareEndMarker(local, remote rules.Tunnel, mark pfcp.TransportMark) (func() error, error)
}

type Config struct {
	// LockFinalUsage drains in-flight charged writes before measuring final
	// usage; an ordinary session without a gate returns (nil,false).
	LockFinalUsage func(uint64) (func(), bool)

	EndMarkers         EndMarkerSender
	Listen             netip.AddrPort
	Advertise          netip.Addr
	UserIP             netip.Addr
	DedicatedUserIP    netip.Addr
	AllowedCP          []netip.Addr
	StartedAt          time.Time
	AssociationTimeout time.Duration
	GraceWindow        time.Duration
	EnterpriseID       uint16
	Transport          pfcptransport.Config
	OnError            func(ErrorEvent)
}

// ErrorEvent reports the internal reason a PFCP operation was rejected. The
// protocol response remains deliberately coarse; operators receive enough
// local context to distinguish malformed rules, dataplane failures, and
// durable-state failures without exposing implementation details to peers.
type ErrorEvent struct {
	Procedure string
	Peer      netip.AddrPort
	Err       error
}

type Association = pfcpassociation.Record

type Counters struct {
	EndMarkersSent, EndMarkerSendErrors uint64
	AssociationsEstablished             uint64
	SessionsEstablished                 uint64
	SessionsModified                    uint64
	SessionsDeleted                     uint64
	RejectedRequests                    uint64
	PeerRestarts                        uint64
	GraceEntries                        uint64
	GraceExpirations                    uint64
	Reconciliations                     uint64
	StaleSessionsPurged                 uint64
	UsageReportsGenerated               uint64
	UsageReportsSent                    uint64
	UsageReportsRetried                 uint64
	UsageReportsFailed                  uint64
	UsageReportsPending                 uint64
	UsageReportQueueFull                uint64
	UsageCounterResets                  uint64
	UsageTrackedURRs                    uint64
	// UsageReportsImmediate counts reports carried in Session Modification
	// (Query URR) and Session Deletion Responses; UsageImmediateFailures
	// those that could not be measured or encoded.
	UsageReportsImmediate, UsageImmediateFailures uint64

	// PFCP Error Indication Reports for SGW-U tunnels (TS 29.244 clause 5.10).
	TunnelErrorReportsSent, TunnelErrorReportsFailed uint64
}

// TS 29.244 §6.2.6.2 identifies the CP by Node ID on Association Setup.
// controlBinding also retains the commissioned source socket. Only a fully
// successful grace purge permits new F-SEIDs in the next recovery round.
type controlBinding struct {
	endpoint netip.AddrPort
	nodeIP   netip.Addr
	nodeFQDN string
	recovery time.Time
	rebuild  *rebuildInventory
}

type Server struct {
	// Keep a complete replay inventory stable while a controller finalizes it.
	// Ordinary session transactions still run concurrently.
	recoveryMu sync.RWMutex
	bindings   map[netip.Addr]controlBinding // guarded by recoveryMu
	config     Config
	endpoint   *pfcptransport.Endpoint
	store      *rules.Store

	mu               sync.RWMutex
	associations     *pfcpassociation.Manager
	sessionOwner     map[uint64]netip.AddrPort
	reconcilePending map[netip.Addr]map[uint64]struct{}
	usageEmitter     *usagereport.Emitter
	// immediateUsageFailures counts Query URR and deletion reports that
	// could not be measured or encoded.
	immediateUsageFailures atomic.Uint64
	tunnelErrors           chan tunnelErrorReport

	endMarkersSent, endMarkerSendErrors atomic.Uint64
	associationsEstablished             atomic.Uint64
	sessionsEstablished                 atomic.Uint64
	sessionsModified                    atomic.Uint64
	sessionsDeleted                     atomic.Uint64
	rejectedRequests                    atomic.Uint64
	peerRestarts                        atomic.Uint64
	graceEntries                        atomic.Uint64
	graceExpirations                    atomic.Uint64
	reconciliations                     atomic.Uint64
	staleSessionsPurged                 atomic.Uint64

	tunnelErrorReportsSent, tunnelErrorReportsFailed atomic.Uint64
}

var prepareProcedureCode = controlstartup.Procedures(
	(*Server).handle,
	(*Server).sessionEstablishment,
	(*Server).sessionDeletion,
)

func New(config Config, store *rules.Store) (*Server, error) {
	prepareProcedureCode()
	if store == nil {
		return nil, errors.New("pgwu PFCP: nil rule store")
	}
	if !pfcp.SameEndpointFamily(config.Listen.Addr(), config.Advertise) || !pfcp.EndpointAddress(config.UserIP) {
		return nil, errors.New("pgwu PFCP: listen and advertise must share a PFCP address family and the user-plane address must be unicast")
	}
	if len(config.AllowedCP) == 0 {
		return nil, errors.New("pgwu PFCP: at least one allowed PGW-C address is required")
	}
	if config.EnterpriseID == 10415 {
		return nil, errors.New("pgwu PFCP: enterprise ID 10415 is reserved for 3GPP")
	}
	config.Advertise = config.Advertise.Unmap()
	config.UserIP = config.UserIP.Unmap()
	if config.DedicatedUserIP.IsValid() {
		if !pfcp.SameEndpointFamily(config.UserIP, config.DedicatedUserIP) {
			return nil, errors.New("pgwu PFCP: dedicated user-plane address must match the default socket family")
		}
		config.DedicatedUserIP = config.DedicatedUserIP.Unmap()
		if config.DedicatedUserIP == config.UserIP {
			return nil, errors.New("pgwu PFCP: dedicated user-plane address must differ from the default address")
		}
	}
	for index, peer := range config.AllowedCP {
		if !pfcp.SameEndpointFamily(config.Advertise, peer) {
			return nil, fmt.Errorf("pgwu PFCP: allowed PGW-C address %d must match the PFCP family", index)
		}
		config.AllowedCP[index] = peer.Unmap()
	}
	if config.StartedAt.IsZero() {
		config.StartedAt = time.Now().UTC()
	}
	associations, err := pfcpassociation.New(pfcpassociation.Config{
		Timeout: config.AssociationTimeout, GraceWindow: config.GraceWindow,
	})
	if err != nil {
		return nil, err
	}
	server := &Server{
		config: config, store: store, associations: associations, bindings: make(map[netip.Addr]controlBinding),
		sessionOwner: make(map[uint64]netip.AddrPort), reconcilePending: make(map[netip.Addr]map[uint64]struct{}),
		tunnelErrors: make(chan tunnelErrorReport, tunnelErrorQueue),
	}
	for _, session := range store.Snapshot() {
		peer := session.ControlPeer
		if !peer.IsValid() || peer.Port() == 0 || !server.allowed(peer.Addr().Unmap()) {
			return nil, fmt.Errorf("pgwu PFCP: recovered session %d has an invalid or unallowlisted control peer", session.UPSEID)
		}
		peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
		server.sessionOwner[session.UPSEID] = peer
		server.associations.RestoreUnavailable(peer.Addr())
	}
	endpoint, err := pfcptransport.Listen(config.Listen, server.handle, config.Transport)
	if err != nil {
		return nil, err
	}
	server.endpoint = endpoint
	return server, nil
}

func (s *Server) Serve(ctx context.Context) error {
	child, cancel := context.WithCancel(ctx)
	defer cancel()
	go s.associationLoop(child)
	go s.tunnelErrorWorker(child)
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter != nil {
		go emitter.Run(child)
	}
	return s.endpoint.Serve(child)
}
func (s *Server) Close() error              { return s.endpoint.Close() }
func (s *Server) LocalAddr() netip.AddrPort { return s.endpoint.LocalAddr() }
func (s *Server) TransportCounters() pfcptransport.Counters {
	return s.endpoint.Counters()
}

func (s *Server) Associations() []Association {
	return s.associations.Snapshot()
}

func (s *Server) Counters() Counters {
	usage := usagereport.EmitterStats{}
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter != nil {
		usage = emitter.Stats()
	}
	return Counters{
		EndMarkersSent: s.endMarkersSent.Load(), EndMarkerSendErrors: s.endMarkerSendErrors.Load(),
		AssociationsEstablished: s.associationsEstablished.Load(),
		SessionsEstablished:     s.sessionsEstablished.Load(), SessionsModified: s.sessionsModified.Load(),
		SessionsDeleted: s.sessionsDeleted.Load(), RejectedRequests: s.rejectedRequests.Load(),
		PeerRestarts: s.peerRestarts.Load(), GraceEntries: s.graceEntries.Load(),
		GraceExpirations: s.graceExpirations.Load(), Reconciliations: s.reconciliations.Load(),
		StaleSessionsPurged:   s.staleSessionsPurged.Load(),
		UsageReportsGenerated: usage.ReportsGenerated, UsageReportsSent: usage.ReportsSent,
		UsageReportsRetried: usage.ReportsRetried, UsageReportsFailed: usage.ReportsFailed,
		UsageReportsPending: usage.PendingReports, UsageReportQueueFull: usage.QueueFull,
		UsageCounterResets: usage.CounterResets, UsageTrackedURRs: usage.TrackedURRs,
		UsageReportsImmediate: emitter.ImmediateReports(), UsageImmediateFailures: s.immediateUsageFailures.Load(),
		TunnelErrorReportsSent: s.tunnelErrorReportsSent.Load(), TunnelErrorReportsFailed: s.tunnelErrorReportsFailed.Load(),
	}
}

// SetUsageSource enables telemetry-only PFCP Usage Reports. It must be called
// before Serve so the emitter has one stable dataplane snapshot source.
func (s *Server) SetUsageSource(snapshot func() []usagereport.Measurement) error {
	return s.SetUsageSources(snapshot, nil)
}

// SetUsageSources also takes a per-session measurement, used for the
// immediate reports of a Query URR and the Session Deletion Response; without
// it those filter a full snapshot.
func (s *Server) SetUsageSources(snapshot func() []usagereport.Measurement, session func(uint64) []usagereport.Measurement) error {
	emitter, err := usagereport.NewEmitter(usagereport.EmitterConfig{
		Snapshot: snapshot, SessionSnapshot: session, ReportTimeout: 5 * time.Second,
		ResolveCPSEID: s.resolveUsageCPSEID, Send: s.sendUsageReport,
	})
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usageEmitter != nil {
		return errors.New("pgwu PFCP: usage source is already configured")
	}
	s.usageEmitter = emitter
	return nil
}

func (s *Server) resolveUsageCPSEID(upSEID uint64) (uint64, bool) {
	current, ok := s.store.FindByUPSEID(upSEID)
	if !ok {
		return 0, false
	}
	s.mu.RLock()
	owner, owned := s.sessionOwner[upSEID]
	s.mu.RUnlock()
	if !owned || s.associations.State(owner.Addr()) != pfcpassociation.StateAssociated {
		return 0, false
	}
	return current.CPSEID, true
}

func (s *Server) sendUsageReport(ctx context.Context, upSEID uint64, report usagereport.Report) error {
	current, ok := s.store.FindByUPSEID(upSEID)
	if !ok || current.CPSEID != report.CPSEID {
		return errors.New("pgwu PFCP: usage report session no longer exists")
	}
	s.mu.RLock()
	owner, owned := s.sessionOwner[upSEID]
	s.mu.RUnlock()
	if !owned || s.associations.State(owner.Addr()) != pfcpassociation.StateAssociated {
		return errors.New("pgwu PFCP: usage report association is unavailable")
	}
	reportType, _ := pfcp.NewReportTypeIE(pfcp.ReportUsage)
	usage, err := usagereport.Encode(report)
	if err != nil {
		return err
	}
	response, err := s.endpoint.Do(ctx, owner, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportRequest, SEID: current.CPSEID},
		IEs:    []pfcp.IE{reportType, usage},
	})
	if err != nil {
		return err
	}
	if !response.Header.HasSEID || response.Header.SEID != current.UPSEID {
		return errors.New("pgwu PFCP: usage report response has the wrong UP-SEID")
	}
	causeIE, ok := response.Find(pfcp.IECause)
	if !ok {
		return pfcp.ErrMissingIE
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return err
	}
	if cause != pfcp.CauseRequestAccepted {
		return fmt.Errorf("pgwu PFCP: usage report rejected with cause %d", cause)
	}
	return nil
}

func (s *Server) AssociationState(peer netip.Addr) pfcpassociation.State {
	return s.associations.State(peer)
}

func (s *Server) GraceRemaining(peer netip.Addr) time.Duration {
	return s.associations.GraceRemaining(peer)
}

func (s *Server) handle(_ context.Context, peer netip.AddrPort, request pfcp.Message) (*pfcp.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	peerIP := peer.Addr()
	if !s.allowed(peerIP) {
		s.rejectedRequests.Add(1)
		return nil, nil
	}
	s.associations.Touch(peerIP)
	if request.Header.MessageType == pfcp.MessageHeartbeatRequest {
		return s.heartbeatResponse(), nil
	}
	switch request.Header.MessageType {
	case pfcp.MessageAssociationSetupRequest, pfcp.MessageAssociationUpdateRequest, pfcp.MessageAssociationReleaseRequest:
		s.recoveryMu.Lock()
		defer s.recoveryMu.Unlock()
	default:
		s.recoveryMu.RLock()
		defer s.recoveryMu.RUnlock()
	}
	switch request.Header.MessageType {
	case pfcp.MessageAssociationSetupRequest:
		return s.associationSetup(peer, request), nil
	case pfcp.MessageAssociationUpdateRequest:
		return s.associationUpdate(peer), nil
	case pfcp.MessageAssociationReleaseRequest:
		return s.associationRelease(peer), nil
	case pfcp.MessageSessionEstablishmentRequest:
		return s.sessionEstablishment(peer, request), nil
	case pfcp.MessageSessionModificationRequest:
		return s.sessionModification(peer, request), nil
	case pfcp.MessageSessionDeletionRequest:
		return s.sessionDeletion(peer, request), nil
	default:
		s.rejectedRequests.Add(1)
		return s.unsupportedResponse(request), nil
	}
}

func (s *Server) heartbeatResponse() *pfcp.Message {
	recovery, _ := pfcp.NewRecoveryTimeStampIE(s.config.StartedAt)
	return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageHeartbeatResponse}, IEs: []pfcp.IE{recovery}}
}

func (s *Server) associationSetup(endpoint netip.AddrPort, request pfcp.Message) *pfcp.Message {
	nodeIE, nodeOK := request.Find(pfcp.IENodeID)
	recoveryIE, recoveryOK := request.Find(pfcp.IERecoveryTimeStamp)
	if !nodeOK {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IENodeID)
	}
	if !recoveryOK {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IERecoveryTimeStamp)
	}
	nodeAddress, nodeFQDN, err := nodeIE.NodeID()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IENodeID)
	}
	recoveryTime, err := recoveryIE.RecoveryTimeStamp()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IERecoveryTimeStamp)
	}
	peer := endpoint.Addr()
	prior := s.bindings[peer]
	next := controlBinding{endpoint: endpoint, nodeIP: nodeAddress, nodeFQDN: nodeFQDN, recovery: recoveryTime}
	if prior.rebuild != nil {
		if endpoint == prior.endpoint && nodeAddress == prior.nodeIP && nodeFQDN == prior.nodeFQDN {
			next.rebuild = prior.rebuild
		}
		// An endpoint change after expiry may use ordinary empty reconciliation.
		// It cannot recreate missing sessions, displace an ongoing rebuild or
		// revive an older control-plane incarnation.
		if recoveryTime.Before(prior.recovery) || (next.rebuild == nil && s.associations.State(peer) != pfcpassociation.StateUnavailable) {
			s.rejectedRequests.Add(1)
			return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseNoAssociation)
		}
	}
	s.bindings[peer] = next
	result := s.associations.Setup(peer, nodeAddress, nodeFQDN, recoveryTime)
	if result.Reconcile {
		s.beginReconciliation(peer)
	}
	if result.RecoveryChanged {
		s.peerRestarts.Add(1)
	}
	s.associationsEstablished.Add(1)
	return s.associationResponse(pfcp.MessageAssociationSetupResponse, pfcp.CauseRequestAccepted)
}

func (s *Server) associationUpdate(endpoint netip.AddrPort) *pfcp.Message {
	peer := endpoint.Addr()
	binding := s.bindings[peer]
	if binding.rebuild != nil && endpoint != binding.endpoint {
		s.rejectedRequests.Add(1)
		return s.associationResponse(pfcp.MessageAssociationUpdateResponse, pfcp.CauseNoAssociation)
	}
	epoch := s.associations.SetupEpoch(peer)
	cause := pfcp.CauseRequestAccepted
	state := s.associations.State(peer)
	if state == pfcpassociation.StateReconciling {
		purged, completed := s.completeReconciliation(peer)
		if !completed {
			cause = pfcp.CauseSystemFailure
			s.rejectedRequests.Add(1)
		} else {
			s.staleSessionsPurged.Add(uint64(purged))
			s.reconciliations.Add(1)
		}
	} else if state != pfcpassociation.StateAssociated {
		cause = pfcp.CauseNoAssociation
		s.rejectedRequests.Add(1)
	}
	if cause == pfcp.CauseRequestAccepted {
		binding.rebuild = nil
		s.bindings[peer] = binding
		s.associations.ConfirmReplay(peer, epoch)
	}
	return s.associationResponse(pfcp.MessageAssociationUpdateResponse, cause)
}

func (s *Server) associationRelease(endpoint netip.AddrPort) *pfcp.Message {
	peer := endpoint.Addr()
	binding := s.bindings[peer]
	cause := pfcp.CauseRequestAccepted
	if s.associations.State(peer) == pfcpassociation.StateUnavailable || (binding.rebuild != nil && endpoint != binding.endpoint) {
		cause = pfcp.CauseNoAssociation
		s.rejectedRequests.Add(1)
	} else {
		_, complete, _ := s.purgePeerSessions(peer, false)
		if !complete {
			cause = pfcp.CauseSystemFailure
			s.rejectedRequests.Add(1)
		} else {
			s.associations.Release(peer)
			delete(s.bindings, peer)
			s.mu.Lock()
			delete(s.reconcilePending, peer.Unmap())
			s.mu.Unlock()
		}
	}
	return s.associationResponse(pfcp.MessageAssociationReleaseResponse, cause)
}

func (s *Server) associationResponse(messageType, cause uint8) *pfcp.Message {
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	recovery, _ := pfcp.NewRecoveryTimeStampIE(s.config.StartedAt)
	ies := []pfcp.IE{nodeID, pfcp.NewCauseIE(cause), recovery}
	if messageType == pfcp.MessageAssociationSetupResponse && cause == pfcp.CauseRequestAccepted && s.config.EndMarkers != nil {
		ies = append(ies, pfcp.EndMarkerFeaturesIE())
	}
	return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: messageType}, IEs: ies}
}

func (s *Server) sessionEstablishment(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if request.Header.SEID != 0 {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEIncorrect)
	}
	cpFSEIDIE, ok := request.Find(pfcp.IEFSEID)
	if !ok {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEMissing).WithOffendingIE(pfcp.IEFSEID)
	}
	cpFSEID, err := cpFSEIDIE.FSEID()
	if err != nil || !cpFSEID.HasEndpoint(peer.Addr()) {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(0, 0, pfcp.CauseMandatoryIEIncorrect).WithOffendingIE(pfcp.IEFSEID)
	}
	state := s.associations.State(peer.Addr())
	if state == pfcpassociation.StateReconciling {
		binding := s.bindings[peer.Addr()]
		inventory := binding.rebuild
		if inventory != nil && binding.endpoint == peer {
			inventory.mu.Lock()
			defer inventory.mu.Unlock()
		}
		current, ok := s.store.FindByCPSEID(cpFSEID.SEID)
		if !ok {
			if inventory != nil && binding.endpoint == peer {
				if _, known := inventory.paths[cpFSEID.SEID]; known {
					return s.createSession(peer, request, cpFSEID.SEID, inventory)
				}
			}
			s.rejectedRequests.Add(1)
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoAssociation)
		}
		candidate, err := s.decodeSession(request.IEs, cpFSEID.SEID, current.UPSEID)
		if err != nil {
			s.emitError(ErrorEvent{Procedure: "session_reconciliation", Peer: peer, Err: err})
			s.rejectedRequests.Add(1)
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
		}
		candidate.ControlPeer = peer
		if sender := s.config.EndMarkers; sender != nil {
			unlock, ready := sender.LockPathSwitch(current.UPSEID)
			if !ready {
				return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseSystemFailure)
			}
			defer unlock()
		}
		reconciled, err := s.store.Reconcile(cpFSEID.SEID, candidate)
		if err != nil {
			s.emitError(ErrorEvent{Procedure: "session_reconciliation", Peer: peer, Err: err})
			s.rejectedRequests.Add(1)
			return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
		}
		s.mu.Lock()
		s.sessionOwner[reconciled.UPSEID] = peer
		if pending := s.reconcilePending[peer.Addr()]; pending != nil {
			delete(pending, reconciled.UPSEID)
		}
		s.mu.Unlock()
		return s.establishmentResponse(cpFSEID.SEID, reconciled.UPSEID, pfcp.CauseRequestAccepted)
	}
	if state != pfcpassociation.StateAssociated {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpFSEID.SEID, 0, pfcp.CauseNoAssociation)
	}
	return s.createSession(peer, request, cpFSEID.SEID, nil)
}

func (s *Server) createSession(peer netip.AddrPort, request pfcp.Message, cpSEID uint64, inventory *rebuildInventory) *pfcp.Message {
	upSEID, err := s.allocateSEID()
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpSEID, 0, pfcp.CauseNoResources)
	}
	candidate, err := s.decodeSession(request.IEs, cpSEID, upSEID)
	if err != nil {
		s.emitError(ErrorEvent{Procedure: "session_establishment", Peer: peer, Err: err})
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpSEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
	}
	candidate.ControlPeer = peer
	if inventory != nil && pathOf(candidate) != inventory.paths[cpSEID] {
		s.rejectedRequests.Add(1)
		return s.establishmentResponse(cpSEID, 0, pfcp.CauseRuleCreationFailure)
	}
	if _, err := s.store.Create(candidate); err != nil {
		if errors.Is(err, rules.ErrDuplicate) {
			if existing, valid := s.store.ExactReplay(candidate); valid {
				return s.establishmentResponse(cpSEID, existing, pfcp.CauseRequestAccepted)
			}
			// A FAR-only probe can confirm an existing tunnel but cannot prove
			// APN-AMBR membership or limits. Require a full recovery round.
			if current, ok := s.store.FindByCPSEID(cpSEID); ok && (current.APNAMBR.QERID != 0 || candidate.APNAMBR.QERID != 0) {
				s.rejectedRequests.Add(1)
				return s.establishmentResponse(cpSEID, 0, pfcp.CauseRuleCreationFailure).WithFailedRule(err)
			}
		}
		s.emitError(ErrorEvent{Procedure: "session_establishment", Peer: peer, Err: err})
		s.rejectedRequests.Add(1)
		cause := pfcp.CauseRuleCreationFailure
		if errors.Is(err, rules.ErrDuplicate) || errors.Is(err, rules.ErrCapacity) {
			cause = pfcp.CauseNoResources
		}
		return s.establishmentResponse(cpSEID, 0, cause).WithFailedRule(err)
	}
	s.mu.Lock()
	s.sessionOwner[upSEID] = peer
	s.mu.Unlock()
	if inventory != nil {
		delete(inventory.paths, cpSEID)
	}
	s.sessionsEstablished.Add(1)
	return s.establishmentResponse(cpSEID, upSEID, pfcp.CauseRequestAccepted)
}

func (s *Server) establishmentResponse(cpSEID, upSEID uint64, cause uint8) *pfcp.Message {
	nodeID, _ := pfcp.NewNodeIDIE(s.config.Advertise, "")
	ies := []pfcp.IE{nodeID, pfcp.NewCauseIE(cause)}
	if cause == pfcp.CauseRequestAccepted {
		fseid, _ := pfcp.EndpointFSEIDIE(upSEID, s.config.Advertise)
		ies = append(ies, fseid)
	}
	return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionEstablishmentResponse, SEID: cpSEID}, IEs: ies}
}

func (s *Server) sessionModification(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if !s.associations.CanMutate(peer.Addr()) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseNoAssociation)
	}
	current, ok := s.store.FindByUPSEID(request.Header.SEID)
	if !ok {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseSessionNotFound)
	}
	if !s.owns(peer, current.UPSEID) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseNoAssociation)
	}
	if sender := s.config.EndMarkers; sender != nil {
		unlock, ready := sender.LockPathSwitch(current.UPSEID)
		if !ready {
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, pfcp.CauseSystemFailure)
		}
		defer unlock()
		current, ok = s.store.FindByUPSEID(request.Header.SEID)
		if !ok {
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, 0, pfcp.CauseSessionNotFound)
		}
	}
	queried, queryAll, modifications, err := queriedURRs(request.IEs)
	if err != nil {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, pfcp.CauseMandatoryIEIncorrect)
	}
	// TS 29.244 clause 5.2.2.2: a Query URR is answered with the usage
	// since the last report, in the Session Modification Response.
	var query *usagereport.Immediate
	if queryAll || len(queried) != 0 {
		if queryAll {
			queried = nil
		}
		if query = s.prepareUsage(current.CPSEID, current.UPSEID, queried, pfcp.UsageReportTriggerImmediate); query == nil {
			s.rejectedRequests.Add(1)
			return s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, pfcp.CauseRequestRejected)
		}
		if len(modifications) == 0 {
			s.sessionsModified.Add(1)
			response := s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, pfcp.CauseRequestAccepted)
			response.IEs = append(response.IEs, s.usageReportIEs(query, pfcp.IEUsageReportSessionModification)...)
			query.Commit(false)
			return response
		}
	}
	plan := markerPlan{previous: &current}
	_, err = s.store.Update(current.UPSEID, current.Revision, func(candidate *rules.Session) error {
		if err := s.applyModifications(candidate, modifications, &plan); err != nil {
			return err
		}
		if plan.unchanged == len(modifications) {
			return errAlreadySwitched
		}
		return nil
	})
	if err != nil && !errors.Is(err, errAlreadySwitched) {
		query.Abort()
		s.emitError(ErrorEvent{Procedure: "session_modification", Peer: peer, Err: err})
		s.rejectedRequests.Add(1)
		cause := pfcp.CauseRuleCreationFailure
		// A failed fsync can leave the complete new record on disk. A
		// controller must retain its intent until the worker is recovered.
		if s.config.EndMarkers != nil && (errors.Is(err, rules.ErrPersistence) || errors.Is(err, rules.ErrPoisoned)) {
			cause = pfcp.CauseSystemFailure
		}
		return s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, cause).WithFailedRule(err)
	}
	// TS 29.244 5.3.2: only a committed switch ends the old stream.
	for _, send := range plan.sends {
		if err := send(); err != nil {
			s.endMarkerSendErrors.Add(1)
			s.emitError(ErrorEvent{Procedure: "end_marker_send", Peer: peer, Err: err})
		} else {
			s.endMarkersSent.Add(1)
		}
	}
	if plan.requested == len(modifications) {
		// A retained, positively owned Sxb context confirmed by an atomic replay
		// remains in the active inventory even when every FAR already matched.
		// handle holds recoveryMu against association setup, purge and completion.
		s.mu.Lock()
		delete(s.reconcilePending[peer.Addr()], current.UPSEID)
		s.mu.Unlock()
	}
	s.sessionsModified.Add(1)
	response := s.sessionResponse(pfcp.MessageSessionModificationResponse, current.CPSEID, pfcp.CauseRequestAccepted)
	response.IEs = append(response.IEs, s.usageReportIEs(query, pfcp.IEUsageReportSessionModification)...)
	query.Commit(false)
	return response
}

func (s *Server) emitError(event ErrorEvent) {
	callback := s.config.OnError
	if callback == nil {
		return
	}
	// Observability must never alter PFCP transaction semantics. A faulty
	// embedding callback is isolated from the user-plane request handler.
	defer func() { _ = recover() }()
	callback(event)
}

func (s *Server) sessionDeletion(peer netip.AddrPort, request pfcp.Message) *pfcp.Message {
	if !s.associations.CanMutate(peer.Addr()) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, 0, pfcp.CauseNoAssociation)
	}
	upSEID := request.Header.SEID
	cpSEID, revision, ok := s.store.ControlVersion(upSEID)
	if !ok || !s.owns(peer, upSEID) {
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, 0, pfcp.CauseSessionNotFound)
	}
	if s.config.LockFinalUsage != nil {
		if unlock, ok := s.config.LockFinalUsage(upSEID); ok {
			defer unlock()
		}
	} else if sender := s.config.EndMarkers; sender != nil {
		unlock, ready := sender.LockPathSwitch(upSEID)
		if !ready {
			return s.sessionResponse(pfcp.MessageSessionDeletionResponse, cpSEID, pfcp.CauseSystemFailure)
		}
		defer unlock()
	}
	// TS 29.244 clause 7.5.7.2: the response carries the final usage of
	// every URR, measured before the session's meters disappear.
	final := s.prepareUsage(cpSEID, upSEID, nil, pfcp.UsageReportTriggerTermination)
	if err := s.store.Delete(upSEID, revision); err != nil {
		final.Abort()
		s.emitError(ErrorEvent{Procedure: "session_deletion", Peer: peer, Err: err})
		s.rejectedRequests.Add(1)
		return s.sessionResponse(pfcp.MessageSessionDeletionResponse, cpSEID, pfcp.CauseSystemFailure)
	}
	s.mu.Lock()
	delete(s.sessionOwner, upSEID)
	s.mu.Unlock()
	s.sessionsDeleted.Add(1)
	response := s.sessionResponse(pfcp.MessageSessionDeletionResponse, cpSEID, pfcp.CauseRequestAccepted)
	response.IEs = append(response.IEs, s.usageReportIEs(final, pfcp.IEUsageReportSessionDeletion)...)
	final.Commit(true)
	return response
}

// prepareUsage measures the URRs for immediate reports. Without a usage
// source, or when the URRs cannot be measured, there is nothing to report.
func (s *Server) prepareUsage(cpSEID, upSEID uint64, urrIDs []uint32, trigger uint32) *usagereport.Immediate {
	s.mu.RLock()
	emitter := s.usageEmitter
	s.mu.RUnlock()
	if emitter == nil {
		return nil
	}
	if s.store.UsageLost(upSEID) {
		s.immediateUsageFailures.Add(1)
		return nil
	}
	prepared, err := emitter.Prepare(cpSEID, upSEID, urrIDs, trigger, time.Now())
	if err != nil {
		s.immediateUsageFailures.Add(1)
		return nil
	}
	return prepared
}

func (s *Server) usageReportIEs(prepared *usagereport.Immediate, container uint16) []pfcp.IE {
	if prepared == nil {
		return nil
	}
	out := make([]pfcp.IE, 0, len(prepared.Reports))
	for _, report := range prepared.Reports {
		ie, err := usagereport.EncodeAs(container, report)
		if err != nil {
			s.immediateUsageFailures.Add(1)
			continue
		}
		out = append(out, ie)
	}
	return out
}

// queriedURRs reads the Query URR IEs and the QAURR flag of a Session
// Modification Request (TS 29.244 clause 7.5.4 and 8.2.31). all is true
// when every URR of the session is queried.
func queriedURRs(ies []pfcp.IE) (ids []uint32, all bool, rest []pfcp.IE, err error) {
	rest = make([]pfcp.IE, 0, len(ies))
	for _, ie := range ies {
		switch ie.Type {
		case pfcp.IEQueryURR:
			children, childErr := ie.Children()
			if childErr != nil {
				return nil, false, nil, childErr
			}
			id, found := pfcp.FindIE(children, pfcp.IEURRID)
			if !found {
				return nil, false, nil, pfcp.ErrMissingIE
			}
			value, valueErr := id.Uint32()
			if valueErr != nil || value == 0 {
				return nil, false, nil, errors.New("invalid queried URR ID")
			}
			ids = append(ids, value)
		case pfcp.IEPFCPSMReqFlags:
			if len(ie.Value) < 1 || ie.Value[0]&^pfcp.SMReqQueryAllURRs != 0 {
				return nil, false, nil, errors.New("unsupported PFCPSMReq-Flags in a session modification")
			}
			all = all || ie.Value[0]&pfcp.SMReqQueryAllURRs != 0
		default:
			rest = append(rest, ie)
		}
	}
	return ids, all, rest, nil
}

func (s *Server) sessionResponse(messageType uint8, cpSEID uint64, cause uint8) *pfcp.Message {
	return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: messageType, SEID: cpSEID}, IEs: []pfcp.IE{pfcp.NewCauseIE(cause)}}
}

func (s *Server) unsupportedResponse(request pfcp.Message) *pfcp.Message {
	typ, ok := pfcptransport.ExpectedResponseType(request.Header.MessageType)
	if !ok {
		return nil
	}
	return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, HasSEID: request.Header.HasSEID, MessageType: typ}, IEs: []pfcp.IE{pfcp.NewCauseIE(pfcp.CauseServiceNotSupported)}}
}

type decodedPDR struct {
	sharedAMBR  bool
	id          uint16
	precedence  uint32
	source      uint8
	ue          pfcp.UEIPAddress
	local       *pfcp.FTEID
	sdf         *pfcp.SDFFilter
	removeOuter bool
	farID       uint32
	qerID       uint32
	urrID       uint32
	// extraURR is a second URR ID on the PDR; classifyURRs makes urrID the
	// telemetry URR and quotaURR the online-charging one.
	extraURR uint32
	quotaURR uint32
}

type decodedFAR struct {
	endMarker   bool
	mark        pfcp.TransportMark
	id          uint32
	destination uint8
	outer       *pfcp.OuterHeader
}

type decodedQER struct {
	id              uint32
	uplinkOpen      bool
	downlinkOpen    bool
	uplinkBitrate   uint64
	downlinkBitrate uint64
	qci             uint8
	arp             uint8
}

type decodedURR struct {
	id                 uint32
	measureVolume      bool
	measureDuration    bool
	reportingThreshold uint64
	// quota is set for an online-charging URR (VOLQU or TIMQU trigger).
	quota *rules.QuotaURR
}

// classifyURRs resolves each PDR's URR references (TS 29.244 clause 7.5.2.2
// allows several): exactly one telemetry URR and at most one quota URR, new
// (urrs) or already in the session (existing).
func classifyURRs(pdrs []decodedPDR, urrs map[uint32]decodedURR, existing map[uint32]bool) error {
	isQuota := func(id uint32) (bool, bool) {
		if urr, ok := urrs[id]; ok {
			return urr.quota != nil, true
		}
		if existing[id] {
			return true, true
		}
		return false, false
	}
	for index := range pdrs {
		pdr := &pdrs[index]
		ids := []uint32{pdr.urrID}
		if pdr.extraURR != 0 {
			ids = append(ids, pdr.extraURR)
		}
		var telemetry, quota uint32
		for _, id := range ids {
			q, known := isQuota(id)
			switch {
			case !known:
				return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEURRID, "PDR %d references missing URR %d", pdr.id, id)
			case q && quota == 0:
				quota = id
			case !q && telemetry == 0:
				telemetry = id
			default:
				return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEURRID, "PDR %d needs one telemetry URR and at most one quota URR", pdr.id)
			}
		}
		if telemetry == 0 {
			return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEURRID, "PDR %d has no telemetry URR", pdr.id)
		}
		pdr.urrID, pdr.quotaURR, pdr.extraURR = telemetry, quota, 0
	}
	return nil
}

func (s *Server) decodeSession(ies []pfcp.IE, cpSEID, upSEID uint64) (rules.Session, error) {
	pdnType, err := exactlyOneIE(ies, pfcp.IEPDNType)
	if err != nil || len(pdnType.Value) != 1 || pdnType.Value[0] < 1 || pdnType.Value[0] > 3 {
		return rules.Session{}, errors.New("exactly one IPv4, IPv6 or IPv4v6 PDN type is required")
	}
	fars := make(map[uint32]decodedFAR)
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateFAR) {
		far, err := decodeFAR(grouped, pfcp.IEForwardingParameters)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := fars[far.id]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleFAR, far.id, pfcp.IEFARID, "duplicate FAR %d", far.id)
		}
		fars[far.id] = far
	}
	qers := make(map[uint32]decodedQER)
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateQER) {
		qer, err := decodeQER(grouped, s.config.EnterpriseID)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := qers[qer.id]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleQER, qer.id, pfcp.IEQERID, "duplicate QER %d", qer.id)
		}
		qers[qer.id] = qer
	}
	urrs := make(map[uint32]decodedURR)
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreateURR) {
		urr, err := decodeURR(grouped)
		if err != nil {
			return rules.Session{}, err
		}
		if _, exists := urrs[urr.id]; exists {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEURRID, "duplicate URR %d", urr.id)
		}
		urrs[urr.id] = urr
	}
	// Every complete bearer has a PDR pair.
	pdrs := make([]decodedPDR, 0, 2)
	seenPDR := make(map[uint16]struct{})
	for grouped := range pfcp.IEsOfType(ies, pfcp.IECreatePDR) {
		pdr, err := decodePDR(grouped)
		if err != nil {
			return rules.Session{}, err
		}
		if _, duplicate := seenPDR[pdr.id]; duplicate {
			return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEPDRID, "duplicate PDR %d", pdr.id)
		}
		seenPDR[pdr.id] = struct{}{}
		pdrs = append(pdrs, pdr)
	}
	if err := classifyURRs(pdrs, urrs, nil); err != nil {
		return rules.Session{}, err
	}
	return s.compileSession(cpSEID, upSEID, pdnType.Value[0], pdrs, fars, qers, urrs)
}

type bearerGroupKey struct {
	sharedAMBR bool
	qerID      uint32
	urrID      uint32
	quotaURR   uint32
}

type decodedBearerGroup struct {
	key      bearerGroupKey
	uplink   []decodedPDR
	downlink []decodedPDR
}

// The failed rule is the PDR being installed. The offending IE identifies
// the PDR reference the UP function could not resolve.
func (p decodedPDR) referencedFAR(fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR) (decodedFAR, error) {
	far, ok := fars[p.farID]
	if !ok {
		return decodedFAR{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(p.id), pfcp.IEFARID, "PDR %d references missing FAR %d", p.id, p.farID)
	}
	if _, ok := qers[p.qerID]; !ok {
		return decodedFAR{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(p.id), pfcp.IEQERID, "PDR %d references missing QER %d", p.id, p.qerID)
	}
	if urr, ok := urrs[p.urrID]; !ok || urr.quota != nil {
		return decodedFAR{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(p.id), pfcp.IEURRID, "PDR %d references missing URR %d", p.id, p.urrID)
	}
	return far, nil
}

func (s *Server) compileSession(cpSEID, upSEID uint64, pdnType byte, pdrs []decodedPDR, fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR) (rules.Session, error) {
	if len(pdrs) < 2 {
		return rules.Session{}, errors.New("uplink and downlink PDRs are required")
	}
	groups := make(map[bearerGroupKey]*decodedBearerGroup)
	usedFAR := make(map[uint32]struct{})
	usedQER := make(map[uint32]struct{})
	usedURR := make(map[uint32]struct{})
	ue := pdrs[0].ue
	wants4, wants6 := pdnType != 2, pdnType != 1
	if ue.IPv4.IsValid() != wants4 || ue.IPv6Prefix.IsValid() != wants6 {
		return rules.Session{}, errors.New("PDN type disagrees with UE IP addresses")
	}
	for _, pdr := range pdrs {
		if pdr.sharedAMBR {
			if _, exists := qers[pfcp.APNAMBRQERID]; !exists {
				return rules.Session{}, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEQERID, "PDR %d references missing shared APN-AMBR QER", pdr.id)
			}
			usedQER[pfcp.APNAMBRQERID] = struct{}{}
		}
		far, err := pdr.referencedFAR(fars, qers, urrs)
		if err != nil {
			return rules.Session{}, err
		}
		if err := s.validatePDRTopology(pdr, far); err != nil {
			return rules.Session{}, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.id), "PDR %d: %w", pdr.id, err)
		}
		if pdr.ue.IPv4.Unmap() != ue.IPv4.Unmap() || pdr.ue.IPv6Prefix != ue.IPv6Prefix {
			return rules.Session{}, errors.New("all PDRs must refer to the same UE addresses")
		}
		key := bearerGroupKey{qerID: pdr.qerID, urrID: pdr.urrID, sharedAMBR: pdr.sharedAMBR, quotaURR: pdr.quotaURR}
		group := groups[key]
		if group == nil {
			group = &decodedBearerGroup{key: key}
			groups[key] = group
		}
		if pdr.quotaURR != 0 {
			usedURR[pdr.quotaURR] = struct{}{}
		}
		switch pdr.source {
		case pfcp.InterfaceAccess:
			group.uplink = append(group.uplink, pdr)
		case pfcp.InterfaceCore:
			group.downlink = append(group.downlink, pdr)
		default:
			return rules.Session{}, fmt.Errorf("PDR %d has unsupported source interface", pdr.id)
		}
		usedFAR[pdr.farID], usedQER[pdr.qerID], usedURR[pdr.urrID] = struct{}{}, struct{}{}, struct{}{}
	}
	if len(fars) < 2 {
		return rules.Session{}, errors.New("uplink and downlink FARs are required")
	}
	if err := unreferencedRules(fars, qers, urrs, usedFAR, usedQER, usedURR); err != nil {
		return rules.Session{}, err
	}

	var session rules.Session
	session.CPSEID, session.UPSEID, session.UEIPv4, session.UEIPv6Prefix = cpSEID, upSEID, ue.IPv4.Unmap(), ue.IPv6Prefix
	for _, urr := range urrs {
		if urr.quota != nil {
			session.QuotaURRs = append(session.QuotaURRs, *urr.quota)
		}
	}
	sort.Slice(session.QuotaURRs, func(i, j int) bool { return session.QuotaURRs[i].URRID < session.QuotaURRs[j].URRID })
	defaultFound := false
	for _, group := range groups {
		if len(group.uplink) == 0 || len(group.downlink) == 0 {
			return rules.Session{}, fmt.Errorf("bearer QER %d/URR %d is missing one direction", group.key.qerID, group.key.urrID)
		}
		withoutSDF := 0
		for _, pdr := range append(append([]decodedPDR(nil), group.uplink...), group.downlink...) {
			if pdr.sdf == nil {
				withoutSDF++
			}
		}
		total := len(group.uplink) + len(group.downlink)
		if withoutSDF == total {
			if defaultFound || len(group.uplink) != 1 || len(group.downlink) != 1 {
				return rules.Session{}, errors.New("exactly one two-direction default bearer without SDF filters is required")
			}
			if err := populateDefaultBearer(&session, *group, fars, qers, urrs); err != nil {
				return rules.Session{}, err
			}
			defaultFound = true
			continue
		}
		if withoutSDF != 0 {
			return rules.Session{}, fmt.Errorf("bearer QER %d/URR %d mixes filtered and unfiltered PDRs", group.key.qerID, group.key.urrID)
		}
		bearer, err := compileDedicatedBearer(*group, ue, fars, qers, urrs)
		if err != nil {
			return rules.Session{}, err
		}
		session.DedicatedBearers = append(session.DedicatedBearers, bearer)
	}
	if !defaultFound {
		return rules.Session{}, errors.New("default bearer PDR pair is missing")
	}
	if session.Local.IP.Unmap() != s.config.UserIP {
		return rules.Session{}, errors.New("default bearer uses the dedicated user-plane address")
	}
	for index := range session.DedicatedBearers {
		if err := s.normalizeDedicatedUserPlane(&session.DedicatedBearers[index]); err != nil {
			return rules.Session{}, err
		}
	}
	return session, nil
}

func (s *Server) validatePDRTopology(pdr decodedPDR, far decodedFAR) error {
	switch pdr.source {
	case pfcp.InterfaceAccess:
		if pdr.local == nil || !s.allowedUserPlaneIP(pdr.local.TunnelAddress()) || !pdr.removeOuter || pdr.ue.Destination {
			return errors.New("invalid uplink F-TEID, UE address selector, or outer-header removal")
		}
		if far.destination != pfcp.InterfaceCore || far.outer != nil {
			return errors.New("uplink FAR must forward plain IP to the core interface")
		}
	case pfcp.InterfaceCore:
		if pdr.local != nil || pdr.removeOuter || !pdr.ue.Destination {
			return errors.New("invalid downlink UE address selector or tunnel fields")
		}
		if far.destination != pfcp.InterfaceAccess || far.outer == nil || !pfcp.SameEndpointFamily(s.config.UserIP, far.outer.TunnelAddress()) {
			return errors.New("downlink FAR must create a GTP-U tunnel in the local S5-U socket family")
		}
	default:
		return errors.New("unsupported source interface")
	}
	return nil
}

func (s *Server) allowedUserPlaneIP(address netip.Addr) bool {
	if !pfcp.EndpointAddress(address) {
		return false
	}
	return address == s.config.UserIP || (s.config.DedicatedUserIP.IsValid() && address == s.config.DedicatedUserIP)
}

func (s *Server) normalizeDedicatedUserPlane(bearer *rules.Bearer) error {
	if bearer == nil {
		return errors.New("nil dedicated bearer")
	}
	expected := s.config.UserIP
	if s.config.DedicatedUserIP.IsValid() {
		expected = s.config.DedicatedUserIP
		// TS 29.244 QERs carry gates and bit rates, but no LTE QCI/ARP.
		// When private metadata is disabled, the explicitly configured QCI 1
		// S5-U F-TEID remains an unambiguous, standards-shaped selector. Keep
		// ARP at zero to mean "not present on Sxb" rather than inventing one.
		if bearer.QCI == 0 && bearer.ARP == 0 {
			bearer.QCI = 1
		}
		if bearer.QCI != 1 {
			return fmt.Errorf("dedicated QCI %d is unsupported by the configured QCI 1 user plane", bearer.QCI)
		}
	}
	if bearer.Local.IP.Unmap() != expected {
		return fmt.Errorf("dedicated bearer uses user-plane address %s, expected %s", bearer.Local.IP, expected)
	}
	return nil
}

func populateDefaultBearer(session *rules.Session, group decodedBearerGroup, fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR) error {
	uplink, downlink := group.uplink[0], group.downlink[0]
	uplinkFAR, downlinkFAR := fars[uplink.farID], fars[downlink.farID]
	qer, urr := qers[group.key.qerID], urrs[group.key.urrID]
	session.Local = rules.Tunnel{TEID: uplink.local.TEID, IP: uplink.local.TunnelAddress()}
	session.DownlinkMark = downlinkFAR.mark
	session.Remote = rules.Tunnel{TEID: downlinkFAR.outer.TEID, IP: downlinkFAR.outer.TunnelAddress()}
	session.UplinkPDRID, session.DownlinkPDRID = uplink.id, downlink.id
	session.UplinkFARID, session.DownlinkFARID = uplinkFAR.id, downlinkFAR.id
	session.UplinkGateOpen, session.DownlinkGateOpen = qer.uplinkOpen, qer.downlinkOpen
	session.MaxUplinkBitsPerSecond, session.MaxDownlinkBitsPerSecond = qer.uplinkBitrate, qer.downlinkBitrate
	session.QERID, session.URRID, session.QuotaURRID = qer.id, urr.id, group.key.quotaURR
	if group.key.sharedAMBR {
		if nonGBR, known := gtpv2.NonGBRQCI(qer.qci); known && !nonGBR {
			return errors.New("default EPS bearer cannot use a GBR QCI")
		}
		shared := qers[pfcp.APNAMBRQERID]
		aggregate, err := aggregateRate(shared)
		if err != nil {
			return err
		}
		session.APNAMBR = aggregate
	}
	session.MeasureVolume, session.MeasureDuration = urr.measureVolume, urr.measureDuration
	session.UsageReportingThreshold = urr.reportingThreshold
	return nil
}

func compileDedicatedBearer(group decodedBearerGroup, ue pfcp.UEIPAddress, fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR) (rules.Bearer, error) {
	uplinkFARID, downlinkFARID := group.uplink[0].farID, group.downlink[0].farID
	local := *group.uplink[0].local
	outer := *fars[downlinkFARID].outer
	for _, pdr := range group.uplink {
		if pdr.farID != uplinkFARID || pdr.local == nil || *pdr.local != local {
			return rules.Bearer{}, fmt.Errorf("dedicated bearer QER %d has inconsistent uplink tunnel/FAR", group.key.qerID)
		}
	}
	for _, pdr := range group.downlink {
		far := fars[pdr.farID]
		if pdr.farID != downlinkFARID || far.outer == nil || *far.outer != outer {
			return rules.Bearer{}, fmt.Errorf("dedicated bearer QER %d has inconsistent downlink tunnel/FAR", group.key.qerID)
		}
	}
	qer, urr := qers[group.key.qerID], urrs[group.key.urrID]
	bearer := rules.Bearer{
		APNAMBRMember: group.key.sharedAMBR, DownlinkMark: fars[downlinkFARID].mark,
		Local: rules.Tunnel{TEID: local.TEID, IP: local.TunnelAddress()}, Remote: rules.Tunnel{TEID: outer.TEID, IP: outer.TunnelAddress()},
		UplinkFARID: uplinkFARID, DownlinkFARID: downlinkFARID,
		UplinkGateOpen: qer.uplinkOpen, DownlinkGateOpen: qer.downlinkOpen,
		MaxUplinkBitsPerSecond: qer.uplinkBitrate, MaxDownlinkBitsPerSecond: qer.downlinkBitrate,
		QERID: qer.id, URRID: urr.id, MeasureVolume: urr.measureVolume, MeasureDuration: urr.measureDuration,
		UsageReportingThreshold: urr.reportingThreshold, QCI: qer.qci, ARP: qer.arp, QuotaURRID: group.key.quotaURR,
	}
	for _, pdr := range append(append([]decodedPDR(nil), group.uplink...), group.downlink...) {
		filter, err := packetFilterFromSDF(pdr, ue)
		if err != nil {
			return rules.Bearer{}, fmt.Errorf("PDR %d SDF: %w", pdr.id, err)
		}
		bearer.Filters = append(bearer.Filters, rules.FlowFilter{
			PDRID: pdr.id, Precedence: pdr.precedence, Direction: filter.Direction, Filter: filter,
		})
	}
	return bearer, nil
}

func packetFilterFromSDF(pdr decodedPDR, ue pfcp.UEIPAddress) (gtpv2.IPv4PacketFilter, error) {
	if pdr.sdf == nil {
		return gtpv2.IPv4PacketFilter{}, errors.New("missing SDF Filter")
	}
	sdf := *pdr.sdf
	if sdf.HasSPI || sdf.HasFlowLabel {
		return gtpv2.IPv4PacketFilter{}, errors.New("SPI and IPv6 flow-label matching are unsupported")
	}
	direction := gtpv2.TFTDirectionDownlink
	if pdr.source == pfcp.InterfaceAccess {
		direction = gtpv2.TFTDirectionUplink
	}
	filter := gtpv2.IPv4PacketFilter{Direction: direction}
	if sdf.HasFlowDescription {
		description, err := pfcp.ParseIPFlowDescription(sdf.FlowDescription)
		if err != nil {
			return gtpv2.IPv4PacketFilter{}, err
		}
		if !description.AnyProtocol {
			filter.HasProtocol, filter.Protocol = true, description.Protocol
		}
		if !description.SourceAny {
			filter.HasRemoteAddress = true
			filter.RemoteAddress, filter.RemoteAddressMask = prefixAddressMask(description.SourcePrefix)
		}
		if description.DestinationAssigned {
			// A dual-stack "assigned" wildcard is constrained by the bearer
			// lookup and source ownership check for either of its PDN families.
			if !ue.IPv6Prefix.IsValid() || filter.RemoteAddress.Is4() {
				if !ue.IPv4.Is4() {
					return filter, errors.New("IPv4 SDF on IPv6-only PDN")
				}
				filter.HasLocalAddress = true
				filter.LocalAddress, filter.LocalAddressMask = prefixAddressMask(netip.PrefixFrom(ue.IPv4, 32))
			} else if !ue.IPv4.IsValid() || filter.RemoteAddress.Is6() {
				filter.HasLocalAddress = true
				filter.LocalAddress, filter.LocalAddressMask = prefixAddressMask(ue.IPv6Prefix)
			}
		} else if !description.DestinationAny {
			filter.HasLocalAddress = true
			filter.LocalAddress, filter.LocalAddressMask = prefixAddressMask(description.DestinationPrefix)
		}
		if description.SourcePort.Present {
			filter.HasRemotePort = true
			filter.RemotePortLow, filter.RemotePortHigh = description.SourcePort.Low, description.SourcePort.High
		}
		if description.DestinationPort.Present {
			filter.HasLocalPort = true
			filter.LocalPortLow, filter.LocalPortHigh = description.DestinationPort.Low, description.DestinationPort.High
		}
	}
	if sdf.HasToSTrafficClass {
		filter.HasTypeOfService = true
		filter.TypeOfService, filter.TypeOfServiceMask = sdf.ToSTrafficClass, sdf.ToSTrafficMask
	}
	return filter, nil
}

func prefixAddressMask(prefix netip.Prefix) (netip.Addr, netip.Addr) {
	prefix = prefix.Masked()
	mask := net.CIDRMask(prefix.Bits(), prefix.Addr().BitLen())
	masked, _ := netip.AddrFromSlice(mask)
	return prefix.Addr(), masked
}

func decodePDR(grouped pfcp.IE) (decodedPDR, error) {
	children, err := grouped.Children()
	if err != nil {
		return decodedPDR{}, err
	}
	idIE, err := exactlyOneIE(children, pfcp.IEPDRID)
	if err != nil {
		return decodedPDR{}, err
	}
	precedenceIE, err := exactlyOneIE(children, pfcp.IEPrecedence)
	if err != nil {
		return decodedPDR{}, err
	}
	pdiIE, err := exactlyOneIE(children, pfcp.IEPDI)
	if err != nil {
		return decodedPDR{}, err
	}
	farIE, err := exactlyOneIE(children, pfcp.IEFARID)
	if err != nil {
		return decodedPDR{}, err
	}
	qerIDs := pfcp.FindAllIEs(children, pfcp.IEQERID)
	if len(qerIDs) == 0 || len(qerIDs) > 2 {
		return decodedPDR{}, errors.New("PDR requires one bearer QER and optionally one shared QER")
	}
	urrIEs := pfcp.FindAllIEs(children, pfcp.IEURRID)
	if len(urrIEs) == 0 || len(urrIEs) > 2 {
		return decodedPDR{}, errors.New("PDR requires one telemetry URR and optionally one quota URR")
	}
	urrIE := urrIEs[0]
	id, err := idIE.PDRID()
	if err != nil {
		return decodedPDR{}, err
	}
	precedence, err := precedenceIE.Uint32()
	if err != nil {
		return decodedPDR{}, err
	}
	pdi, err := pdiIE.Children()
	if err != nil {
		return decodedPDR{}, err
	}
	sourceIE, err := exactlyOneIE(pdi, pfcp.IESourceInterface)
	if err != nil {
		return decodedPDR{}, err
	}
	ueIE, err := exactlyOneIE(pdi, pfcp.IEUEIPAddress)
	if err != nil {
		return decodedPDR{}, err
	}
	source, err := sourceIE.Interface()
	if err != nil {
		return decodedPDR{}, err
	}
	ue, err := ueIE.UEIPAddress()
	if err != nil {
		return decodedPDR{}, err
	}
	farID, err := farIE.Uint32()
	if err != nil {
		return decodedPDR{}, err
	}
	qerID, err := qerIDs[0].Uint32()
	if err != nil || qerID == 0 {
		return decodedPDR{}, errors.New("invalid bearer QER ID")
	}
	if len(qerIDs) == 2 {
		other, err := qerIDs[1].Uint32()
		if err != nil || other == 0 || qerID == other || (qerID != pfcp.APNAMBRQERID && other != pfcp.APNAMBRQERID) {
			return decodedPDR{}, errors.New("unsupported second QER reference")
		}
		if qerID == pfcp.APNAMBRQERID {
			qerID = other
		}
	}
	urrID, err := urrIE.Uint32()
	if err != nil || urrID == 0 {
		return decodedPDR{}, errors.New("invalid URR ID")
	}
	out := decodedPDR{sharedAMBR: len(qerIDs) == 2, id: id, precedence: precedence, source: source, ue: ue, farID: farID, qerID: qerID, urrID: urrID}
	if len(urrIEs) == 2 {
		if out.extraURR, err = urrIEs[1].Uint32(); err != nil || out.extraURR == 0 || out.extraURR == urrID {
			return decodedPDR{}, errors.New("invalid second URR ID")
		}
	}
	if fteids := pfcp.FindAllIEs(pdi, pfcp.IEFTEID); len(fteids) > 1 {
		return decodedPDR{}, errors.New("multiple F-TEIDs in one PDI")
	} else if len(fteids) == 1 {
		fteidIE := fteids[0]
		fteid, err := fteidIE.FTEID()
		if err != nil {
			return decodedPDR{}, err
		}
		out.local = &fteid
	}
	if sdfs := pfcp.FindAllIEs(pdi, pfcp.IESDFFilter); len(sdfs) > 1 {
		return decodedPDR{}, errors.New("multiple SDF Filters in one PDI")
	} else if len(sdfs) == 1 {
		sdf, err := sdfs[0].SDFFilter()
		if err != nil {
			return decodedPDR{}, err
		}
		out.sdf = &sdf
	}
	if removals := pfcp.FindAllIEs(children, pfcp.IEOuterHeaderRemoval); len(removals) > 1 {
		return decodedPDR{}, errors.New("multiple outer-header removals in one PDR")
	} else if len(removals) == 1 {
		removalIE := removals[0]
		removal, err := removalIE.OuterHeaderRemoval()
		if err != nil || out.local == nil || (removal != pfcp.GTPURemoval(out.local.TunnelAddress()) && removal != pfcp.OuterHeaderRemovalGTPUUDPIP) {
			return decodedPDR{}, errors.New("invalid outer-header removal")
		}
		out.removeOuter = true
	}
	return out, nil
}

func exactlyOneIE(ies []pfcp.IE, typ uint16) (pfcp.IE, error) {
	var found pfcp.IE
	for ie := range pfcp.IEsOfType(ies, typ) {
		if found.Type != 0 {
			return pfcp.IE{}, fmt.Errorf("duplicate IE type %d", typ)
		}
		found = ie
	}
	if found.Type == 0 {
		return pfcp.IE{}, pfcp.ErrMissingIE
	}
	return found, nil
}

func decodeFAR(grouped pfcp.IE, parametersType uint16) (decodedFAR, error) {
	children, err := grouped.Children()
	if err != nil {
		return decodedFAR{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEFARID)
	actionIE, actionOK := pfcp.FindIE(children, pfcp.IEApplyAction)
	parametersIE, parametersOK := pfcp.FindIE(children, parametersType)
	if !idOK || !actionOK || !parametersOK {
		return decodedFAR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil {
		return decodedFAR{}, err
	}
	action, err := actionIE.ApplyAction()
	if err != nil || action != pfcp.ApplyForward {
		return decodedFAR{}, errors.New("PGW-U FAR must forward")
	}
	parameters, err := parametersIE.Children()
	if err != nil {
		return decodedFAR{}, err
	}
	destinationIE, ok := pfcp.FindIE(parameters, pfcp.IEDestinationInterface)
	if !ok {
		return decodedFAR{}, pfcp.ErrMissingIE
	}
	destination, err := destinationIE.Interface()
	if err != nil {
		return decodedFAR{}, err
	}
	out := decodedFAR{id: id, destination: destination}
	if _, misplaced := pfcp.FindIE(children, pfcp.IEPFCPSMReqFlags); misplaced {
		return decodedFAR{}, errors.New("PGW-U: PFCPSMReq-Flags outside forwarding parameters")
	}
	flags := pfcp.FindAllIEs(parameters, pfcp.IEPFCPSMReqFlags)
	if len(flags) > 0 {
		bits, err := flags[0].PFCPSMReqFlags()
		if err != nil || len(flags) != 1 || parametersType != pfcp.IEUpdateForwardingParameters || destination != pfcp.InterfaceAccess || bits & ^pfcp.SMReqSendEndMarker != 0 {
			return decodedFAR{}, errors.New("PGW-U: invalid PFCPSMReq-Flags in FAR")
		}
		out.endMarker = bits&pfcp.SMReqSendEndMarker != 0
	}
	for _, ie := range parameters {
		if ie.Type != pfcp.IETransportLevelMarking {
			continue
		}
		if out.mark != 0 || destination != pfcp.InterfaceAccess {
			return decodedFAR{}, errors.New("duplicate or inapplicable GTP transport marking")
		}
		out.mark, err = ie.TransportLevelMarking()
		if err != nil {
			return decodedFAR{}, err
		}
	}
	if outerIE, ok := pfcp.FindIE(parameters, pfcp.IEOuterHeaderCreation); ok {
		outer, err := outerIE.OuterHeaderCreation()
		if err != nil {
			return decodedFAR{}, err
		}
		out.outer = &outer
	}
	return out, nil
}

func decodeQER(grouped pfcp.IE, enterpriseID uint16) (decodedQER, error) {
	children, err := grouped.Children()
	if err != nil {
		return decodedQER{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEQERID)
	gateIE, gateOK := pfcp.FindIE(children, pfcp.IEGateStatus)
	if !idOK || !gateOK {
		return decodedQER{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil {
		return decodedQER{}, err
	}
	uplinkOpen, downlinkOpen, err := gateIE.GateStatus()
	if err != nil {
		return decodedQER{}, err
	}
	out := decodedQER{id: id, uplinkOpen: uplinkOpen, downlinkOpen: downlinkOpen}
	if mbrIE, ok := pfcp.FindIE(children, pfcp.IEMBR); ok {
		uplink, downlink, err := mbrIE.BitRate()
		if err != nil {
			return decodedQER{}, err
		}
		out.uplinkBitrate = uplink * 1000
		out.downlinkBitrate = downlink * 1000
	}
	if metadataIE, ok := pfcp.FindIE(children, pfcp.IEVendorBearerQoS); ok && enterpriseID != 0 {
		metadata, err := metadataIE.VendorBearerQoS()
		if err != nil {
			return decodedQER{}, err
		}
		if metadata.EnterpriseID == enterpriseID {
			out.qci, out.arp = metadata.QCI, metadata.ARP
		}
	}
	return out, nil
}

func aggregateRate(qer decodedQER) (rules.AggregateRate, error) {
	if !qer.uplinkOpen || !qer.downlinkOpen || qer.qci != 0 || qer.arp != 0 || (qer.uplinkBitrate == 0 && qer.downlinkBitrate == 0) {
		return rules.AggregateRate{}, errors.New("APN-AMBR QER requires open gates and a maximum bitrate")
	}
	return rules.AggregateRate{QERID: qer.id, UplinkBPS: qer.uplinkBitrate, DownlinkBPS: qer.downlinkBitrate}, nil
}

func decodeURR(grouped pfcp.IE) (decodedURR, error) {
	children, err := grouped.Children()
	if err != nil {
		return decodedURR{}, err
	}
	idIE, idOK := pfcp.FindIE(children, pfcp.IEURRID)
	methodIE, methodOK := pfcp.FindIE(children, pfcp.IEMeasurementMethod)
	triggersIE, triggersOK := pfcp.FindIE(children, pfcp.IEReportingTriggers)
	thresholdIE, thresholdOK := pfcp.FindIE(children, pfcp.IEVolumeThreshold)
	if !idOK || !methodOK || !triggersOK {
		return decodedURR{}, pfcp.ErrMissingIE
	}
	id, err := idIE.Uint32()
	if err != nil || id == 0 {
		return decodedURR{}, errors.New("invalid URR ID")
	}
	volume, duration, err := methodIE.MeasurementMethod()
	if err != nil {
		return decodedURR{}, err
	}
	triggers, err := triggersIE.ReportingTriggers()
	if err != nil {
		return decodedURR{}, err
	}
	if triggers == 0 || triggers&(pfcp.ReportingTriggerVolumeQuota|pfcp.ReportingTriggerTimeQuota) != 0 {
		return decodeQuotaURR(id, children, triggers, volume, duration)
	}
	if !volume {
		return decodedURR{}, errors.New("PGW-U URR requires volume measurement")
	}
	if !thresholdOK {
		return decodedURR{}, pfcp.ErrMissingIE
	}
	if triggers != pfcp.ReportingTriggerVolumeThreshold {
		return decodedURR{}, errors.New("PGW-U URR supports only telemetry volume-threshold reporting")
	}
	threshold, err := thresholdIE.VolumeThreshold()
	if err != nil || !threshold.HasTotal || threshold.HasUplink || threshold.HasDownlink {
		return decodedURR{}, errors.New("PGW-U URR requires one total-volume threshold")
	}
	return decodedURR{id: id, measureVolume: volume, measureDuration: duration, reportingThreshold: threshold.Total}, nil
}

func (s *Server) applyModifications(candidate *rules.Session, ies []pfcp.IE, plan *markerPlan) error {
	if len(ies) == 0 {
		return errors.New("empty PFCP session modification")
	}
	allowed := map[uint16]struct{}{
		pfcp.IECreatePDR: {}, pfcp.IECreateFAR: {}, pfcp.IECreateQER: {}, pfcp.IECreateURR: {},
		pfcp.IEUpdateFAR: {}, pfcp.IEUpdateQER: {}, pfcp.IEUpdateURR: {},
		pfcp.IERemovePDR: {}, pfcp.IERemoveFAR: {}, pfcp.IERemoveQER: {}, pfcp.IERemoveURR: {},
	}
	for _, ie := range ies {
		if _, ok := allowed[ie.Type]; !ok {
			return fmt.Errorf("unsupported PFCP session modification IE %d", ie.Type)
		}
	}
	if len(pfcp.FindAllIEs(ies, pfcp.IEUpdatePDR)) != 0 {
		return errors.New("Update PDR is unsupported; replace the dedicated bearer rules atomically")
	}
	if err := removeDedicatedBearers(candidate, ies); err != nil {
		return err
	}
	created, err := s.decodeCreatedDedicatedBearers(candidate, ies)
	if err != nil {
		return err
	}
	candidate.DedicatedBearers = append(candidate.DedicatedBearers, created...)
	if err := s.applyFARUpdates(candidate, pfcp.FindAllIEs(ies, pfcp.IEUpdateFAR), plan); err != nil {
		return err
	}
	if err := s.applyQERUpdates(candidate, pfcp.FindAllIEs(ies, pfcp.IEUpdateQER)); err != nil {
		return err
	}
	if err := applyURRUpdates(candidate, pfcp.FindAllIEs(ies, pfcp.IEUpdateURR)); err != nil {
		return err
	}
	return nil
}

func removeDedicatedBearers(candidate *rules.Session, ies []pfcp.IE) error {
	pdrs, err := removedPDRIDs(pfcp.FindAllIEs(ies, pfcp.IERemovePDR))
	if err != nil {
		return err
	}
	fars, err := removedUint32IDs(pfcp.FindAllIEs(ies, pfcp.IERemoveFAR), pfcp.IEFARID)
	if err != nil {
		return err
	}
	qers, err := removedUint32IDs(pfcp.FindAllIEs(ies, pfcp.IERemoveQER), pfcp.IEQERID)
	if err != nil {
		return err
	}
	urrs, err := removedUint32IDs(pfcp.FindAllIEs(ies, pfcp.IERemoveURR), pfcp.IEURRID)
	if err != nil {
		return err
	}
	if len(pdrs)+len(fars)+len(qers)+len(urrs) == 0 {
		return nil
	}
	kept := make([]rules.Bearer, 0, len(candidate.DedicatedBearers))
	for _, bearer := range candidate.DedicatedBearers {
		touched := fars[bearer.UplinkFARID] || fars[bearer.DownlinkFARID] || qers[bearer.QERID] || urrs[bearer.URRID]
		for _, filter := range bearer.Filters {
			touched = touched || pdrs[filter.PDRID]
		}
		if !touched {
			kept = append(kept, bearer)
			continue
		}
		if !fars[bearer.UplinkFARID] || !fars[bearer.DownlinkFARID] || !qers[bearer.QERID] || !urrs[bearer.URRID] {
			return fmt.Errorf("dedicated bearer QER %d removal is incomplete", bearer.QERID)
		}
		for _, filter := range bearer.Filters {
			if !pdrs[filter.PDRID] {
				return fmt.Errorf("dedicated bearer QER %d PDR removal is incomplete", bearer.QERID)
			}
			delete(pdrs, filter.PDRID)
		}
		delete(fars, bearer.UplinkFARID)
		delete(fars, bearer.DownlinkFARID)
		delete(qers, bearer.QERID)
		delete(urrs, bearer.URRID)
	}
	if len(pdrs)+len(fars)+len(qers)+len(urrs) != 0 {
		return errors.New("remove operation references an unknown or default-bearer rule")
	}
	candidate.DedicatedBearers = kept
	return nil
}

func removedPDRIDs(grouped []pfcp.IE) (map[uint16]bool, error) {
	out := make(map[uint16]bool, len(grouped))
	for _, ie := range grouped {
		children, err := ie.Children()
		if err != nil {
			return nil, err
		}
		idIE, err := exactlyOneIE(children, pfcp.IEPDRID)
		if err != nil {
			return nil, err
		}
		id, err := idIE.PDRID()
		if err != nil {
			return nil, err
		}
		if out[id] {
			return nil, fmt.Errorf("duplicate removed PDR %d", id)
		}
		out[id] = true
	}
	return out, nil
}

func removedUint32IDs(grouped []pfcp.IE, idType uint16) (map[uint32]bool, error) {
	out := make(map[uint32]bool, len(grouped))
	for _, ie := range grouped {
		children, err := ie.Children()
		if err != nil {
			return nil, err
		}
		idIE, err := exactlyOneIE(children, idType)
		if err != nil {
			return nil, err
		}
		id, err := idIE.Uint32()
		if err != nil {
			return nil, err
		}
		if out[id] {
			return nil, fmt.Errorf("duplicate removed rule %d", id)
		}
		out[id] = true
	}
	return out, nil
}

func (s *Server) decodeCreatedDedicatedBearers(candidate *rules.Session, ies []pfcp.IE) ([]rules.Bearer, error) {
	pdrIEs := pfcp.FindAllIEs(ies, pfcp.IECreatePDR)
	farIEs := pfcp.FindAllIEs(ies, pfcp.IECreateFAR)
	qerIEs := pfcp.FindAllIEs(ies, pfcp.IECreateQER)
	urrIEs := pfcp.FindAllIEs(ies, pfcp.IECreateURR)
	if len(pdrIEs)+len(farIEs)+len(qerIEs)+len(urrIEs) == 0 {
		return nil, nil
	}
	if len(pdrIEs) == 0 || len(farIEs) == 0 || len(qerIEs) == 0 || len(urrIEs) == 0 {
		return nil, errors.New("creating a dedicated bearer requires PDR, FAR, QER, and URR rules")
	}
	existingPDR, existingFAR, existingQER, existingURR := sessionRuleIDs(*candidate)
	pdrs := make([]decodedPDR, 0, len(pdrIEs))
	seenPDR := make(map[uint16]struct{})
	for _, ie := range pdrIEs {
		pdr, err := decodePDR(ie)
		if err != nil {
			return nil, err
		}
		if pdr.sharedAMBR && candidate.APNAMBR.QERID == 0 {
			return nil, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEQERID, "dedicated bearer references absent APN-AMBR QER")
		}
		if _, exists := existingPDR[pdr.id]; exists {
			return nil, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.id), "PDR %d already exists", pdr.id)
		}
		if _, duplicate := seenPDR[pdr.id]; duplicate {
			return nil, pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(pdr.id), pfcp.IEPDRID, "duplicate PDR %d", pdr.id)
		}
		seenPDR[pdr.id] = struct{}{}
		pdrs = append(pdrs, pdr)
	}
	fars := make(map[uint32]decodedFAR)
	for _, ie := range farIEs {
		far, err := decodeFAR(ie, pfcp.IEForwardingParameters)
		if err != nil {
			return nil, err
		}
		if _, exists := existingFAR[far.id]; exists {
			return nil, pfcp.RuleErrorf(pfcp.RuleFAR, far.id, "FAR %d already exists", far.id)
		}
		if _, duplicate := fars[far.id]; duplicate {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleFAR, far.id, pfcp.IEFARID, "duplicate FAR %d", far.id)
		}
		fars[far.id] = far
	}
	qers := make(map[uint32]decodedQER)
	for _, ie := range qerIEs {
		qer, err := decodeQER(ie, s.config.EnterpriseID)
		if err != nil {
			return nil, err
		}
		if _, exists := existingQER[qer.id]; exists {
			return nil, pfcp.RuleErrorf(pfcp.RuleQER, qer.id, "QER %d already exists", qer.id)
		}
		if _, duplicate := qers[qer.id]; duplicate {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleQER, qer.id, pfcp.IEQERID, "duplicate QER %d", qer.id)
		}
		qers[qer.id] = qer
	}
	urrs := make(map[uint32]decodedURR)
	for _, ie := range urrIEs {
		urr, err := decodeURR(ie)
		if err != nil {
			return nil, err
		}
		if _, exists := existingURR[urr.id]; exists {
			return nil, pfcp.RuleErrorf(pfcp.RuleURR, urr.id, "URR %d already exists", urr.id)
		}
		if _, duplicate := urrs[urr.id]; duplicate {
			return nil, pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEURRID, "duplicate URR %d", urr.id)
		}
		if urr.quota != nil {
			return nil, pfcp.RuleErrorf(pfcp.RuleURR, urr.id, "quota URR %d can only be created with the session", urr.id)
		}
		urrs[urr.id] = urr
	}
	quotas := make(map[uint32]bool, len(candidate.QuotaURRs))
	for _, q := range candidate.QuotaURRs {
		quotas[q.URRID] = true
	}
	if err := classifyURRs(pdrs, urrs, quotas); err != nil {
		return nil, err
	}
	return s.compileDedicatedOnly(pfcp.UEIPAddress{IPv4: candidate.UEIPv4, IPv6Prefix: candidate.UEIPv6Prefix}, pdrs, fars, qers, urrs)
}

func unreferencedRules(fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR, usedFAR, usedQER, usedURR map[uint32]struct{}) error {
	if err := unreferencedRule(pfcp.RuleFAR, fars, usedFAR); err != nil {
		return err
	}
	if err := unreferencedRule(pfcp.RuleQER, qers, usedQER); err != nil {
		return err
	}
	return unreferencedRule(pfcp.RuleURR, urrs, usedURR)
}

func unreferencedRule[T any](typ pfcp.RuleType, rules map[uint32]T, used map[uint32]struct{}) error {
	if len(rules) != len(used) {
		for id := range rules {
			if _, ok := used[id]; !ok {
				return pfcp.RuleErrorf(typ, id, "unreferenced rule type %d ID %d", typ, id)
			}
		}
	}
	return nil
}

func (s *Server) compileDedicatedOnly(ue pfcp.UEIPAddress, pdrs []decodedPDR, fars map[uint32]decodedFAR, qers map[uint32]decodedQER, urrs map[uint32]decodedURR) ([]rules.Bearer, error) {
	groups := make(map[bearerGroupKey]*decodedBearerGroup)
	usedFAR, usedQER, usedURR := make(map[uint32]struct{}), make(map[uint32]struct{}), make(map[uint32]struct{})
	for _, pdr := range pdrs {
		far, err := pdr.referencedFAR(fars, qers, urrs)
		if err != nil {
			return nil, err
		}
		if pdr.ue.IPv4.Unmap() != ue.IPv4.Unmap() || pdr.ue.IPv6Prefix != ue.IPv6Prefix || pdr.sdf == nil {
			return nil, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.id), "created PDR %d must use the session UE address and an SDF Filter", pdr.id)
		}
		if err := s.validatePDRTopology(pdr, far); err != nil {
			return nil, pfcp.RuleErrorf(pfcp.RulePDR, uint32(pdr.id), "PDR %d: %w", pdr.id, err)
		}
		key := bearerGroupKey{qerID: pdr.qerID, urrID: pdr.urrID, sharedAMBR: pdr.sharedAMBR, quotaURR: pdr.quotaURR}
		group := groups[key]
		if group == nil {
			group = &decodedBearerGroup{key: key}
			groups[key] = group
		}
		if pdr.source == pfcp.InterfaceAccess {
			group.uplink = append(group.uplink, pdr)
		} else {
			group.downlink = append(group.downlink, pdr)
		}
		usedFAR[pdr.farID], usedQER[pdr.qerID], usedURR[pdr.urrID] = struct{}{}, struct{}{}, struct{}{}
	}
	if err := unreferencedRules(fars, qers, urrs, usedFAR, usedQER, usedURR); err != nil {
		return nil, err
	}
	out := make([]rules.Bearer, 0, len(groups))
	for _, group := range groups {
		if len(group.uplink) == 0 || len(group.downlink) == 0 {
			return nil, fmt.Errorf("created bearer QER %d is missing one direction", group.key.qerID)
		}
		bearer, err := compileDedicatedBearer(*group, ue, fars, qers, urrs)
		if err != nil {
			return nil, err
		}
		if err := s.normalizeDedicatedUserPlane(&bearer); err != nil {
			return nil, err
		}
		out = append(out, bearer)
	}
	return out, nil
}

func sessionRuleIDs(session rules.Session) (map[uint16]struct{}, map[uint32]struct{}, map[uint32]struct{}, map[uint32]struct{}) {
	pdrs, fars, qers, urrs := make(map[uint16]struct{}), make(map[uint32]struct{}), make(map[uint32]struct{}), make(map[uint32]struct{})
	uplinkPDR, downlinkPDR := session.UplinkPDRID, session.DownlinkPDRID
	uplinkFAR, downlinkFAR := session.UplinkFARID, session.DownlinkFARID
	if uplinkPDR == 0 && downlinkPDR == 0 {
		uplinkPDR, downlinkPDR = 1, 2
	}
	if uplinkFAR == 0 && downlinkFAR == 0 {
		uplinkFAR, downlinkFAR = 1, 2
	}
	pdrs[uplinkPDR], pdrs[downlinkPDR] = struct{}{}, struct{}{}
	fars[uplinkFAR], fars[downlinkFAR] = struct{}{}, struct{}{}
	if session.APNAMBR.QERID != 0 {
		qers[session.APNAMBR.QERID] = struct{}{}
	}
	if session.QERID != 0 {
		qers[session.QERID] = struct{}{}
	}
	if session.URRID != 0 {
		urrs[session.URRID] = struct{}{}
	}
	for _, quota := range session.QuotaURRs {
		urrs[quota.URRID] = struct{}{}
	}
	for _, bearer := range session.DedicatedBearers {
		for _, filter := range bearer.Filters {
			pdrs[filter.PDRID] = struct{}{}
		}
		fars[bearer.UplinkFARID], fars[bearer.DownlinkFARID] = struct{}{}, struct{}{}
		qers[bearer.QERID], urrs[bearer.URRID] = struct{}{}, struct{}{}
	}
	return pdrs, fars, qers, urrs
}

func (s *Server) applyFARUpdates(candidate *rules.Session, updates []pfcp.IE, plan *markerPlan) error {
	seen := make(map[uint32]struct{})
	for _, update := range updates {
		far, err := decodeFAR(update, pfcp.IEUpdateForwardingParameters)
		if err != nil {
			return err
		}
		if _, duplicate := seen[far.id]; duplicate {
			return pfcp.RuleIEErrorf(pfcp.RuleFAR, far.id, pfcp.IEFARID, "duplicate updated FAR %d", far.id)
		}
		seen[far.id] = struct{}{}
		if far.destination != pfcp.InterfaceAccess || far.outer == nil || !pfcp.SameEndpointFamily(s.config.UserIP, far.outer.TunnelAddress()) {
			return fmt.Errorf("updated FAR %d is not a downlink access tunnel", far.id)
		}
		if far.endMarker {
			if err := s.planEndMarker(plan, far); err != nil {
				return err
			}
		}
		defaultDownlink := candidate.DownlinkFARID
		if defaultDownlink == 0 {
			defaultDownlink = 2
		}
		if far.id == defaultDownlink {
			if far.mark != 0 {
				candidate.DownlinkMark = far.mark
			}
			candidate.Remote = rules.Tunnel{TEID: far.outer.TEID, IP: far.outer.TunnelAddress()}
			continue
		}
		found := false
		for index := range candidate.DedicatedBearers {
			if candidate.DedicatedBearers[index].DownlinkFARID == far.id {
				if far.mark != 0 {
					candidate.DedicatedBearers[index].DownlinkMark = far.mark
				}
				candidate.DedicatedBearers[index].Remote = rules.Tunnel{TEID: far.outer.TEID, IP: far.outer.TunnelAddress()}
				found = true
				break
			}
		}
		if !found {
			return pfcp.RuleIEErrorf(pfcp.RuleFAR, far.id, pfcp.IEFARID, "unknown downlink FAR %d", far.id)
		}
	}
	return nil
}

func (s *Server) applyQERUpdates(candidate *rules.Session, updates []pfcp.IE) error {
	seen := make(map[uint32]struct{})
	for _, update := range updates {
		qer, err := decodeQER(update, s.config.EnterpriseID)
		if err != nil {
			return err
		}
		if _, duplicate := seen[qer.id]; duplicate {
			return pfcp.RuleIEErrorf(pfcp.RuleQER, qer.id, pfcp.IEQERID, "duplicate updated QER %d", qer.id)
		}
		seen[qer.id] = struct{}{}
		if qer.id == candidate.APNAMBR.QERID && candidate.APNAMBR.QERID != 0 {
			aggregate, err := aggregateRate(qer)
			if err != nil {
				return err
			}
			candidate.APNAMBR = aggregate
			continue
		}
		if qer.id == candidate.QERID {
			candidate.UplinkGateOpen, candidate.DownlinkGateOpen = qer.uplinkOpen, qer.downlinkOpen
			candidate.MaxUplinkBitsPerSecond, candidate.MaxDownlinkBitsPerSecond = qer.uplinkBitrate, qer.downlinkBitrate
			continue
		}
		found := false
		for index := range candidate.DedicatedBearers {
			bearer := &candidate.DedicatedBearers[index]
			if bearer.QERID != qer.id {
				continue
			}
			bearer.UplinkGateOpen, bearer.DownlinkGateOpen = qer.uplinkOpen, qer.downlinkOpen
			bearer.MaxUplinkBitsPerSecond, bearer.MaxDownlinkBitsPerSecond = qer.uplinkBitrate, qer.downlinkBitrate
			if qer.qci != 0 {
				bearer.QCI, bearer.ARP = qer.qci, qer.arp
			}
			found = true
			break
		}
		if !found {
			return pfcp.RuleIEErrorf(pfcp.RuleQER, qer.id, pfcp.IEQERID, "unknown QER %d", qer.id)
		}
	}
	return nil
}

func applyURRUpdates(candidate *rules.Session, updates []pfcp.IE) error {
	seen := make(map[uint32]struct{})
	for _, update := range updates {
		urr, err := decodeURR(update)
		if err != nil {
			return err
		}
		if _, duplicate := seen[urr.id]; duplicate {
			return pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEURRID, "duplicate updated URR %d", urr.id)
		}
		seen[urr.id] = struct{}{}
		if index := slices.IndexFunc(candidate.QuotaURRs, func(q rules.QuotaURR) bool { return q.URRID == urr.id }); index >= 0 {
			// TS 29.244 clause 5.2.2.2: a new quota or threshold applies
			// from now; the generation restarts its counting.
			if urr.quota == nil {
				return pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEReportingTriggers, "quota URR %d updated without a quota trigger", urr.id)
			}
			updated := *urr.quota
			updated.Generation = candidate.QuotaURRs[index].Generation + 1
			candidate.QuotaURRs[index] = updated
			continue
		}
		if urr.quota != nil {
			return pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEReportingTriggers, "URR %d cannot become a quota URR", urr.id)
		}
		if urr.id == candidate.URRID {
			candidate.MeasureVolume, candidate.MeasureDuration, candidate.UsageReportingThreshold = urr.measureVolume, urr.measureDuration, urr.reportingThreshold
			continue
		}
		found := false
		for index := range candidate.DedicatedBearers {
			bearer := &candidate.DedicatedBearers[index]
			if bearer.URRID != urr.id {
				continue
			}
			bearer.MeasureVolume, bearer.MeasureDuration, bearer.UsageReportingThreshold = urr.measureVolume, urr.measureDuration, urr.reportingThreshold
			found = true
			break
		}
		if !found {
			return pfcp.RuleIEErrorf(pfcp.RuleURR, urr.id, pfcp.IEURRID, "unknown URR %d", urr.id)
		}
	}
	return nil
}

func (s *Server) allocateSEID() (uint64, error) {
	for attempt := 0; attempt < 256; attempt++ {
		var raw [8]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return 0, err
		}
		seid := binary.BigEndian.Uint64(raw[:])
		if seid != 0 {
			if _, exists := s.store.FindByUPSEID(seid); !exists {
				return seid, nil
			}
		}
	}
	return 0, errors.New("pgwu PFCP: SEID allocation exhausted")
}

func (s *Server) allowed(peer netip.Addr) bool {
	for _, allowed := range s.config.AllowedCP {
		if peer == allowed {
			return true
		}
	}
	return false
}

func (s *Server) owns(peer netip.AddrPort, upSEID uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	owner, ok := s.sessionOwner[upSEID]
	return ok && owner == peer
}

// A purge qualifies for cold replay only if every entry belonged to the
// source socket which established this association and every delete committed.
func (s *Server) purgePeerSessions(peer netip.Addr, remember bool) (purged int, complete bool, inventory *rebuildInventory) {
	endpoint := s.bindings[peer].endpoint
	sameOwner := endpoint.IsValid()
	s.mu.RLock()
	ids := make([]uint64, 0)
	for upSEID, owner := range s.sessionOwner {
		if owner.Addr() == peer {
			sameOwner = sameOwner && owner == endpoint
			ids = append(ids, upSEID)
		}
	}
	s.mu.RUnlock()
	if remember && sameOwner {
		inventory = s.reserveRebuild(peer, len(ids))
	}
	complete = true
	for _, upSEID := range ids {
		if current, ok := s.store.FindByUPSEID(upSEID); ok {
			if s.store.Delete(upSEID, current.Revision) != nil {
				complete = false
				continue
			}
			if inventory != nil {
				inventory.paths[current.CPSEID] = pathOf(current)
			}
			purged++
		}
		s.mu.Lock()
		delete(s.sessionOwner, upSEID)
		s.mu.Unlock()
	}
	if !complete {
		inventory = nil
	}
	return purged, complete, inventory
}

func (s *Server) beginReconciliation(peer netip.Addr) {
	peer = peer.Unmap()
	s.mu.Lock()
	pending := make(map[uint64]struct{})
	for upSEID, owner := range s.sessionOwner {
		if owner.Addr().Unmap() == peer {
			pending[upSEID] = struct{}{}
		}
	}
	s.reconcilePending[peer] = pending
	s.mu.Unlock()
}

func (s *Server) completeReconciliation(peer netip.Addr) (int, bool) {
	peer = peer.Unmap()
	s.mu.RLock()
	pending := s.reconcilePending[peer]
	ids := make([]uint64, 0, len(pending))
	for upSEID := range pending {
		ids = append(ids, upSEID)
	}
	s.mu.RUnlock()
	purged := 0
	complete := true
	for _, upSEID := range ids {
		if current, ok := s.store.FindByUPSEID(upSEID); ok {
			if s.store.Delete(upSEID, current.Revision) != nil {
				complete = false
				continue
			}
			purged++
		}
		s.mu.Lock()
		delete(s.sessionOwner, upSEID)
		delete(s.reconcilePending[peer], upSEID)
		s.mu.Unlock()
	}
	if !complete {
		return purged, false
	}
	s.mu.Lock()
	delete(s.reconcilePending, peer)
	s.mu.Unlock()
	return purged, s.associations.Complete(peer)
}

func (s *Server) associationLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.sweepAssociations()
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) sweepAssociations() {
	s.recoveryMu.Lock()
	defer s.recoveryMu.Unlock()
	for _, transition := range s.associations.Sweep() {
		switch transition.To {
		case pfcpassociation.StateGrace:
			s.graceEntries.Add(1)
		case pfcpassociation.StateUnavailable:
			purged, _, inventory := s.purgePeerSessions(transition.Peer, true)
			binding := s.bindings[transition.Peer]
			binding.rebuild = inventory
			s.bindings[transition.Peer] = binding
			s.staleSessionsPurged.Add(uint64(purged))
			s.graceExpirations.Add(1)
			s.mu.Lock()
			delete(s.reconcilePending, transition.Peer)
			s.mu.Unlock()
		}
	}
}

// WithReconciledUserPlane executes a short datagram operation only after all
// controllers sharing this user plane have completed their replay.
func (s *Server) WithReconciledUserPlane(send func(uint64)) {
	if !s.recoveryMu.TryRLock() {
		return
	}
	defer s.recoveryMu.RUnlock()
	s.associations.WithReconciled(s.config.AllowedCP, send)
}

// decodeQuotaURR reads an online-charging URR (TS 29.244 tables 7.5.2.4-1
// and 7.5.4.4-1): Volume Quota and Time Quota stop forwarding when used up;
// Volume Threshold and Time Threshold report earlier. Without a quota the
// URR only measures.
func decodeQuotaURR(id uint32, children []pfcp.IE, triggers uint32, volume, duration bool) (decodedURR, error) {
	const allowed = pfcp.ReportingTriggerVolumeThreshold | pfcp.ReportingTriggerTimeThreshold | pfcp.ReportingTriggerVolumeQuota | pfcp.ReportingTriggerTimeQuota
	if triggers&^allowed != 0 {
		return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IEReportingTriggers, "unsupported quota URR reporting triggers 0x%x", triggers)
	}
	for _, kind := range []uint16{pfcp.IEURRID, pfcp.IEMeasurementMethod, pfcp.IEReportingTriggers, pfcp.IEVolumeQuota, pfcp.IETimeQuota, pfcp.IEVolumeThreshold, pfcp.IETimeThreshold} {
		if len(pfcp.FindAllIEs(children, kind)) > 1 {
			return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, kind, "duplicate quota rule IE %d", kind)
		}
	}
	quota := rules.QuotaURR{URRID: id, Generation: 1}
	if ie, ok := pfcp.FindIE(children, pfcp.IEVolumeQuota); ok {
		if !volume || triggers&pfcp.ReportingTriggerVolumeQuota == 0 {
			return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IEVolumeQuota, "volume quota needs volume measurement and the VOLQU trigger")
		}
		value, err := ie.VolumeQuota()
		if err != nil {
			return decodedURR{}, err
		}
		quota.HasVolumeQuota, quota.VolumeQuota = value.HasTotal, value.Total
		quota.HasUplinkQuota, quota.UplinkQuota = value.HasUplink, value.Uplink
		quota.HasDownlinkQuota, quota.DownlinkQuota = value.HasDownlink, value.Downlink
	}
	if ie, ok := pfcp.FindIE(children, pfcp.IETimeQuota); ok {
		if !duration || triggers&pfcp.ReportingTriggerTimeQuota == 0 {
			return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IETimeQuota, "time quota needs the TIMQU trigger")
		}
		value, err := ie.TimeQuota()
		if err != nil {
			return decodedURR{}, err
		}
		quota.HasTimeQuota, quota.TimeQuota = true, value
	}
	if ie, ok := pfcp.FindIE(children, pfcp.IEVolumeThreshold); ok {
		value, err := ie.VolumeThreshold()
		if err != nil || !value.HasTotal || value.HasUplink || value.HasDownlink || !volume || triggers&pfcp.ReportingTriggerVolumeThreshold == 0 {
			return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IEVolumeThreshold, "quota URR needs one total volume threshold with VOLTH")
		}
		quota.VolumeThreshold = value.Total
	}
	if ie, ok := pfcp.FindIE(children, pfcp.IETimeThreshold); ok {
		value, err := ie.TimeThreshold()
		if err != nil || !duration || triggers&pfcp.ReportingTriggerTimeThreshold == 0 {
			return decodedURR{}, pfcp.RuleIEErrorf(pfcp.RuleURR, id, pfcp.IETimeThreshold, "time threshold needs the TIMTH trigger")
		}
		quota.TimeThreshold = value
	}
	if quota.HasVolumeQuota && quota.VolumeThreshold > quota.VolumeQuota || quota.HasTimeQuota && quota.TimeThreshold > quota.TimeQuota {
		return decodedURR{}, pfcp.RuleErrorf(pfcp.RuleURR, id, "quota URR %d threshold exceeds its quota", id)
	}
	return decodedURR{id: id, measureVolume: volume, measureDuration: duration, quota: &quota}, nil
}
