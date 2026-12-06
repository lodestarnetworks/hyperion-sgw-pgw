// Package pfcpclient implements the SGW-C side of the 3GPP Sxa interface.
package pfcpclient

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/keyedlock"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	ErrNotAssociated = errors.New("sgwc PFCP: SGW-U is not associated")
	ErrRejected      = errors.New("sgwc PFCP: request rejected")
	ErrPeerRestarted = errors.New("sgwc PFCP: SGW-U recovery timestamp changed")
)

type Config struct {
	OnPathReport              func(peer netip.Addr, recovered bool)
	QCIDSCP                   pfcp.QCIDSCP
	Listen                    netip.AddrPort
	Advertise                 netip.Addr
	Remote                    netip.AddrPort
	StartedAt                 time.Time
	ReportQueueSize           int
	EnterpriseID              uint16
	MMENotificationDelay      bool
	DownlinkNotificationDelay time.Duration
	UsageReportingThreshold   uint64
	UsageLedger               usagereport.LedgerConfig
	Transport                 pfcptransport.Config
	// OnUsage, when set, receives each usage report once, after the ledger
	// accepted it: from Session Report Requests, Query URR responses and
	// the final reports of a Session Deletion Response (TS 29.244 clause
	// 5.2.2). It must not block.
	OnUsage func(cpSEID uint64, reports []usagereport.Report)
	// LoadControl announces LOAD and OVRL in CP Function Features so the
	// SGW-U reports its load and overload (TS 29.244 clauses 6.2.3, 6.2.4).
	LoadControl bool
}

type Tunnel struct {
	TEID uint32
	IP   netip.Addr
}

// RuleIDs identifies the pair of PDRs/FARs and QER owned by one EPS bearer.
// IDs are scoped to a PFCP session.
type RuleIDs struct {
	UplinkPDR   uint16
	DownlinkPDR uint16
	UplinkFAR   uint32
	DownlinkFAR uint32
	QER         uint32
	URR         uint32
}

var DefaultRuleIDs = RuleIDs{
	UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1,
}

type Bitrate struct{ Uplink, Downlink uint64 }

type BearerPlan struct {
	Rules                RuleIDs
	AccessLocal          Tunnel
	CoreLocal            Tunnel
	CoreRemote           Tunnel
	AccessRemote         *Tunnel
	UplinkBitrate        uint64
	DownlinkBitrate      uint64
	Guaranteed           Bitrate
	QCI                  uint8
	ARP                  uint8
	PreemptionCapable    bool
	PreemptionVulnerable bool
}

type Establishment struct {
	CPSEID  uint64
	PDNType uint8
	// A GTP-based relocation may carry neither PDN Type nor PAA on S11.
	OmitPDNType          bool
	AccessLocal          Tunnel
	CoreLocal            Tunnel
	CoreRemote           Tunnel
	AccessRemote         *Tunnel
	UplinkBitrate        uint64
	DownlinkBitrate      uint64
	Guaranteed           Bitrate
	QCI                  uint8
	ARP                  uint8
	PreemptionCapable    bool
	PreemptionVulnerable bool
	AdditionalBearers    []BearerPlan
}

type Session struct {
	CPSEID       uint64
	UPSEID       uint64
	BARID        uint8
	AccessLocal  Tunnel
	CoreLocal    Tunnel
	CoreRemote   Tunnel
	AccessRemote *Tunnel
}

type Association struct {
	NodeAddress  netip.Addr
	NodeFQDN     string
	RecoveryTime time.Time
	Established  time.Time
	LastSeen     time.Time
}

type DownlinkReport struct {
	CPSEID uint64
	PDRID  uint16
}

// ErrorIndication identifies the downlink tunnel reported by the associated SGW-U.
type ErrorIndication struct {
	CPSEID uint64
	UPSEID uint64
	Remote Tunnel
}

type Client struct {
	// Serialize destructive access-tunnel updates with the PFCP recovery epoch.
	errorGate         sync.RWMutex
	reconciled        bool
	onErrorIndication func(context.Context, ErrorIndication) error

	config   Config
	endpoint *pfcptransport.Endpoint

	mu           sync.RWMutex
	association  *Association
	lastRecovery time.Time
	upSEIDByCP   map[uint64]uint64
	reports      chan DownlinkReport
	// A Query URR must deliver its delta before deletion closes the CDR
	// and retires the ledger. Reconciliation may replace this CP-SEID's
	// UP-SEID, so it participates in the same exact-key ordering.
	usageTransactions         keyedlock.Set
	usageLedger               *usagereport.Ledger
	usageLedgerRemoveFailures atomic.Uint64
	// immediateUsageFailures counts response usage reports (Query URR,
	// Session Deletion) that could not be decoded or recorded.
	immediateUsageFailures atomic.Uint64
	pathFailureReports     atomic.Uint64
	pathRecoveryReports    atomic.Uint64
	load                   loadState
	shared                 *Shared // nil when the client owns its endpoint
}

func New(config Config) (*Client, error) { return newClient(config, nil) }

func newClient(config Config, shared *Shared) (*Client, error) {
	if shared != nil {
		config.Listen = shared.LocalAddr()
	}
	if err := config.QCIDSCP.Validate(); err != nil {
		return nil, err
	}
	if !pfcp.SameEndpointFamily(config.Listen.Addr(), config.Advertise) || !pfcp.SameEndpointFamily(config.Advertise, config.Remote.Addr()) || config.Remote.Port() == 0 {
		return nil, errors.New("sgwc PFCP: listen, advertise and remote require unicast addresses in one family and a non-zero remote port")
	}
	if config.EnterpriseID == 10415 {
		return nil, errors.New("sgwc PFCP: enterprise ID 10415 is reserved for 3GPP")
	}
	if _, err := pfcp.NewDownlinkDataNotificationDelayIE(config.DownlinkNotificationDelay); err != nil {
		return nil, fmt.Errorf("sgwc PFCP: %w", err)
	}
	config.Advertise = config.Advertise.Unmap()
	config.Remote = netip.AddrPortFrom(config.Remote.Addr().Unmap(), config.Remote.Port())
	if config.StartedAt.IsZero() {
		config.StartedAt = time.Now().UTC()
	}
	if config.ReportQueueSize < 0 {
		return nil, errors.New("sgwc PFCP: invalid downlink report queue size")
	}
	if config.ReportQueueSize == 0 {
		config.ReportQueueSize = 1024
	}
	if config.UsageReportingThreshold == 0 {
		config.UsageReportingThreshold = 1 << 30
	}
	usageLedger, err := usagereport.OpenLedger(config.UsageLedger)
	if err != nil {
		return nil, fmt.Errorf("sgwc PFCP: open usage-report ledger: %w", err)
	}
	client := &Client{
		config: config, upSEIDByCP: make(map[uint64]uint64),
		reports: make(chan DownlinkReport, config.ReportQueueSize), usageLedger: usageLedger,
	}
	if shared != nil {
		client.endpoint, client.shared = shared.endpoint, shared
		if err := shared.register(client); err != nil {
			return nil, errors.Join(err, usageLedger.Close())
		}
		return client, nil
	}
	endpoint, err := pfcptransport.Listen(config.Listen, client.handle, config.Transport)
	if err != nil {
		return nil, errors.Join(err, usageLedger.Close())
	}
	client.endpoint = endpoint
	return client, nil
}

// Serve runs the client's own endpoint. A client on a Shared endpoint waits
// for ctx; the Shared endpoint is served once by its owner.
func (c *Client) Serve(ctx context.Context) error {
	if c.shared != nil {
		<-ctx.Done()
		return nil
	}
	return c.endpoint.Serve(ctx)
}

func (c *Client) Close() error {
	if c.shared != nil {
		c.shared.unregister(c)
		return c.usageLedger.Close()
	}
	return errors.Join(c.endpoint.Close(), c.usageLedger.Close())
}

func (c *Client) LocalAddr() netip.AddrPort {
	return c.endpoint.LocalAddr()
}

func (c *Client) TransportCounters() pfcptransport.Counters {
	return c.endpoint.Counters()
}

func (c *Client) SetErrorIndicationHandler(handler func(context.Context, ErrorIndication) error) {
	c.errorGate.Lock()
	defer c.errorGate.Unlock()
	c.onErrorIndication = handler
}

func (c *Client) Reports() <-chan DownlinkReport { return c.reports }

func (c *Client) UsageLedgerStats() usagereport.LedgerStats { return c.usageLedger.Stats() }

func (c *Client) UsageLedgerRemoveFailures() uint64 { return c.usageLedgerRemoveFailures.Load() }

// ImmediateUsageFailures counts Query URR and Session Deletion usage reports
// that could not be decoded or recorded; that usage is missing from SGW-CDRs.
func (c *Client) ImmediateUsageFailures() uint64 { return c.immediateUsageFailures.Load() }

// acceptResponseUsage records the Usage Report IEs of a Session Modification
// or Deletion Response and hands the new ones to OnUsage.
func (c *Client) acceptResponseUsage(cpSEID uint64, ies []pfcp.IE, container uint16) []usagereport.Report {
	grouped := pfcp.FindAllIEs(ies, container)
	if len(grouped) == 0 {
		return nil
	}
	c.mu.RLock()
	association := c.association
	c.mu.RUnlock()
	if association == nil {
		c.immediateUsageFailures.Add(1)
		return nil
	}
	reports := make([]usagereport.Report, 0, len(grouped))
	for _, ie := range grouped {
		report, err := usagereport.Decode(cpSEID, ie)
		if err != nil {
			c.immediateUsageFailures.Add(1)
			return nil
		}
		reports = append(reports, report)
	}
	result, err := c.usageLedger.Accept(association.RecoveryTime, reports)
	if err != nil {
		c.immediateUsageFailures.Add(1)
		return nil
	}
	if len(result.Reports) != 0 && c.config.OnUsage != nil {
		c.config.OnUsage(cpSEID, result.Reports)
	}
	return result.Reports
}

// A threshold report can be retransmitted in the final response while its
// original Session Report Request is still being processed. Deliver it or
// drop its duplicate before the ledger and CDR are retired (TS 29.244 5.2.2).
func (c *Client) acceptPushedUsage(cpSEID, upSEID uint64, association *Association, reports []usagereport.Report) uint8 {
	unlock := c.usageTransactions.Lock(cpSEID)
	defer unlock()
	c.mu.RLock()
	active := c.association != nil && c.association.RecoveryTime.Equal(association.RecoveryTime) && c.upSEIDByCP[cpSEID] == upSEID
	c.mu.RUnlock()
	if !active {
		return pfcp.CauseSessionNotFound
	}
	result, err := c.usageLedger.Accept(association.RecoveryTime, reports)
	if err != nil {
		return pfcp.CauseSystemFailure
	}
	if len(result.Reports) != 0 && c.config.OnUsage != nil {
		c.config.OnUsage(cpSEID, result.Reports)
	}
	return pfcp.CauseRequestAccepted
}

// QueryUsage asks the SGW-U for the usage of the given URRs since their last
// reports (all URRs of the session when none is given), with Query URR in a
// Session Modification Request (TS 29.244 clause 7.5.4.10). The reports also
// reach OnUsage.
func (c *Client) QueryUsage(ctx context.Context, session Session, urrIDs ...uint32) ([]usagereport.Report, error) {
	if _, ok := c.Association(); !ok {
		return nil, ErrNotAssociated
	}
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return nil, errors.New("sgwc PFCP: invalid session")
	}
	unlock := c.usageTransactions.Lock(session.CPSEID)
	defer unlock()
	c.mu.RLock()
	bound := c.upSEIDByCP[session.CPSEID]
	c.mu.RUnlock()
	if bound != session.UPSEID {
		return nil, errors.New("sgwc PFCP: usage query for a stale session binding")
	}
	ies := make([]pfcp.IE, 0, max(1, len(urrIDs)))
	for _, id := range urrIDs {
		query, err := pfcp.NewQueryURRIE(id)
		if err != nil {
			return nil, err
		}
		ies = append(ies, query)
	}
	if len(ies) == 0 {
		ies = append(ies, pfcp.IE{Type: pfcp.IEPFCPSMReqFlags, Value: []byte{pfcp.SMReqQueryAllURRs}})
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID},
		IEs:    ies,
	})
	if err != nil {
		return nil, fmt.Errorf("query usage: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return nil, fmt.Errorf("query usage: response CP-SEID %d, expected %d", response.Header.SEID, session.CPSEID)
	}
	if err := accepted(response); err != nil {
		return nil, fmt.Errorf("query usage: %w", err)
	}
	return c.acceptResponseUsage(session.CPSEID, response.IEs, pfcp.IEUsageReportSessionModification), nil
}

func (c *Client) Association() (Association, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.association == nil {
		return Association{}, false
	}
	return *c.association, true
}

func (c *Client) Associate(ctx context.Context) error {
	c.errorGate.Lock()
	defer c.errorGate.Unlock()
	c.reconciled = false
	nodeID, err := pfcp.NewNodeIDIE(c.config.Advertise, "")
	if err != nil {
		return err
	}
	recovery, err := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
	if err != nil {
		return err
	}
	setup := []pfcp.IE{nodeID, recovery}
	if c.config.LoadControl {
		setup = append(setup, pfcp.NewCPFunctionFeaturesIE(pfcp.CPFeatureLoad|pfcp.CPFeatureOverload))
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationSetupRequest},
		IEs:    setup,
	})
	if err != nil {
		return fmt.Errorf("associate SGW-U %s: %w", c.config.Remote, err)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("associate SGW-U %s: %w", c.config.Remote, err)
	}
	if c.config.DownlinkNotificationDelay > 0 || c.config.MMENotificationDelay {
		features := pfcp.FindAllIEs(response.IEs, pfcp.IEUPFunctionFeatures)
		if len(features) != 1 || len(features[0].Value) < 2 || features[0].Value[0]&0x02 == 0 {
			c.mu.Lock()
			c.association = nil
			c.load.reset()
			c.mu.Unlock()
			return fmt.Errorf("associate SGW-U %s: configured Sxa notification delay requires negotiated DDND support", c.config.Remote)
		}
	}
	remoteNode, ok := response.Find(pfcp.IENodeID)
	if !ok {
		return fmt.Errorf("associate SGW-U %s: %w", c.config.Remote, pfcp.ErrMissingIE)
	}
	remoteRecovery, ok := response.Find(pfcp.IERecoveryTimeStamp)
	if !ok {
		return fmt.Errorf("associate SGW-U %s: %w", c.config.Remote, pfcp.ErrMissingIE)
	}
	nodeAddress, nodeFQDN, err := remoteNode.NodeID()
	if err != nil {
		return err
	}
	recoveryTime, err := remoteRecovery.RecoveryTimeStamp()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	c.mu.Lock()
	restarted := !c.lastRecovery.IsZero() && !c.lastRecovery.Equal(recoveryTime)
	c.association = &Association{
		NodeAddress: nodeAddress, NodeFQDN: nodeFQDN, RecoveryTime: recoveryTime,
		Established: now, LastSeen: now,
	}
	c.lastRecovery = recoveryTime
	c.load.reset()
	c.mu.Unlock()
	if restarted {
		c.endpoint.ResetNodeReportEpoch()
		return ErrPeerRestarted
	}
	return nil
}

func (c *Client) Heartbeat(ctx context.Context) error {
	recovery, err := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
	if err != nil {
		return err
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageHeartbeatRequest},
		IEs:    []pfcp.IE{recovery},
	})
	if err != nil {
		return err
	}
	remoteRecovery, ok := response.Find(pfcp.IERecoveryTimeStamp)
	if !ok {
		return pfcp.ErrMissingIE
	}
	recoveryTime, err := remoteRecovery.RecoveryTimeStamp()
	if err != nil {
		return err
	}
	c.errorGate.Lock()
	defer c.errorGate.Unlock()
	c.mu.Lock()
	if c.association == nil {
		c.mu.Unlock()
		return ErrNotAssociated
	}
	if !c.lastRecovery.IsZero() && !c.lastRecovery.Equal(recoveryTime) {
		c.reconciled = false
		c.association = nil
		c.load.reset()
		c.lastRecovery = recoveryTime
		c.mu.Unlock()
		c.endpoint.ResetNodeReportEpoch()
		return ErrPeerRestarted
	}
	c.lastRecovery = recoveryTime
	c.association.LastSeen = time.Now().UTC()
	c.mu.Unlock()
	return nil
}

// MarkUnavailable blocks new PFCP operations while the SGW-U remains in its
// forwarding grace window. Existing control/user-plane mappings are retained
// for authoritative replay.
func (c *Client) MarkUnavailable() {
	c.errorGate.Lock()
	defer c.errorGate.Unlock()
	c.reconciled = false
	c.mu.Lock()
	if c.association != nil && c.endpoint != nil {
		c.endpoint.ResetNodeReportEpoch()
	}
	c.association = nil
	c.load.reset()
	c.mu.Unlock()
}

// CompleteReconciliation tells SGW-U that all authoritative SGW-C sessions
// have been replayed and unreaffirmed user-plane state may be removed.
func (c *Client) CompleteReconciliation(ctx context.Context) error {
	c.errorGate.Lock()
	defer c.errorGate.Unlock()
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	nodeID, _ := pfcp.NewNodeIDIE(c.config.Advertise, "")
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationUpdateRequest},
		IEs:    []pfcp.IE{nodeID},
	})
	if err != nil {
		return fmt.Errorf("complete SGW-U reconciliation: %w", err)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("complete SGW-U reconciliation: %w", err)
	}
	if !c.reconciled {
		c.endpoint.ResetNodeReportEpoch()
	}
	c.reconciled = true
	return nil
}

func (c *Client) Establish(ctx context.Context, plan Establishment) (Session, error) {
	if _, ok := c.Association(); !ok {
		return Session{}, ErrNotAssociated
	}
	if err := validateEstablishment(plan); err != nil {
		return Session{}, err
	}
	unlock := c.usageTransactions.Lock(plan.CPSEID)
	defer unlock()
	ies, err := c.establishmentIEs(plan)
	if err != nil {
		return Session{}, err
	}
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionEstablishmentRequest,
		},
		IEs: ies,
	})
	if err != nil {
		return Session{}, fmt.Errorf("establish PFCP session: %w", err)
	}
	if response.Header.SEID != plan.CPSEID {
		return Session{}, fmt.Errorf("establish PFCP session: response CP-SEID %d, expected %d", response.Header.SEID, plan.CPSEID)
	}
	if err := accepted(response); err != nil {
		return Session{}, fmt.Errorf("establish PFCP session: %w", err)
	}
	fseidIE, ok := response.Find(pfcp.IEFSEID)
	if !ok {
		return Session{}, fmt.Errorf("establish PFCP session: %w", pfcp.ErrMissingIE)
	}
	fseid, err := fseidIE.FSEID()
	if err != nil {
		return Session{}, err
	}
	if c.config.Remote.Addr().Is6() && !fseid.HasEndpoint(c.config.Remote.Addr()) {
		return Session{}, errors.New("PFCP: UP F-SEID does not contain the configured IPv6 session endpoint")
	}
	session := Session{
		CPSEID: plan.CPSEID, UPSEID: fseid.SEID, BARID: plan.QCI,
		AccessLocal: plan.AccessLocal, CoreLocal: plan.CoreLocal,
		CoreRemote: plan.CoreRemote, AccessRemote: cloneTunnel(plan.AccessRemote),
	}
	c.mu.Lock()
	c.upSEIDByCP[session.CPSEID] = session.UPSEID
	c.mu.Unlock()
	return session, nil
}

func (c *Client) ActivateDownlink(ctx context.Context, session *Session, remote Tunnel) error {
	return c.ActivateBearer(ctx, session, DefaultRuleIDs, remote)
}

// ActivateBearer points one bearer's downlink FAR at the eNodeB after the MME
// has accepted the bearer. The modification is acknowledged before local
// control-plane state is committed.
func (c *Client) ActivateBearer(ctx context.Context, session *Session, rules RuleIDs, remote Tunnel) error {
	return c.pointDownlink(ctx, session, rules, remote, false)
}

// SwitchBearer moves a forwarding bearer to a new eNodeB tunnel (X2 or
// intra-eNodeB path switch) and sets SNDEM so the SGW-U sends GTP-U End Marker
// packets on the old path once it has switched (TS 23.401 clause 5.5.1.1.2,
// TS 29.244 clause 5.2.2.3 and table 7.5.4.3-2).
func (c *Client) SwitchBearer(ctx context.Context, session *Session, rules RuleIDs, remote Tunnel) error {
	return c.pointDownlink(ctx, session, rules, remote, true)
}

func (c *Client) pointDownlink(ctx context.Context, session *Session, rules RuleIDs, remote Tunnel, endMarker bool) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if err := validateRuleIDs(rules); err != nil {
		return err
	}
	if err := validateTunnel("access remote", remote); err != nil {
		return err
	}
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, rules.DownlinkFAR)
	action, _ := pfcp.NewApplyActionIE(pfcp.ApplyForward)
	destination, _ := pfcp.NewInterfaceIE(pfcp.IEDestinationInterface, pfcp.InterfaceAccess)
	outer, _ := pfcp.NewOuterHeaderCreationIE(pfcp.GTPUHeader(remote.TEID, remote.IP))
	parameters := []pfcp.IE{destination, outer}
	if endMarker {
		parameters = append(parameters, pfcp.NewPFCPSMReqFlagsIE(pfcp.SMReqSendEndMarker))
	}
	forwarding, err := pfcp.NewGroupedIE(pfcp.IEUpdateForwardingParameters, parameters...)
	if err != nil {
		return err
	}
	update, err := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, farID, action, forwarding)
	if err != nil {
		return err
	}
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID,
		},
		IEs: []pfcp.IE{update},
	})
	if err != nil {
		return fmt.Errorf("activate PFCP downlink: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("activate PFCP downlink: response CP-SEID %d, expected %d", response.Header.SEID, session.CPSEID)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("activate PFCP downlink: %w", err)
	}
	session.AccessRemote = &remote
	return nil
}

func (c *Client) DeactivateDownlink(ctx context.Context, session *Session) error {
	return c.DeactivateBearer(ctx, session, DefaultRuleIDs)
}

// DeactivateBearer retains the bearer and its core tunnel while buffering the
// first downlink packet and notifying SGW-C for paging.
func (c *Client) DeactivateBearer(ctx context.Context, session *Session, rules RuleIDs) error {
	return c.DeactivateBearers(ctx, session, []RuleIDs{rules})
}

// DeactivateBearers buffers the downlink of every listed bearer of one PDN
// session in a single Session Modification Request, one Update FAR per
// bearer (TS 29.244 clause 7.5.4). Release Access Bearers used to cost one
// PFCP round trip per bearer.
func (c *Client) DeactivateBearers(ctx context.Context, session *Session, bearers []RuleIDs) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if len(bearers) == 0 {
		return nil
	}
	barID, err := pfcp.NewBARIDIE(session.BARID)
	if err != nil {
		return fmt.Errorf("deactivate PFCP downlink: %w", err)
	}
	updates := make([]pfcp.IE, 0, len(bearers))
	for _, rules := range bearers {
		if err := validateRuleIDs(rules); err != nil {
			return err
		}
		farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, rules.DownlinkFAR)
		action, _ := pfcp.NewApplyActionIE(pfcp.ApplyBuffer | pfcp.ApplyNotifyControlPlane)
		update, err := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, farID, action, barID)
		if err != nil {
			return err
		}
		updates = append(updates, update)
	}
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID,
		},
		IEs: updates,
	})
	if err != nil {
		return fmt.Errorf("deactivate PFCP downlink: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("deactivate PFCP downlink: response CP-SEID %d, expected %d", response.Header.SEID, session.CPSEID)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("deactivate PFCP downlink: %w", err)
	}
	session.AccessRemote = nil
	return nil
}

// AddBearer installs an additional pair of S1-U/S5-U rules in an existing
// PFCP session. The downlink starts closed and is activated only after the MME
// returns an eNodeB F-TEID.
func (c *Client) AddBearer(ctx context.Context, session *Session, plan BearerPlan) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if err := validateBearerPlan(plan); err != nil {
		return err
	}
	uplinkPDR, err := createPDR(plan.Rules.UplinkPDR, 100, pfcp.InterfaceAccess, plan.AccessLocal, plan.Rules.UplinkFAR, plan.Rules.QER, plan.Rules.URR)
	if err != nil {
		return err
	}
	downlinkPDR, err := createPDR(plan.Rules.DownlinkPDR, 100, pfcp.InterfaceCore, plan.CoreLocal, plan.Rules.DownlinkFAR, plan.Rules.QER, plan.Rules.URR)
	if err != nil {
		return err
	}
	uplinkFAR, err := createForwardingFAR(plan.Rules.UplinkFAR, pfcp.InterfaceCore, plan.CoreRemote, c.config.QCIDSCP.For(plan.QCI))
	if err != nil {
		return err
	}
	downlinkFAR, err := createIdleDownlinkFAR(plan.Rules.DownlinkFAR, pfcp.ApplyDrop, 0, c.config.QCIDSCP.For(plan.QCI))
	if err != nil {
		return err
	}
	qer, err := createQERWithType(pfcp.IECreateQER, plan.Rules.QER, plan.UplinkBitrate, plan.DownlinkBitrate, c.config.EnterpriseID, plan.QCI, plan.ARP, plan.PreemptionCapable, plan.PreemptionVulnerable, plan.Guaranteed)
	if err != nil {
		return err
	}
	urr, err := createURRWithType(pfcp.IECreateURR, plan.Rules.URR, c.config.UsageReportingThreshold)
	if err != nil {
		return err
	}
	return c.modifySession(ctx, session, "add PFCP bearer", []pfcp.IE{
		uplinkFAR, downlinkFAR, qer, urr, uplinkPDR, downlinkPDR,
	})
}

// UpdateBearerBitrate atomically replaces the QER gate and MBR values.
func (c *Client) UpdateBearerBitrate(ctx context.Context, session *Session, rules RuleIDs, uplinkBps, downlinkBps uint64) error {
	return c.updateBearerQoS(ctx, session, rules, 0, 0, false, false, uplinkBps, downlinkBps)
}

// UpdateBearerQoS atomically replaces gate, bitrate, and Lodestar LTE bearer
// metadata while preserving the standard QER ID referenced by both PDRs.
func (c *Client) UpdateBearerQoS(ctx context.Context, session *Session, rules RuleIDs, qci, arp uint8, preemptionCapable, preemptionVulnerable bool, uplinkBps, downlinkBps uint64, guarantee ...Bitrate) error {
	if qci == 0 || qci == 255 || arp == 0 || arp > 15 {
		return errors.New("sgwc PFCP: invalid QCI/ARP")
	}
	return c.updateBearerQoS(ctx, session, rules, qci, arp, preemptionCapable, preemptionVulnerable, uplinkBps, downlinkBps, guarantee...)
}

func (c *Client) updateBearerQoS(ctx context.Context, session *Session, rules RuleIDs, qci, arp uint8, preemptionCapable, preemptionVulnerable bool, uplinkBps, downlinkBps uint64, guarantee ...Bitrate) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if err := validateRuleIDs(rules); err != nil {
		return err
	}
	qer, err := createQERWithType(pfcp.IEUpdateQER, rules.QER, uplinkBps, downlinkBps, c.config.EnterpriseID, qci, arp, preemptionCapable, preemptionVulnerable, guarantee...)
	if err != nil {
		return err
	}
	ies := []pfcp.IE{qer}
	// A bitrate-only update carries no QCI and retains the previous marking.
	if mark := c.config.QCIDSCP.For(qci); qci != 0 && mark != 0 {
		forwarding, err := pfcp.NewGroupedIE(pfcp.IEUpdateForwardingParameters, mark.AppendTo(nil)...)
		if err != nil {
			return err
		}
		for _, id := range []uint32{rules.UplinkFAR, rules.DownlinkFAR} {
			farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, id)
			update, err := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, farID, forwarding)
			if err != nil {
				return err
			}
			ies = append(ies, update)
		}
	}
	return c.modifySession(ctx, session, "update PFCP bearer QoS", ies)
}

// Forwarding is one indirect data forwarding tunnel of an S1-based handover
// (TS 23.401 clause 5.5.1.2.2): the SGW-U sends packets that arrive on Local
// on to Remote. Both ends are on the access (S1-U) side: the source eNodeB
// sends to Local, and Remote is the target eNodeB or another SGW.
type Forwarding struct {
	PDR    uint16
	FAR    uint32
	QCI    uint8
	Local  Tunnel
	Remote Tunnel
}

// AddForwarding installs indirect data forwarding tunnels in an existing PFCP
// session, in one Session Modification. Each tunnel is a PDR on the access
// interface and a FAR that forwards back to the access interface (TS 29.244
// clause 5.2.1). The PDR has no QER or URR: forwarded packets were already
// policed and counted when they first reached the source eNodeB, and must not
// be charged twice.
func (c *Client) AddForwarding(ctx context.Context, session *Session, tunnels []Forwarding) error {
	if err := validateForwarding(session, tunnels); err != nil {
		return err
	}
	ies := make([]pfcp.IE, 0, 2*len(tunnels))
	for _, tunnel := range tunnels {
		far, err := createForwardingFAR(tunnel.FAR, pfcp.InterfaceAccess, tunnel.Remote, c.config.QCIDSCP.For(tunnel.QCI))
		if err != nil {
			return err
		}
		ies = append(ies, far)
	}
	for _, tunnel := range tunnels {
		pdr, err := createForwardingPDR(tunnel.PDR, tunnel.Local, tunnel.FAR)
		if err != nil {
			return err
		}
		ies = append(ies, pdr)
	}
	return c.modifySession(ctx, session, "add indirect forwarding", ies)
}

// RemoveForwarding removes tunnels installed by AddForwarding.
func (c *Client) RemoveForwarding(ctx context.Context, session *Session, tunnels []Forwarding) error {
	if err := validateForwarding(session, tunnels); err != nil {
		return err
	}
	ies := make([]pfcp.IE, 0, 2*len(tunnels))
	for _, tunnel := range tunnels {
		pdr, _ := removePDR(tunnel.PDR)
		far, _ := removeUint32Rule(pfcp.IERemoveFAR, pfcp.IEFARID, tunnel.FAR)
		ies = append(ies, pdr, far)
	}
	return c.modifySession(ctx, session, "remove indirect forwarding", ies)
}

func validateForwarding(session *Session, tunnels []Forwarding) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if len(tunnels) == 0 {
		return errors.New("sgwc PFCP: no forwarding tunnels")
	}
	for _, tunnel := range tunnels {
		if tunnel.PDR == 0 || tunnel.FAR == 0 {
			return errors.New("sgwc PFCP: forwarding rule IDs are required")
		}
		if err := validateTunnel("forwarding local", tunnel.Local); err != nil {
			return err
		}
		if err := validateTunnel("forwarding remote", tunnel.Remote); err != nil {
			return err
		}
		if !pfcp.SameEndpointFamily(tunnel.Local.IP, tunnel.Remote.IP) {
			return errors.New("sgwc PFCP: forwarding tunnel ends must share an address family")
		}
	}
	return nil
}

// RemoveBearer removes only one dedicated bearer from a PFCP session. PFCP
// validation makes the five-rule removal atomic at SGW-U.
func (c *Client) RemoveBearer(ctx context.Context, session *Session, rules RuleIDs) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	if err := validateRuleIDs(rules); err != nil {
		return err
	}
	uplinkPDR, _ := removePDR(rules.UplinkPDR)
	downlinkPDR, _ := removePDR(rules.DownlinkPDR)
	uplinkFAR, _ := removeUint32Rule(pfcp.IERemoveFAR, pfcp.IEFARID, rules.UplinkFAR)
	downlinkFAR, _ := removeUint32Rule(pfcp.IERemoveFAR, pfcp.IEFARID, rules.DownlinkFAR)
	qer, _ := removeUint32Rule(pfcp.IERemoveQER, pfcp.IEQERID, rules.QER)
	urr, _ := removeUint32Rule(pfcp.IERemoveURR, pfcp.IEURRID, rules.URR)
	return c.modifySession(ctx, session, "remove PFCP bearer", []pfcp.IE{
		uplinkPDR, downlinkPDR, uplinkFAR, downlinkFAR, qer, urr,
	})
}

// SetNotificationDelay changes the session BAR (TS 29.244 clause 7.5.4).
// The paired SGW-U validates retained packet lifetime before accepting it.
func (c *Client) SetNotificationDelay(ctx context.Context, session Session, delay time.Duration) error {
	id, err := pfcp.NewBARIDIE(session.BARID)
	if err != nil {
		return err
	}
	value, err := pfcp.NewDownlinkDataNotificationDelayIE(delay)
	if err != nil {
		return err
	}
	update, err := pfcp.NewGroupedIE(pfcp.IEUpdateBAR, id, value)
	if err != nil {
		return err
	}
	return c.modifySession(ctx, &session, "update notification delay", []pfcp.IE{update})
}

// DropBufferedPackets ends retention for the current PDN without changing its
// forwarding rules. Subsequent idle downlink traffic may start a new page.
func (c *Client) DropBufferedPackets(ctx context.Context, session Session) error {
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	return c.modifySession(ctx, &session, "discard buffered downlink", []pfcp.IE{pfcp.NewPFCPSMReqFlagsIE(pfcp.SMReqDropBufferedPackets)})
}

func (c *Client) modifySession(ctx context.Context, session *Session, operation string, ies []pfcp.IE) error {
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID,
		},
		IEs: ies,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("%s: response CP-SEID %d, expected %d", operation, response.Header.SEID, session.CPSEID)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return nil
}

// Probe asks the SGW-U whether it still holds session under the UP-SEID this
// SGW-C recorded. It sends a PFCP Session Modification Request without IEs
// (every IE of that request is conditional, TS 29.244 clause 7.5.4.1), so no
// rule changes. It returns nil only when the SGW-U accepted it for this CP-SEID,
// and a *RejectedError when the SGW-U answered with another cause, such as
// Session context not found once it no longer has the UP-SEID.
func (c *Client) Probe(ctx context.Context, session Session) error {
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID,
		},
	})
	if err != nil {
		return fmt.Errorf("probe PFCP session: %w", err)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("probe PFCP session: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("probe PFCP session: response CP-SEID %d, expected %d", response.Header.SEID, session.CPSEID)
	}
	return nil
}

func (c *Client) Delete(ctx context.Context, session Session) error {
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("sgwc PFCP: invalid session")
	}
	unlock := c.usageTransactions.Lock(session.CPSEID)
	defer unlock()
	response, err := c.session(ctx, pfcp.Message{
		Header: pfcp.Header{
			Version: pfcp.Version, HasSEID: true,
			MessageType: pfcp.MessageSessionDeletionRequest, SEID: session.UPSEID,
		},
	})
	if err != nil {
		return fmt.Errorf("delete PFCP session: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("delete PFCP session: response CP-SEID %d, expected %d", response.Header.SEID, session.CPSEID)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("delete PFCP session: %w", err)
	}
	// TS 29.244 clause 7.5.7.2: the final usage of every URR, recorded
	// before the session's ledger checkpoints go.
	c.acceptResponseUsage(session.CPSEID, response.IEs, pfcp.IEUsageReportSessionDeletion)
	c.mu.Lock()
	delete(c.upSEIDByCP, session.CPSEID)
	c.mu.Unlock()
	if err := c.usageLedger.RemoveSession(session.CPSEID); err != nil {
		c.usageLedgerRemoveFailures.Add(1)
	}
	return nil
}

func (c *Client) establishmentIEs(plan Establishment) ([]pfcp.IE, error) {
	pdnType := plan.PDNType
	if pdnType == 0 {
		pdnType = 1 // previously established IPv4 bearer or legacy caller
	}
	if pdnType > 3 {
		return nil, errors.New("sgwc PFCP: unsupported LTE PDN type")
	}
	nodeID, _ := pfcp.NewNodeIDIE(c.config.Advertise, "")
	cpFSEID, _ := pfcp.EndpointFSEIDIE(plan.CPSEID, c.config.Advertise)
	bar, err := createBAR(plan.QCI, c.config.DownlinkNotificationDelay)
	if err != nil {
		return nil, err
	}

	uplinkPDR, err := createPDR(1, 100, pfcp.InterfaceAccess, plan.AccessLocal, 1, 1, 1)
	if err != nil {
		return nil, err
	}
	downlinkPDR, err := createPDR(2, 100, pfcp.InterfaceCore, plan.CoreLocal, 2, 1, 1)
	if err != nil {
		return nil, err
	}
	uplinkFAR, err := createForwardingFAR(1, pfcp.InterfaceCore, plan.CoreRemote, c.config.QCIDSCP.For(plan.QCI))
	if err != nil {
		return nil, err
	}
	var downlinkFAR pfcp.IE
	if plan.AccessRemote == nil {
		downlinkFAR, err = createIdleDownlinkFAR(2, pfcp.ApplyBuffer|pfcp.ApplyNotifyControlPlane, plan.QCI, c.config.QCIDSCP.For(plan.QCI))
	} else {
		downlinkFAR, err = createForwardingFAR(2, pfcp.InterfaceAccess, *plan.AccessRemote, c.config.QCIDSCP.For(plan.QCI))
	}
	if err != nil {
		return nil, err
	}
	qer, err := createQER(1, plan.UplinkBitrate, plan.DownlinkBitrate, c.config.EnterpriseID, plan.QCI, plan.ARP, plan.PreemptionCapable, plan.PreemptionVulnerable, plan.Guaranteed)
	if err != nil {
		return nil, err
	}
	urr, err := createURRWithType(pfcp.IECreateURR, 1, c.config.UsageReportingThreshold)
	if err != nil {
		return nil, err
	}
	// Reserve the PDN type and the six rules carried by each additional bearer.
	ies := make([]pfcp.IE, 0, 10+6*len(plan.AdditionalBearers))
	ies = append(ies, nodeID, cpFSEID, bar, uplinkPDR, downlinkPDR, uplinkFAR, downlinkFAR, qer, urr)
	if !plan.OmitPDNType {
		ies = append(ies, pfcp.IE{Type: pfcp.IEPDNType, Value: []byte{pdnType}})
	}
	for _, bearer := range plan.AdditionalBearers {
		if err := validateBearerPlan(bearer); err != nil {
			return nil, err
		}
		uplinkPDR, err := createPDR(bearer.Rules.UplinkPDR, 100, pfcp.InterfaceAccess, bearer.AccessLocal, bearer.Rules.UplinkFAR, bearer.Rules.QER, bearer.Rules.URR)
		if err != nil {
			return nil, err
		}
		downlinkPDR, err := createPDR(bearer.Rules.DownlinkPDR, 100, pfcp.InterfaceCore, bearer.CoreLocal, bearer.Rules.DownlinkFAR, bearer.Rules.QER, bearer.Rules.URR)
		if err != nil {
			return nil, err
		}
		uplinkFAR, err := createForwardingFAR(bearer.Rules.UplinkFAR, pfcp.InterfaceCore, bearer.CoreRemote, c.config.QCIDSCP.For(bearer.QCI))
		if err != nil {
			return nil, err
		}
		var downlinkFAR pfcp.IE
		if bearer.AccessRemote == nil {
			downlinkFAR, err = createIdleDownlinkFAR(bearer.Rules.DownlinkFAR, pfcp.ApplyBuffer|pfcp.ApplyNotifyControlPlane, plan.QCI, c.config.QCIDSCP.For(bearer.QCI))
		} else {
			downlinkFAR, err = createForwardingFAR(bearer.Rules.DownlinkFAR, pfcp.InterfaceAccess, *bearer.AccessRemote, c.config.QCIDSCP.For(bearer.QCI))
		}
		if err != nil {
			return nil, err
		}
		qer, err := createQER(bearer.Rules.QER, bearer.UplinkBitrate, bearer.DownlinkBitrate, c.config.EnterpriseID, bearer.QCI, bearer.ARP, bearer.PreemptionCapable, bearer.PreemptionVulnerable, bearer.Guaranteed)
		if err != nil {
			return nil, err
		}
		urr, err := createURRWithType(pfcp.IECreateURR, bearer.Rules.URR, c.config.UsageReportingThreshold)
		if err != nil {
			return nil, err
		}
		ies = append(ies, uplinkPDR, downlinkPDR, uplinkFAR, downlinkFAR, qer, urr)
	}
	return ies, nil
}

func createPDR(id uint16, precedence uint32, source uint8, local Tunnel, farID, qerID, urrID uint32) (pfcp.IE, error) {
	pdrID, err := pfcp.NewPDRIDIE(id)
	if err != nil {
		return pfcp.IE{}, err
	}
	precedenceIE, _ := pfcp.NewUint32IE(pfcp.IEPrecedence, precedence)
	sourceIE, _ := pfcp.NewInterfaceIE(pfcp.IESourceInterface, source)
	fteid, _ := pfcp.NewFTEIDIE(pfcp.TunnelFTEID(local.TEID, local.IP))
	pdi, err := pfcp.NewGroupedIE(pfcp.IEPDI, sourceIE, fteid)
	if err != nil {
		return pfcp.IE{}, err
	}
	removal, _ := pfcp.NewOuterHeaderRemovalIE(pfcp.GTPURemoval(local.IP))
	far, _ := pfcp.NewUint32IE(pfcp.IEFARID, farID)
	qer, _ := pfcp.NewUint32IE(pfcp.IEQERID, qerID)
	urr, _ := pfcp.NewUint32IE(pfcp.IEURRID, urrID)
	return pfcp.NewGroupedIE(pfcp.IECreatePDR, pdrID, precedenceIE, pdi, removal, far, qer, urr)
}

// createForwardingPDR matches one indirect forwarding tunnel on the access
// interface. It references no QER or URR.
func createForwardingPDR(id uint16, local Tunnel, farID uint32) (pfcp.IE, error) {
	pdrID, err := pfcp.NewPDRIDIE(id)
	if err != nil {
		return pfcp.IE{}, err
	}
	precedenceIE, _ := pfcp.NewUint32IE(pfcp.IEPrecedence, 100)
	sourceIE, _ := pfcp.NewInterfaceIE(pfcp.IESourceInterface, pfcp.InterfaceAccess)
	fteid, _ := pfcp.NewFTEIDIE(pfcp.TunnelFTEID(local.TEID, local.IP))
	pdi, err := pfcp.NewGroupedIE(pfcp.IEPDI, sourceIE, fteid)
	if err != nil {
		return pfcp.IE{}, err
	}
	removal, _ := pfcp.NewOuterHeaderRemovalIE(pfcp.GTPURemoval(local.IP))
	far, _ := pfcp.NewUint32IE(pfcp.IEFARID, farID)
	return pfcp.NewGroupedIE(pfcp.IECreatePDR, pdrID, precedenceIE, pdi, removal, far)
}

func createForwardingFAR(id uint32, destination uint8, remote Tunnel, mark pfcp.TransportMark) (pfcp.IE, error) {
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, id)
	action, _ := pfcp.NewApplyActionIE(pfcp.ApplyForward)
	destinationIE, _ := pfcp.NewInterfaceIE(pfcp.IEDestinationInterface, destination)
	outer, err := pfcp.NewOuterHeaderCreationIE(pfcp.GTPUHeader(remote.TEID, remote.IP))
	if err != nil {
		return pfcp.IE{}, err
	}
	forwarding, err := pfcp.NewGroupedIE(pfcp.IEForwardingParameters, mark.AppendTo([]pfcp.IE{destinationIE, outer})...)
	if err != nil {
		return pfcp.IE{}, err
	}
	return pfcp.NewGroupedIE(pfcp.IECreateFAR, farID, action, forwarding)
}

// Forwarding Parameters may be prepared on idle FARs (TS 29.244 table
// 7.5.2.3-1). A later Update FAR supplies the eNodeB tunnel while retaining the
// individual bearer's mark, even when its QCI differs from the PDN's BAR ID.
func createIdleDownlinkFAR(id uint32, action, bar uint8, mark pfcp.TransportMark) (pfcp.IE, error) {
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, id)
	flags, _ := pfcp.NewApplyActionIE(action)
	fields := []pfcp.IE{farID, flags}
	if action&pfcp.ApplyBuffer != 0 {
		barID, err := pfcp.NewBARIDIE(bar)
		if err != nil {
			return pfcp.IE{}, err
		}
		fields = append(fields, barID)
	}
	if mark != 0 {
		destination, _ := pfcp.NewInterfaceIE(pfcp.IEDestinationInterface, pfcp.InterfaceAccess)
		forwarding, err := pfcp.NewGroupedIE(pfcp.IEForwardingParameters, mark.AppendTo([]pfcp.IE{destination})...)
		if err != nil {
			return pfcp.IE{}, err
		}
		fields = append(fields, forwarding)
	}
	return pfcp.NewGroupedIE(pfcp.IECreateFAR, fields...)
}

func createBAR(id uint8, delay time.Duration) (pfcp.IE, error) {
	barID, err := pfcp.NewBARIDIE(id)
	if err != nil {
		return pfcp.IE{}, err
	}
	delayIE, err := pfcp.NewDownlinkDataNotificationDelayIE(delay)
	if err != nil {
		return pfcp.IE{}, err
	}
	return pfcp.NewGroupedIE(pfcp.IECreateBAR, barID, delayIE)
}

func createQER(id uint32, uplinkBps, downlinkBps uint64, enterpriseID uint16, qci, arp uint8, preemptionCapable, preemptionVulnerable bool, guarantee ...Bitrate) (pfcp.IE, error) {
	return createQERWithType(pfcp.IECreateQER, id, uplinkBps, downlinkBps, enterpriseID, qci, arp, preemptionCapable, preemptionVulnerable, guarantee...)
}

func createQERWithType(groupType uint16, id uint32, uplinkBps, downlinkBps uint64, enterpriseID uint16, qci, arp uint8, preemptionCapable, preemptionVulnerable bool, guarantee ...Bitrate) (pfcp.IE, error) {
	qerID, _ := pfcp.NewUint32IE(pfcp.IEQERID, id)
	children := []pfcp.IE{qerID, pfcp.NewGateStatusIE(true, true)}
	if uplinkBps > 0 || downlinkBps > 0 {
		mbr, err := pfcp.NewBitRateIE(pfcp.IEMBR, uplinkBps/1000, downlinkBps/1000)
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, mbr)
	}
	if len(guarantee) > 1 {
		return pfcp.IE{}, errors.New("multiple bearer GBRs")
	}
	if len(guarantee) == 1 && (guarantee[0].Uplink != 0 || guarantee[0].Downlink != 0 || groupType == pfcp.IEUpdateQER) {
		g := guarantee[0]
		if g.Uplink > uplinkBps || g.Downlink > downlinkBps {
			return pfcp.IE{}, errors.New("bearer GBR above MBR")
		}
		ie, err := pfcp.NewBitRateIE(pfcp.IEGBR, g.Uplink/1000, g.Downlink/1000)
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, ie)
	}
	if enterpriseID != 0 && qci != 0 {
		metadata, err := pfcp.NewVendorBearerQoSIE(pfcp.BearerQoSMetadata{
			EnterpriseID: enterpriseID, QCI: qci, ARP: arp,
			PreemptionCapable: preemptionCapable, PreemptionVulnerable: preemptionVulnerable,
		})
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, metadata)
	}
	return pfcp.NewGroupedIE(groupType, children...)
}

func createURRWithType(groupType uint16, id uint32, thresholdBytes uint64) (pfcp.IE, error) {
	urrID, err := pfcp.NewUint32IE(pfcp.IEURRID, id)
	if err != nil {
		return pfcp.IE{}, err
	}
	method, err := pfcp.NewMeasurementMethodIE(true, true)
	if err != nil {
		return pfcp.IE{}, err
	}
	triggers, err := pfcp.NewReportingTriggersIE(pfcp.ReportingTriggerVolumeThreshold)
	if err != nil {
		return pfcp.IE{}, err
	}
	threshold, err := pfcp.NewTotalVolumeThresholdIE(thresholdBytes)
	if err != nil {
		return pfcp.IE{}, err
	}
	return pfcp.NewGroupedIE(groupType, urrID, method, triggers, threshold)
}

func removePDR(id uint16) (pfcp.IE, error) {
	pdrID, err := pfcp.NewPDRIDIE(id)
	if err != nil {
		return pfcp.IE{}, err
	}
	return pfcp.NewGroupedIE(pfcp.IERemovePDR, pdrID)
}

func removeUint32Rule(groupType, idType uint16, id uint32) (pfcp.IE, error) {
	idIE, err := pfcp.NewUint32IE(idType, id)
	if err != nil {
		return pfcp.IE{}, err
	}
	return pfcp.NewGroupedIE(groupType, idIE)
}

func validateEstablishment(plan Establishment) error {
	if plan.CPSEID == 0 {
		return errors.New("sgwc PFCP: CP-SEID is required")
	}
	if err := validateBearerQoS(plan.QCI, plan.ARP); err != nil {
		return err
	}
	for name, tunnel := range map[string]Tunnel{
		"access local": plan.AccessLocal, "core local": plan.CoreLocal, "core remote": plan.CoreRemote,
	} {
		if err := validateTunnel(name, tunnel); err != nil {
			return err
		}
	}
	if plan.AccessRemote != nil {
		if err := validateTunnel("access remote", *plan.AccessRemote); err != nil {
			return err
		}
	}
	return nil
}

func validateBearerPlan(plan BearerPlan) error {
	if err := validateRuleIDs(plan.Rules); err != nil {
		return err
	}
	if err := validateBearerQoS(plan.QCI, plan.ARP); err != nil {
		return err
	}
	for name, tunnel := range map[string]Tunnel{
		"access local": plan.AccessLocal, "core local": plan.CoreLocal, "core remote": plan.CoreRemote,
	} {
		if err := validateTunnel(name, tunnel); err != nil {
			return err
		}
	}
	if plan.AccessRemote != nil {
		if err := validateTunnel("access remote", *plan.AccessRemote); err != nil {
			return err
		}
	}
	return nil
}

func validateBearerQoS(qci, arp uint8) error {
	if qci == 0 || qci == 255 || arp == 0 || arp > 15 {
		return errors.New("sgwc PFCP: QCI and ARP priority 1..15 are required")
	}
	return nil
}

func validateRuleIDs(rules RuleIDs) error {
	if rules.UplinkPDR == 0 || rules.DownlinkPDR == 0 || rules.UplinkPDR == rules.DownlinkPDR ||
		rules.UplinkFAR == 0 || rules.DownlinkFAR == 0 || rules.UplinkFAR == rules.DownlinkFAR || rules.QER == 0 || rules.URR == 0 {
		return errors.New("sgwc PFCP: complete distinct bearer rule IDs are required")
	}
	return nil
}

func validateTunnel(name string, tunnel Tunnel) error {
	if tunnel.TEID == 0 || !pfcp.EndpointAddress(tunnel.IP) {
		return fmt.Errorf("sgwc PFCP: %s tunnel requires a non-zero TEID and a unicast address", name)
	}
	return nil
}

// RejectedError is a PFCP response whose Cause is not Request accepted. It
// matches ErrRejected, so existing errors.Is checks are unchanged.
type RejectedError struct {
	Cause   uint8
	Details pfcp.RejectionDetails
}

func (e *RejectedError) Error() string {
	return fmt.Sprintf("%v: cause %d%s", ErrRejected, e.Cause, e.Details)
}

func (e *RejectedError) Is(target error) bool { return target == ErrRejected }

// PFCPCause returns the rejecting Cause value (TS 29.244 clause 8.2.1).
func (e *RejectedError) PFCPCause() uint8 { return e.Cause }

func accepted(message pfcp.Message) error {
	causeIE, ok := message.Find(pfcp.IECause)
	if !ok {
		return pfcp.ErrMissingIE
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return err
	}
	if cause != pfcp.CauseRequestAccepted {
		return &RejectedError{Cause: cause, Details: message.RejectionDetails()}
	}
	return nil
}

func cloneTunnel(tunnel *Tunnel) *Tunnel {
	if tunnel == nil {
		return nil
	}
	copy := *tunnel
	return &copy
}

func (c *Client) handle(ctx context.Context, peer netip.AddrPort, request pfcp.Message) (*pfcp.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	if peer != c.config.Remote {
		return nil, nil
	}
	switch request.Header.MessageType {
	case pfcp.MessageHeartbeatRequest:
		recovery, _ := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
		return &pfcp.Message{
			Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageHeartbeatResponse},
			IEs:    []pfcp.IE{recovery},
		}, nil
	case pfcp.MessageNodeReportRequest:
		return c.handlePathReport(request), nil
	case pfcp.MessageSessionReportRequest:
		return c.handleSessionReport(ctx, request), nil
	default:
		return nil, nil
	}
}

func (c *Client) handleSessionReport(ctx context.Context, request pfcp.Message) *pfcp.Message {
	cpSEID := request.Header.SEID
	c.mu.RLock()
	upSEID, found := c.upSEIDByCP[cpSEID]
	association := c.association
	if c.config.LoadControl && association != nil && found && request.Header.HasSEID {
		c.load.observe(request.IEs, time.Now())
	}
	c.mu.RUnlock()
	respond := func(cause uint8) *pfcp.Message {
		return &pfcp.Message{
			Header: pfcp.Header{
				Version: pfcp.Version, HasSEID: true,
				MessageType: pfcp.MessageSessionReportResponse, SEID: upSEID,
			},
			IEs: []pfcp.IE{pfcp.NewCauseIE(cause)},
		}
	}
	if association == nil {
		return respond(pfcp.CauseNoAssociation)
	}
	if !request.Header.HasSEID || cpSEID == 0 || !found {
		return respond(pfcp.CauseSessionNotFound)
	}
	reportTypeIE, ok := request.Find(pfcp.IEReportType)
	if !ok {
		return respond(pfcp.CauseMandatoryIEMissing)
	}
	if len(pfcp.FindAllIEs(request.IEs, pfcp.IEReportType)) != 1 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	reportType, err := reportTypeIE.ReportType()
	if err != nil {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	errorGroups := pfcp.FindAllIEs(request.IEs, pfcp.IEErrorIndicationReport)
	var remote Tunnel
	if reportType&pfcp.ReportErrorIndication != 0 {
		if len(errorGroups) == 0 {
			return respond(pfcp.CauseMandatoryIEMissing)
		}
		if len(errorGroups) != 1 {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		children, err := errorGroups[0].Children()
		if err != nil {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		tunnels := pfcp.FindAllIEs(children, pfcp.IEFTEID)
		if len(tunnels) != 1 {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		tunnel, err := tunnels[0].FTEID()
		if err != nil || tunnel.IPv4.IsValid() == tunnel.IPv6.IsValid() {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		remote = Tunnel{TEID: tunnel.TEID, IP: tunnel.IPv4}
		if tunnel.IPv6.IsValid() {
			remote.IP = tunnel.IPv6
		}
	} else if len(errorGroups) != 0 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	usageIEs := pfcp.FindAllIEs(request.IEs, pfcp.IEUsageReportSessionReport)
	if reportType&pfcp.ReportUsage != 0 {
		if len(usageIEs) == 0 {
			return respond(pfcp.CauseMandatoryIEMissing)
		}
		reports := make([]usagereport.Report, 0, len(usageIEs))
		for _, grouped := range usageIEs {
			report, err := usagereport.Decode(cpSEID, grouped)
			if err != nil {
				return respond(pfcp.CauseMandatoryIEIncorrect)
			}
			reports = append(reports, report)
		}
		if cause := c.acceptPushedUsage(cpSEID, upSEID, association, reports); cause != pfcp.CauseRequestAccepted {
			return respond(cause)
		}
	} else if len(usageIEs) != 0 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	var downlink DownlinkReport
	downlinkIEs := pfcp.FindAllIEs(request.IEs, pfcp.IEDownlinkDataReport)
	if reportType&pfcp.ReportDownlinkData != 0 {
		if len(downlinkIEs) != 1 {
			return respond(pfcp.CauseMandatoryIEMissing)
		}
		children, err := downlinkIEs[0].Children()
		if err != nil {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		pdrIE, ok := pfcp.FindIE(children, pfcp.IEPDRID)
		if !ok {
			return respond(pfcp.CauseMandatoryIEMissing)
		}
		pdrID, err := pdrIE.PDRID()
		if err != nil {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		downlink = DownlinkReport{CPSEID: cpSEID, PDRID: pdrID}
	} else if len(downlinkIEs) != 0 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	if remote.TEID != 0 {
		c.errorGate.RLock()
		defer c.errorGate.RUnlock()
		c.mu.RLock()
		sameSession := c.association == association && c.upSEIDByCP[cpSEID] == upSEID
		c.mu.RUnlock()
		if !c.reconciled || !sameSession {
			return respond(pfcp.CauseNoAssociation)
		}
		if c.onErrorIndication == nil {
			return respond(pfcp.CauseServiceNotSupported)
		}
		if err := c.onErrorIndication(ctx, ErrorIndication{CPSEID: cpSEID, UPSEID: upSEID, Remote: remote}); err != nil {
			return respond(pfcp.CauseSystemFailure)
		}
	}
	if downlink.PDRID != 0 {
		select {
		case c.reports <- downlink:
		default:
			return respond(pfcp.CauseNoResources)
		}
	}
	return respond(pfcp.CauseRequestAccepted)
}
