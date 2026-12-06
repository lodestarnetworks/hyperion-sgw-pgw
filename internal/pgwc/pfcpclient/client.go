// Package pfcpclient implements the PGW-C side of the LTE Sxb interface.
package pfcpclient

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	ErrNotAssociated = errors.New("pgwc PFCP: PGW-U is not associated")
	ErrRejected      = errors.New("pgwc PFCP: request rejected")
	ErrPeerRestarted = errors.New("pgwc PFCP: PGW-U recovery timestamp changed")
)

type Config struct {
	OnPathReport            func(peer netip.Addr, recovered bool)
	QCIDSCP                 pfcp.QCIDSCP
	Listen                  netip.AddrPort
	Advertise               netip.Addr
	Remote                  netip.AddrPort
	StartedAt               time.Time
	EnterpriseID            uint16
	UsageReportingThreshold uint64
	UsageLedger             usagereport.LedgerConfig
	Transport               pfcptransport.Config
	// OnErrorIndication, when set, is told about every Error Indication
	// Report from the PGW-U. It must not block.
	OnErrorIndication func(ErrorIndicationReport)
	// OnUsage, when set, receives each usage report once, after the ledger
	// accepted it: from Session Report Requests, Query URR responses and
	// the final reports of a Session Deletion Response (TS 29.244 clause
	// 5.2.2). It must not block.
	OnUsage func(cpSEID uint64, reports []usagereport.Report)
}

// ErrorIndicationReport is a PFCP Session Report with ERIR (TS 29.244 clause
// 5.10): the PGW-U received GTP-U Error Indications from the SGW-U for these
// S5-U tunnels of the session.
type ErrorIndicationReport struct {
	CPSEID uint64
	Remote []Tunnel
}

type Tunnel struct {
	TEID uint32
	IP   netip.Addr
}

// RuleIDs are PFCP-session scoped. Dedicated bearers can own multiple PDRs in
// either direction because one TS 24.008 TFT filter can expand into multiple
// standards-based SDF filters.
type RuleIDs struct {
	UplinkPDRs   []uint16
	DownlinkPDRs []uint16
	UplinkFAR    uint32
	DownlinkFAR  uint32
	QER          uint32
	URR          uint32
}

// Quota is a Gy grant encoded as a PFCP usage reporting rule.
type Quota = charging.Quota

type BearerPlan struct {
	// QuotaURR charges the bearer to an online-charging URR of the session.
	QuotaURR        uint32
	GateClosed      bool
	Rules           RuleIDs
	Local           Tunnel
	Remote          Tunnel
	UplinkBitrate   uint64
	DownlinkBitrate uint64
	QCI             uint8
	ARP             uint8
	TFT             gtpv2.TrafficFlowTemplate
}

type Bearer struct {
	Rules           RuleIDs
	Local           Tunnel
	Remote          Tunnel
	UplinkBitrate   uint64
	DownlinkBitrate uint64
	QCI             uint8
	ARP             uint8
}

type Establishment struct {
	Quarantined                          bool // Hold both gates on every bearer until the new UP-SEID is durable.
	DefaultGateClosed                    bool
	APNAMBRUplinkBPS, APNAMBRDownlinkBPS uint64
	CPSEID                               uint64
	UEIPv4                               netip.Addr
	UEIPv6Prefix                         netip.Prefix
	Local                                Tunnel
	Remote                               Tunnel
	UplinkBitrate                        uint64
	DownlinkBitrate                      uint64
	QCI                                  uint8
	ARP                                  uint8
	AdditionalBearers                    []BearerPlan
	// Quotas are the session's online-charging URRs; QuotaURR is the one
	// the default bearer is charged to.
	Quotas   []Quota
	QuotaURR uint32
}

type Session struct {
	HasAPNAMBR   bool
	CPSEID       uint64
	UPSEID       uint64
	UEIPv4       netip.Addr
	UEIPv6Prefix netip.Prefix
	Local        Tunnel
	Remote       Tunnel
	DefaultRules RuleIDs
	Bearers      []Bearer
}

type Association struct {
	EndMarkers   bool
	NodeAddress  netip.Addr
	NodeFQDN     string
	RecoveryTime time.Time
	Established  time.Time
	LastSeen     time.Time
}

type Client struct {
	pathGate                                sync.RWMutex
	reconciled                              bool
	pathFailureReports, pathRecoveryReports atomic.Uint64
	config                                  Config
	endpoint                                *pfcptransport.Endpoint

	mu                        sync.RWMutex
	association               *Association
	lastRecovery              time.Time
	upSEIDByCP                map[uint64]uint64
	usageLedger               *usagereport.Ledger
	usageLedgerRemoveFailures atomic.Uint64
	errorIndicationReports    atomic.Uint64
	// immediateUsageFailures counts response usage reports (Query URR,
	// Session Deletion) that could not be decoded or recorded.
	immediateUsageFailures atomic.Uint64
}

func New(config Config) (*Client, error) {
	if err := config.QCIDSCP.Validate(); err != nil {
		return nil, err
	}
	if !pfcp.SameEndpointFamily(config.Listen.Addr(), config.Advertise) || !pfcp.SameEndpointFamily(config.Advertise, config.Remote.Addr()) || config.Remote.Port() == 0 {
		return nil, errors.New("pgwc PFCP: listen, advertise and remote require unicast addresses in one family and a non-zero remote port")
	}
	if config.EnterpriseID == 10415 {
		return nil, errors.New("pgwc PFCP: enterprise ID 10415 is reserved for 3GPP")
	}
	config.Advertise = config.Advertise.Unmap()
	config.Remote = netip.AddrPortFrom(config.Remote.Addr().Unmap(), config.Remote.Port())
	if config.StartedAt.IsZero() {
		config.StartedAt = time.Now().UTC()
	}
	if config.UsageReportingThreshold == 0 {
		config.UsageReportingThreshold = 1 << 30
	}
	usageLedger, err := usagereport.OpenLedger(config.UsageLedger)
	if err != nil {
		return nil, fmt.Errorf("pgwc PFCP: open usage-report ledger: %w", err)
	}
	client := &Client{config: config, upSEIDByCP: make(map[uint64]uint64), usageLedger: usageLedger}
	endpoint, err := pfcptransport.Listen(config.Listen, client.handle, config.Transport)
	if err != nil {
		return nil, errors.Join(err, usageLedger.Close())
	}
	client.endpoint = endpoint
	return client, nil
}

func (c *Client) Serve(ctx context.Context) error { return c.endpoint.Serve(ctx) }
func (c *Client) Close() error                    { return errors.Join(c.endpoint.Close(), c.usageLedger.Close()) }
func (c *Client) LocalAddr() netip.AddrPort       { return c.endpoint.LocalAddr() }
func (c *Client) TransportCounters() pfcptransport.Counters {
	return c.endpoint.Counters()
}

func (c *Client) UsageLedgerStats() usagereport.LedgerStats { return c.usageLedger.Stats() }

// ErrorIndicationReports counts Error Indication Reports from the PGW-U.
func (c *Client) ErrorIndicationReports() uint64 { return c.errorIndicationReports.Load() }

func (c *Client) UsageLedgerRemoveFailures() uint64 { return c.usageLedgerRemoveFailures.Load() }

// ImmediateUsageFailures counts Query URR and Session Deletion usage reports
// that could not be decoded or recorded; that usage is missing from charging.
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

// QueryUsage asks the PGW-U for the usage of the given URRs since their last
// reports (all URRs of the session when none is given), with Query URR in a
// Session Modification Request (TS 29.244 clause 7.5.4.10). The reports also
// reach OnUsage.
func (c *Client) QueryUsage(ctx context.Context, session Session, urrIDs ...uint32) ([]usagereport.Report, error) {
	if _, ok := c.Association(); !ok {
		return nil, ErrNotAssociated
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
		return nil, errors.New("query usage: wrong response SEID")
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
	c.pathGate.Lock()
	defer c.pathGate.Unlock()
	if c.reconciled {
		c.endpoint.ResetNodeReportEpoch()
	}
	c.reconciled = false
	nodeID, _ := pfcp.NewNodeIDIE(c.config.Advertise, "")
	recovery, _ := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationSetupRequest},
		IEs:    []pfcp.IE{nodeID, recovery},
	})
	if err != nil {
		return fmt.Errorf("associate PGW-U %s: %w", c.config.Remote, err)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("associate PGW-U %s: %w", c.config.Remote, err)
	}
	nodeIE, nodeOK := response.Find(pfcp.IENodeID)
	recoveryIE, recoveryOK := response.Find(pfcp.IERecoveryTimeStamp)
	if !nodeOK || !recoveryOK {
		return pfcp.ErrMissingIE
	}
	nodeAddress, nodeFQDN, err := nodeIE.NodeID()
	if err != nil {
		return err
	}
	recoveryTime, err := recoveryIE.RecoveryTimeStamp()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	c.mu.Lock()
	restarted := !c.lastRecovery.IsZero() && !c.lastRecovery.Equal(recoveryTime)
	features := pfcp.FindAllIEs(response.IEs, pfcp.IEUPFunctionFeatures)
	c.association = &Association{EndMarkers: len(features) == 1 && features[0].SupportsEndMarkers(), NodeAddress: nodeAddress, NodeFQDN: nodeFQDN, RecoveryTime: recoveryTime, Established: now, LastSeen: now}
	c.lastRecovery = recoveryTime
	c.mu.Unlock()
	if restarted {
		c.endpoint.ResetNodeReportEpoch()
		return ErrPeerRestarted
	}
	return nil
}

func (c *Client) Heartbeat(ctx context.Context) error {
	recovery, _ := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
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
	c.pathGate.Lock()
	defer c.pathGate.Unlock()
	c.mu.Lock()
	if c.association == nil {
		c.mu.Unlock()
		return ErrNotAssociated
	}
	if !c.lastRecovery.IsZero() && !c.lastRecovery.Equal(recoveryTime) {
		c.reconciled = false
		c.endpoint.ResetNodeReportEpoch()
		c.association = nil
		c.lastRecovery = recoveryTime
		c.mu.Unlock()
		return ErrPeerRestarted
	}
	c.lastRecovery = recoveryTime
	c.association.LastSeen = time.Now().UTC()
	c.mu.Unlock()
	return nil
}

// CompleteReconciliation tells the PGW-U that every authoritative session has
// been replayed. The PGW-U may then remove any rule set that was not reaffirmed
// and resume accepting new sessions.
func (c *Client) CompleteReconciliation(ctx context.Context) error {
	c.pathGate.Lock()
	defer c.pathGate.Unlock()
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	nodeID, _ := pfcp.NewNodeIDIE(c.config.Advertise, "")
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageAssociationUpdateRequest},
		IEs:    []pfcp.IE{nodeID},
	})
	if err != nil {
		return fmt.Errorf("complete PGW-U reconciliation: %w", err)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("complete PGW-U reconciliation: %w", err)
	}
	if !c.reconciled {
		c.endpoint.ResetNodeReportEpoch()
	}
	c.reconciled = true
	return nil
}

// MarkUnavailable prevents new PFCP session operations while a failed
// association is inside its grace/reconnect path. Existing PGW-U rules are not
// touched.
func (c *Client) MarkUnavailable() {
	c.pathGate.Lock()
	defer c.pathGate.Unlock()
	if c.reconciled && c.endpoint != nil {
		c.endpoint.ResetNodeReportEpoch()
	}
	c.reconciled = false
	c.mu.Lock()
	c.association = nil
	c.mu.Unlock()
}

func (c *Client) Establish(ctx context.Context, plan Establishment) (Session, error) {
	if _, ok := c.Association(); !ok {
		return Session{}, ErrNotAssociated
	}
	if err := validateEstablishment(plan); err != nil {
		return Session{}, err
	}
	ies, err := c.establishmentIEs(plan)
	if err != nil {
		return Session{}, err
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionEstablishmentRequest},
		IEs:    ies,
	})
	if err != nil {
		return Session{}, fmt.Errorf("establish PGW-U session: %w", err)
	}
	if response.Header.SEID != plan.CPSEID {
		return Session{}, fmt.Errorf("establish PGW-U session: response CP-SEID %d, expected %d", response.Header.SEID, plan.CPSEID)
	}
	if err := accepted(response); err != nil {
		return Session{}, fmt.Errorf("establish PGW-U session: %w", err)
	}
	fseidIE, ok := response.Find(pfcp.IEFSEID)
	if !ok {
		return Session{}, pfcp.ErrMissingIE
	}
	fseid, err := fseidIE.FSEID()
	if err != nil {
		return Session{}, err
	}
	if c.config.Remote.Addr().Is6() && !fseid.HasEndpoint(c.config.Remote.Addr()) {
		return Session{}, errors.New("PFCP: UP F-SEID does not contain the configured IPv6 session endpoint")
	}
	session := Session{
		HasAPNAMBR: plan.APNAMBRUplinkBPS != 0 || plan.APNAMBRDownlinkBPS != 0,
		CPSEID:     plan.CPSEID, UPSEID: fseid.SEID, UEIPv4: plan.UEIPv4.Unmap(), UEIPv6Prefix: plan.UEIPv6Prefix,
		Local: canonicalTunnel(plan.Local), Remote: canonicalTunnel(plan.Remote), DefaultRules: defaultRuleIDs(),
	}
	for _, bearer := range plan.AdditionalBearers {
		session.Bearers = append(session.Bearers, installedBearer(bearer))
	}
	c.mu.Lock()
	c.upSEIDByCP[session.CPSEID] = session.UPSEID
	c.mu.Unlock()
	return session, nil
}

func (c *Client) UpdateRemote(ctx context.Context, session *Session, remote Tunnel) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("pgwc PFCP: invalid session")
	}
	if err := validateTunnel(remote); err != nil {
		return err
	}
	update := defaultDownlinkFARUpdate(*session, remote)
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID},
		IEs:    []pfcp.IE{update},
	})
	if err != nil {
		return fmt.Errorf("update PGW-U remote tunnel: %w", err)
	}
	if response.Header.SEID != session.CPSEID {
		return errors.New("update PGW-U remote tunnel: wrong response SEID")
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("update PGW-U remote tunnel: %w", err)
	}
	session.Remote = canonicalTunnel(remote)
	return nil
}

// defaultDownlinkFARUpdate points the default bearer's downlink FAR at remote.
func defaultDownlinkFARUpdate(session Session, remote Tunnel) pfcp.IE {
	downlinkFAR := session.DefaultRules.DownlinkFAR
	if downlinkFAR == 0 {
		downlinkFAR = 2
	}
	return downlinkFARUpdate(downlinkFAR, remote, 0)
}

func downlinkFARUpdate(id uint32, remote Tunnel, mark pfcp.TransportMark) pfcp.IE {
	return downlinkUpdate(id, remote, mark, false)
}

func downlinkUpdate(id uint32, remote Tunnel, mark pfcp.TransportMark, endMarker bool) pfcp.IE {
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, id)
	action, _ := pfcp.NewApplyActionIE(pfcp.ApplyForward)
	destination, _ := pfcp.NewInterfaceIE(pfcp.IEDestinationInterface, pfcp.InterfaceAccess)
	outer, _ := pfcp.NewOuterHeaderCreationIE(pfcp.GTPUHeader(remote.TEID, remote.IP))
	parameters := mark.AppendTo([]pfcp.IE{destination, outer})
	if endMarker {
		parameters = append(parameters, pfcp.NewPFCPSMReqFlagsIE(pfcp.SMReqSendEndMarker))
	}
	forwarding, _ := pfcp.NewGroupedIE(pfcp.IEUpdateForwardingParameters, parameters...)
	update, _ := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, farID, action, forwarding)
	return update
}

// AddBearer atomically installs one TFT-classified dedicated bearer in an
// existing Sxb session.
func (c *Client) AddBearer(ctx context.Context, session *Session, plan BearerPlan) error {
	if err := validateClientSession(session); err != nil {
		return err
	}
	if err := validateBearerPlan(plan); err != nil {
		return err
	}
	if err := ensureRuleIDsAvailable(*session, plan.Rules); err != nil {
		return err
	}
	ies, err := c.bearerCreateIEs(session.UEIPv4, session.UEIPv6Prefix, plan, session.HasAPNAMBR, false)
	if err != nil {
		return err
	}
	if err := c.modifySession(ctx, session, "add PGW-U dedicated bearer", ies); err != nil {
		return err
	}
	session.Bearers = append(session.Bearers, installedBearer(plan))
	return nil
}

// UpdateBearerQoS replaces a dedicated bearer's gates-open QER, MBR, and
// optional Lodestar QCI/ARP metadata while preserving its classifier rules.
func (c *Client) UpdateBearerQoS(ctx context.Context, session *Session, ids RuleIDs, qci, arp uint8, uplinkBps, downlinkBps uint64) error {
	if err := validateClientSession(session); err != nil {
		return err
	}
	index := findBearer(*session, ids)
	if index < 0 {
		return errors.New("pgwc PFCP: dedicated bearer not found")
	}
	if qci == 0 || qci == 255 || arp == 0 || arp > 15 {
		return errors.New("pgwc PFCP: invalid QCI/ARP")
	}
	if err := validateBitrates(uplinkBps, downlinkBps); err != nil {
		return err
	}
	// TS 23.401 5.4.2.1 excludes changes between GBR and non-GBR in place.
	oldResource, oldKnown := gtpv2.NonGBRQCI(session.Bearers[index].QCI)
	newResource, newKnown := gtpv2.NonGBRQCI(qci)
	if (session.HasAPNAMBR && (!oldKnown || !newKnown)) || (oldKnown && newKnown && oldResource != newResource) {
		return errors.New("pgwc PFCP: changing dedicated bearer resource type requires bearer replacement")
	}
	qer, err := createQER(pfcp.IEUpdateQER, ids.QER, uplinkBps, downlinkBps, c.config.EnterpriseID, qci, arp)
	if err != nil {
		return err
	}
	updates := []pfcp.IE{qer}
	if mark := c.config.QCIDSCP.For(qci); mark != 0 {
		updates = append(updates, downlinkFARUpdate(ids.DownlinkFAR, session.Bearers[index].Remote, mark))
	}
	if err := c.modifySession(ctx, session, "update PGW-U dedicated bearer QoS", updates); err != nil {
		return err
	}
	bearer := &session.Bearers[index]
	bearer.QCI, bearer.ARP = qci, arp
	bearer.UplinkBitrate, bearer.DownlinkBitrate = uplinkBps, downlinkBps
	return nil
}

// CloseDedicatedGate preserves the two classifier directions, MBR, QCI and
// ARP while closing both gates of the original dedicated QER.
func (c *Client) CloseDedicatedGate(ctx context.Context, s *Session, ids RuleIDs) error {
	if err := validateClientSession(s); err != nil {
		return err
	}
	i := findBearer(*s, ids)
	if i < 0 {
		return errors.New("pgwc PFCP: dedicated bearer not found")
	}
	b := s.Bearers[i]
	q, err := gatedQER(pfcp.IEUpdateQER, ids.QER, b.UplinkBitrate, b.DownlinkBitrate, c.config.EnterpriseID, b.QCI, b.ARP, false)
	if err != nil {
		return err
	}
	return c.modifySession(ctx, s, "close dedicated QER after resource loss", []pfcp.IE{q})
}

// SetAPNRate updates the pre-existing aggregate QER shared by all non-GBR
// PDRs in this PDN, leaving bearer-specific QERs and the GBR path intact.
func (c *Client) SetAPNRate(ctx context.Context, s *Session, ul, dl uint64) error {
	if err := validateClientSession(s); err != nil {
		return err
	}
	if !s.HasAPNAMBR || ul == 0 || dl == 0 {
		return errors.New("pgwc: shared APN-AMBR QER required")
	}
	if err := validateBitrates(ul, dl); err != nil {
		return err
	}
	qer, err := createQER(pfcp.IEUpdateQER, pfcp.APNAMBRQERID, ul, dl, 0, 0, 0)
	if err != nil {
		return err
	}
	return c.modifySession(ctx, s, "update PGW-U APN-AMBR", []pfcp.IE{qer})
}

// SetDefaultGate retains the bearer MBR while replacing only the default QER.
func (c *Client) SetDefaultGate(ctx context.Context, s *Session, open bool, ul, dl uint64) error {
	if err := validateClientSession(s); err != nil {
		return err
	}
	if err := validateBitrates(ul, dl); err != nil {
		return err
	}
	qer, err := gatedQER(pfcp.IEUpdateQER, s.DefaultRules.QER, ul, dl, 0, 0, 0, open)
	if err != nil {
		return err
	}
	return c.modifySession(ctx, s, "set PGW-U default gate", []pfcp.IE{qer})
}

func (c *Client) UpdateBearerRemote(ctx context.Context, session *Session, ids RuleIDs, remote Tunnel) error {
	if err := validateClientSession(session); err != nil {
		return err
	}
	index := findBearer(*session, ids)
	if index < 0 {
		return errors.New("pgwc PFCP: dedicated bearer not found")
	}
	if err := validateTunnel(remote); err != nil {
		return err
	}
	update := downlinkFARUpdate(ids.DownlinkFAR, remote, 0)
	if err := c.modifySession(ctx, session, "update PGW-U dedicated bearer tunnel", []pfcp.IE{update}); err != nil {
		return err
	}
	session.Bearers[index].Remote = canonicalTunnel(remote)
	return nil
}

// RemoveBearer sends every rule ID owned by one dedicated bearer. PGW-U
// rejects partial rule removal, so no half-installed classifier can commit.
func (c *Client) RemoveBearer(ctx context.Context, session *Session, ids RuleIDs) error {
	if err := validateClientSession(session); err != nil {
		return err
	}
	index := findBearer(*session, ids)
	if index < 0 {
		return errors.New("pgwc PFCP: dedicated bearer not found")
	}
	ies := make([]pfcp.IE, 0, len(ids.UplinkPDRs)+len(ids.DownlinkPDRs)+4)
	for _, id := range append(append([]uint16(nil), ids.UplinkPDRs...), ids.DownlinkPDRs...) {
		idIE, _ := pfcp.NewPDRIDIE(id)
		grouped, _ := pfcp.NewGroupedIE(pfcp.IERemovePDR, idIE)
		ies = append(ies, grouped)
	}
	for _, item := range []struct {
		groupType uint16
		idType    uint16
		id        uint32
	}{
		{pfcp.IERemoveFAR, pfcp.IEFARID, ids.UplinkFAR},
		{pfcp.IERemoveFAR, pfcp.IEFARID, ids.DownlinkFAR},
		{pfcp.IERemoveQER, pfcp.IEQERID, ids.QER},
		{pfcp.IERemoveURR, pfcp.IEURRID, ids.URR},
	} {
		idIE, _ := pfcp.NewUint32IE(item.idType, item.id)
		grouped, _ := pfcp.NewGroupedIE(item.groupType, idIE)
		ies = append(ies, grouped)
	}
	if err := c.modifySession(ctx, session, "remove PGW-U dedicated bearer", ies); err != nil {
		return err
	}
	session.Bearers = append(session.Bearers[:index], session.Bearers[index+1:]...)
	return nil
}

func (c *Client) modifySession(ctx context.Context, session *Session, operation string, ies []pfcp.IE) error {
	return c.sendModification(ctx, session, operation, ies, c.endpoint.Do)
}

func (c *Client) sendModification(ctx context.Context, session *Session, operation string, ies []pfcp.IE, send func(context.Context, netip.AddrPort, pfcp.Message) (pfcp.Message, error)) error {
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	response, err := send(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID},
		IEs:    ies,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	if response.Header.SEID != session.CPSEID {
		return fmt.Errorf("%s: wrong response SEID", operation)
	}
	if err := accepted(response); err != nil {
		return fmt.Errorf("%s: %w", operation, err)
	}
	return nil
}

// Probe asks the PGW-U whether it still holds session under the UP-SEID this
// PGW-C recorded. The PGW-U rejects an empty Session Modification, so the
// probe re-sends the default bearer's downlink FAR pointing at the S5-U tunnel
// this PGW-C recorded (session.Remote). A PGW-U that holds the session with
// that tunnel changes no rule; one holding an older tunnel takes the PGW-C's.
// It returns nil only when the PGW-U accepted it for this CP-SEID, and a
// *RejectedError when the PGW-U answered with another cause, such as Session
// context not found once it no longer has the UP-SEID.
func (c *Client) Probe(ctx context.Context, session Session) error {
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("pgwc PFCP: invalid session")
	}
	if err := validateTunnel(session.Remote); err != nil {
		return err
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionModificationRequest, SEID: session.UPSEID},
		IEs:    []pfcp.IE{defaultDownlinkFARUpdate(session, session.Remote)},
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

func validateClientSession(session *Session) error {
	if session == nil || session.CPSEID == 0 || session.UPSEID == 0 || !validPDN(session.UEIPv4, session.UEIPv6Prefix) {
		return errors.New("pgwc PFCP: invalid session")
	}
	return nil
}

func ensureRuleIDsAvailable(session Session, ids RuleIDs) error {
	pdrs, fars, qers, urrs := clientSessionRuleIDs(session)
	for _, id := range append(append([]uint16(nil), ids.UplinkPDRs...), ids.DownlinkPDRs...) {
		if pdrs[id] {
			return fmt.Errorf("pgwc PFCP: PDR ID %d already exists", id)
		}
	}
	for _, id := range []uint32{ids.UplinkFAR, ids.DownlinkFAR} {
		if fars[id] {
			return fmt.Errorf("pgwc PFCP: FAR ID %d already exists", id)
		}
	}
	if qers[ids.QER] {
		return fmt.Errorf("pgwc PFCP: QER ID %d already exists", ids.QER)
	}
	if urrs[ids.URR] {
		return fmt.Errorf("pgwc PFCP: URR ID %d already exists", ids.URR)
	}
	return nil
}

func clientSessionRuleIDs(session Session) (map[uint16]bool, map[uint32]bool, map[uint32]bool, map[uint32]bool) {
	pdrs, fars, qers, urrs := make(map[uint16]bool), make(map[uint32]bool), make(map[uint32]bool), make(map[uint32]bool)
	defaultIDs := session.DefaultRules
	if len(defaultIDs.UplinkPDRs) == 0 {
		defaultIDs = defaultRuleIDs()
	}
	for _, id := range append(append([]uint16(nil), defaultIDs.UplinkPDRs...), defaultIDs.DownlinkPDRs...) {
		pdrs[id] = true
	}
	fars[defaultIDs.UplinkFAR], fars[defaultIDs.DownlinkFAR], qers[defaultIDs.QER], urrs[defaultIDs.URR] = true, true, true, true
	for _, bearer := range session.Bearers {
		for _, id := range append(append([]uint16(nil), bearer.Rules.UplinkPDRs...), bearer.Rules.DownlinkPDRs...) {
			pdrs[id] = true
		}
		fars[bearer.Rules.UplinkFAR], fars[bearer.Rules.DownlinkFAR] = true, true
		qers[bearer.Rules.QER], urrs[bearer.Rules.URR] = true, true
	}
	return pdrs, fars, qers, urrs
}

func findBearer(session Session, ids RuleIDs) int {
	for index := range session.Bearers {
		if equalRuleIDs(session.Bearers[index].Rules, ids) {
			return index
		}
	}
	return -1
}

func equalRuleIDs(left, right RuleIDs) bool {
	if left.UplinkFAR != right.UplinkFAR || left.DownlinkFAR != right.DownlinkFAR || left.QER != right.QER || left.URR != right.URR ||
		len(left.UplinkPDRs) != len(right.UplinkPDRs) || len(left.DownlinkPDRs) != len(right.DownlinkPDRs) {
		return false
	}
	for index := range left.UplinkPDRs {
		if left.UplinkPDRs[index] != right.UplinkPDRs[index] {
			return false
		}
	}
	for index := range left.DownlinkPDRs {
		if left.DownlinkPDRs[index] != right.DownlinkPDRs[index] {
			return false
		}
	}
	return true
}

func (c *Client) Delete(ctx context.Context, session Session) error {
	return c.deleteSession(ctx, session, false)
}

// DeleteIfPresent also accepts a correlated missing-session response on
// recovery of a prior, possibly acknowledged, PFCP Session Deletion.
func (c *Client) DeleteIfPresent(ctx context.Context, session Session) error {
	if _, ok := c.Association(); !ok {
		return ErrNotAssociated
	}
	return c.deleteSession(ctx, session, true)
}

func (c *Client) deleteSession(ctx context.Context, session Session, allowAbsent bool) error {
	if session.CPSEID == 0 || session.UPSEID == 0 {
		return errors.New("pgwc PFCP: invalid session")
	}
	response, err := c.endpoint.Do(ctx, c.config.Remote, pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionDeletionRequest, SEID: session.UPSEID},
	})
	if err != nil {
		return fmt.Errorf("delete PGW-U session: %w", err)
	}
	if allowAbsent && (!response.Header.HasSEID || len(pfcp.FindAllIEs(response.IEs, pfcp.IECause)) != 1) {
		return errors.New("delete PGW-U session: invalid deletion confirmation")
	}
	err = accepted(response)
	var rejected *RejectedError
	missing := allowAbsent && response.Header.HasSEID && errors.As(err, &rejected) && rejected.Cause == pfcp.CauseSessionNotFound && response.Header.SEID == 0
	if !missing {
		if response.Header.SEID != session.CPSEID {
			return errors.New("delete PGW-U session: wrong response SEID")
		}
		if err != nil {
			return fmt.Errorf("delete PGW-U session: %w", err)
		}
	}
	if !missing {
		// TS 29.244 clause 7.5.7.2: the final usage of every URR.
		c.acceptResponseUsage(session.CPSEID, response.IEs, pfcp.IEUsageReportSessionDeletion)
	}
	c.mu.Lock()
	delete(c.upSEIDByCP, session.CPSEID)
	c.mu.Unlock()
	if err := c.usageLedger.RemoveSession(session.CPSEID); err != nil {
		c.usageLedgerRemoveFailures.Add(1)
	}
	return nil
}

func (c *Client) handle(_ context.Context, peer netip.AddrPort, request pfcp.Message) (*pfcp.Message, error) {
	peer = netip.AddrPortFrom(peer.Addr().Unmap(), peer.Port())
	if peer != c.config.Remote {
		return nil, nil
	}
	switch request.Header.MessageType {
	case pfcp.MessageHeartbeatRequest:
		recovery, _ := pfcp.NewRecoveryTimeStampIE(c.config.StartedAt)
		return &pfcp.Message{Header: pfcp.Header{Version: pfcp.Version, MessageType: pfcp.MessageHeartbeatResponse}, IEs: []pfcp.IE{recovery}}, nil
	case pfcp.MessageNodeReportRequest:
		return c.handlePathReport(request), nil
	case pfcp.MessageSessionReportRequest:
		return c.handleSessionReport(request), nil
	default:
		return nil, nil
	}
}

func (c *Client) handleSessionReport(request pfcp.Message) *pfcp.Message {
	cpSEID := request.Header.SEID
	c.mu.RLock()
	upSEID, found := c.upSEIDByCP[cpSEID]
	association := c.association
	c.mu.RUnlock()
	respond := func(cause uint8) *pfcp.Message {
		return &pfcp.Message{
			Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionReportResponse, SEID: upSEID},
			IEs:    []pfcp.IE{pfcp.NewCauseIE(cause)},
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
	reportType, err := reportTypeIE.ReportType()
	if err != nil || reportType&^(pfcp.ReportUsage|pfcp.ReportErrorIndication) != 0 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	// TS 23.007 clause 21.8 has the PGW delete the bearer or the PDN
	// connection on an Error Indication from the SGW. This PGW-C only records
	// the report: the SGW-U holds back Error Indications while its sessions
	// may be restored, so a report here means the SGW lost that tunnel.
	errorIEs := pfcp.FindAllIEs(request.IEs, pfcp.IEErrorIndicationReport)
	if reportType&pfcp.ReportErrorIndication != 0 {
		if len(errorIEs) != 1 {
			return respond(pfcp.CauseMandatoryIEMissing)
		}
		remotes, err := errorIEs[0].ErrorIndicationReport()
		if err != nil {
			return respond(pfcp.CauseMandatoryIEIncorrect)
		}
		report := ErrorIndicationReport{CPSEID: cpSEID, Remote: make([]Tunnel, 0, len(remotes))}
		for _, remote := range remotes {
			address := remote.IPv4
			if !address.IsValid() {
				address = remote.IPv6
			}
			report.Remote = append(report.Remote, Tunnel{TEID: remote.TEID, IP: address.Unmap()})
		}
		c.errorIndicationReports.Add(1)
		if c.config.OnErrorIndication != nil {
			c.config.OnErrorIndication(report)
		}
	} else if len(errorIEs) != 0 {
		return respond(pfcp.CauseMandatoryIEIncorrect)
	}
	if reportType&pfcp.ReportUsage == 0 {
		return respond(pfcp.CauseRequestAccepted)
	}
	usageIEs := pfcp.FindAllIEs(request.IEs, pfcp.IEUsageReportSessionReport)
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
	result, err := c.usageLedger.Accept(association.RecoveryTime, reports)
	if err != nil {
		return respond(pfcp.CauseSystemFailure)
	}
	if len(result.Reports) != 0 && c.config.OnUsage != nil {
		c.config.OnUsage(cpSEID, result.Reports)
	}
	return respond(pfcp.CauseRequestAccepted)
}

func (c *Client) establishmentIEs(plan Establishment) ([]pfcp.IE, error) {
	nodeID, _ := pfcp.NewNodeIDIE(c.config.Advertise, "")
	cpFSEID, _ := pfcp.EndpointFSEIDIE(plan.CPSEID, c.config.Advertise)
	ruleIDs := defaultRuleIDs()
	hasAMBR := plan.APNAMBRUplinkBPS != 0 || plan.APNAMBRDownlinkBPS != 0
	uplinkPDR, err := createPDR(1, 100, pfcp.InterfaceAccess, plan.UEIPv4, plan.UEIPv6Prefix, false, &plan.Local, true, nil, ruleIDs.UplinkFAR, ruleIDs.QER, ruleIDs.URR, hasAMBR, plan.QuotaURR)
	if err != nil {
		return nil, err
	}
	downlinkPDR, err := createPDR(2, 100, pfcp.InterfaceCore, plan.UEIPv4, plan.UEIPv6Prefix, true, nil, false, nil, ruleIDs.DownlinkFAR, ruleIDs.QER, ruleIDs.URR, hasAMBR, plan.QuotaURR)
	if err != nil {
		return nil, err
	}
	uplinkFAR, err := createForwardingFAR(1, pfcp.InterfaceCore, nil, 0)
	if err != nil {
		return nil, err
	}
	downlinkFAR, err := createForwardingFAR(2, pfcp.InterfaceAccess, &plan.Remote, c.config.QCIDSCP.For(plan.QCI))
	if err != nil {
		return nil, err
	}
	qer, err := gatedQER(pfcp.IECreateQER, ruleIDs.QER, plan.UplinkBitrate, plan.DownlinkBitrate, c.config.EnterpriseID, plan.QCI, plan.ARP, !plan.DefaultGateClosed && !plan.Quarantined)
	if err != nil {
		return nil, err
	}
	urr, err := createURR(pfcp.IECreateURR, ruleIDs.URR, c.config.UsageReportingThreshold)
	if err != nil {
		return nil, err
	}
	// The default bearer uses nine IEs plus an optional APN-AMBR QER.
	ies := make([]pfcp.IE, 0, 10)
	typeIE := pfcp.IE{Type: pfcp.IEPDNType, Value: []byte{pdnType(plan.UEIPv4, plan.UEIPv6Prefix)}}
	ies = append(ies, nodeID, cpFSEID, uplinkPDR, downlinkPDR, uplinkFAR, downlinkFAR, qer, urr, typeIE)
	if hasAMBR {
		aggregate, err := createQER(pfcp.IECreateQER, pfcp.APNAMBRQERID, plan.APNAMBRUplinkBPS, plan.APNAMBRDownlinkBPS, 0, 0, 0)
		if err != nil {
			return nil, err
		}
		ies = append(ies, aggregate)
	}
	for _, bearer := range plan.AdditionalBearers {
		created, err := c.bearerCreateIEs(plan.UEIPv4, plan.UEIPv6Prefix, bearer, hasAMBR, plan.Quarantined)
		if err != nil {
			return nil, err
		}
		ies = append(ies, created...)
	}
	for _, quota := range plan.Quotas {
		urr, err := quotaURR(pfcp.IECreateURR, quota)
		if err != nil {
			return nil, err
		}
		ies = append(ies, urr)
	}
	return ies, nil
}

func createPDR(id uint16, precedence uint32, source uint8, ue netip.Addr, prefix netip.Prefix, destination bool, local *Tunnel, removeOuter bool, sdf *pfcp.SDFFilter, farID, qerID, urrID uint32, aggregate bool, quotaURR uint32) (pfcp.IE, error) {
	pdrID, _ := pfcp.NewPDRIDIE(id)
	precedenceIE, _ := pfcp.NewUint32IE(pfcp.IEPrecedence, precedence)
	sourceIE, _ := pfcp.NewInterfaceIE(pfcp.IESourceInterface, source)
	ueIE, err := pfcp.NewUEIPAddressesIE(ue, prefix, destination)
	if err != nil {
		return pfcp.IE{}, err
	}
	pdiChildren := make([]pfcp.IE, 0, 4)
	pdiChildren = append(pdiChildren, sourceIE, ueIE)
	if local != nil {
		fteid, err := pfcp.NewFTEIDIE(pfcp.TunnelFTEID(local.TEID, local.IP))
		if err != nil {
			return pfcp.IE{}, err
		}
		pdiChildren = append(pdiChildren, fteid)
	}
	if sdf != nil {
		sdfIE, err := pfcp.NewSDFFilterIE(*sdf)
		if err != nil {
			return pfcp.IE{}, err
		}
		pdiChildren = append(pdiChildren, sdfIE)
	}
	pdi, _ := pfcp.NewGroupedIE(pfcp.IEPDI, pdiChildren...)
	far, _ := pfcp.NewUint32IE(pfcp.IEFARID, farID)
	qer, _ := pfcp.NewUint32IE(pfcp.IEQERID, qerID)
	urr, _ := pfcp.NewUint32IE(pfcp.IEURRID, urrID)
	children := make([]pfcp.IE, 0, 9)
	children = append(children, pdrID, precedenceIE, pdi, far, qer, urr)
	if quotaURR != 0 {
		// TS 29.244 clause 7.5.2.2: a PDR may reference several URRs.
		quota, err := pfcp.NewUint32IE(pfcp.IEURRID, quotaURR)
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, quota)
	}
	if aggregate {
		shared, err := pfcp.NewUint32IE(pfcp.IEQERID, pfcp.APNAMBRQERID)
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, shared)
	}
	if removeOuter {
		removal, _ := pfcp.NewOuterHeaderRemovalIE(pfcp.GTPURemoval(local.IP))
		children = append(children, removal)
	}
	return pfcp.NewGroupedIE(pfcp.IECreatePDR, children...)
}

func createURR(groupType uint16, id uint32, thresholdBytes uint64) (pfcp.IE, error) {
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

func createForwardingFAR(id uint32, destination uint8, remote *Tunnel, mark pfcp.TransportMark) (pfcp.IE, error) {
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, id)
	action, _ := pfcp.NewApplyActionIE(pfcp.ApplyForward)
	destinationIE, _ := pfcp.NewInterfaceIE(pfcp.IEDestinationInterface, destination)
	parameters := mark.AppendTo([]pfcp.IE{destinationIE})
	if remote != nil {
		outer, err := pfcp.NewOuterHeaderCreationIE(pfcp.GTPUHeader(remote.TEID, remote.IP))
		if err != nil {
			return pfcp.IE{}, err
		}
		parameters = append(parameters, outer)
	}
	forwarding, _ := pfcp.NewGroupedIE(pfcp.IEForwardingParameters, parameters...)
	return pfcp.NewGroupedIE(pfcp.IECreateFAR, farID, action, forwarding)
}

func createQER(groupType uint16, id uint32, uplinkBps, downlinkBps uint64, enterpriseID uint16, qci, arp uint8) (pfcp.IE, error) {
	return gatedQER(groupType, id, uplinkBps, downlinkBps, enterpriseID, qci, arp, true)
}

func gatedQER(groupType uint16, id uint32, uplinkBps, downlinkBps uint64, enterpriseID uint16, qci, arp uint8, open bool) (pfcp.IE, error) {
	qerID, _ := pfcp.NewUint32IE(pfcp.IEQERID, id)
	children := []pfcp.IE{qerID, pfcp.NewGateStatusIE(open, open)}
	if uplinkBps > 0 || downlinkBps > 0 {
		mbr, err := pfcp.NewBitRateIE(pfcp.IEMBR, uplinkBps/1000, downlinkBps/1000)
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, mbr)
	}
	if enterpriseID != 0 && qci != 0 && arp != 0 {
		metadata, err := pfcp.NewVendorBearerQoSIE(pfcp.BearerQoSMetadata{EnterpriseID: enterpriseID, QCI: qci, ARP: arp})
		if err != nil {
			return pfcp.IE{}, err
		}
		children = append(children, metadata)
	}
	return pfcp.NewGroupedIE(groupType, children...)
}

func (c *Client) bearerCreateIEs(ue netip.Addr, prefix netip.Prefix, plan BearerPlan, hasAMBR, quarantined bool) ([]pfcp.IE, error) {
	nonGBR, known := gtpv2.NonGBRQCI(plan.QCI)
	if hasAMBR && !known {
		return nil, fmt.Errorf("no resource type for QCI %d", plan.QCI)
	}
	member := hasAMBR && nonGBR
	uplinkPlans, downlinkPlans, err := directionalSDFPlans(plan.TFT)
	if err != nil {
		return nil, err
	}
	ies := make([]pfcp.IE, 0, len(uplinkPlans)+len(downlinkPlans)+4)
	for index, sdf := range uplinkPlans {
		pdr, err := createPDR(plan.Rules.UplinkPDRs[index], sdf.Precedence, pfcp.InterfaceAccess, ue, prefix, false, &plan.Local, true, &sdf.Filter, plan.Rules.UplinkFAR, plan.Rules.QER, plan.Rules.URR, member, plan.QuotaURR)
		if err != nil {
			return nil, err
		}
		ies = append(ies, pdr)
	}
	for index, sdf := range downlinkPlans {
		pdr, err := createPDR(plan.Rules.DownlinkPDRs[index], sdf.Precedence, pfcp.InterfaceCore, ue, prefix, true, nil, false, &sdf.Filter, plan.Rules.DownlinkFAR, plan.Rules.QER, plan.Rules.URR, member, plan.QuotaURR)
		if err != nil {
			return nil, err
		}
		ies = append(ies, pdr)
	}
	uplinkFAR, err := createForwardingFAR(plan.Rules.UplinkFAR, pfcp.InterfaceCore, nil, 0)
	if err != nil {
		return nil, err
	}
	downlinkFAR, err := createForwardingFAR(plan.Rules.DownlinkFAR, pfcp.InterfaceAccess, &plan.Remote, c.config.QCIDSCP.For(plan.QCI))
	if err != nil {
		return nil, err
	}
	qer, err := gatedQER(pfcp.IECreateQER, plan.Rules.QER, plan.UplinkBitrate, plan.DownlinkBitrate, c.config.EnterpriseID, plan.QCI, plan.ARP, !quarantined && !plan.GateClosed)
	if err != nil {
		return nil, err
	}
	urr, err := createURR(pfcp.IECreateURR, plan.Rules.URR, c.config.UsageReportingThreshold)
	if err != nil {
		return nil, err
	}
	return append(ies, uplinkFAR, downlinkFAR, qer, urr), nil
}

func directionalSDFPlans(tft gtpv2.TrafficFlowTemplate) (uplink, downlink []SDFPlan, err error) {
	plans, err := SDFPlansFromTFT(tft)
	if err != nil {
		return nil, nil, err
	}
	for _, plan := range plans {
		switch plan.Direction {
		case gtpv2.TFTDirectionUplink:
			uplink = append(uplink, plan)
		case gtpv2.TFTDirectionDownlink:
			downlink = append(downlink, plan)
		case gtpv2.TFTDirectionBidirectional:
			uplink = append(uplink, plan)
			downlink = append(downlink, plan)
		default:
			return nil, nil, fmt.Errorf("pgwc PFCP: unsupported TFT direction %d", plan.Direction)
		}
	}
	if len(uplink) == 0 || len(downlink) == 0 {
		return nil, nil, errors.New("pgwc PFCP: dedicated bearer TFT must cover uplink and downlink")
	}
	return uplink, downlink, nil
}

func validateEstablishment(plan Establishment) error {
	if plan.CPSEID == 0 || !validPDN(plan.UEIPv4, plan.UEIPv6Prefix) {
		return errors.New("pgwc PFCP: CP-SEID and valid UE IPv4 address are required")
	}
	if err := validateTunnel(plan.Local); err != nil {
		return fmt.Errorf("local tunnel: %w", err)
	}
	if err := validateTunnel(plan.Remote); err != nil {
		return fmt.Errorf("remote tunnel: %w", err)
	}
	if err := validateBitrates(plan.UplinkBitrate, plan.DownlinkBitrate); err != nil {
		return err
	}
	if err := validateBitrates(plan.APNAMBRUplinkBPS, plan.APNAMBRDownlinkBPS); err != nil {
		return err
	}
	if (plan.QCI == 0) != (plan.ARP == 0) || plan.ARP > 15 {
		return errors.New("pgwc PFCP: default QCI and ARP must both be omitted or valid")
	}
	if (plan.APNAMBRUplinkBPS != 0 || plan.APNAMBRDownlinkBPS != 0) && plan.QCI != 0 {
		if nonGBR, known := gtpv2.NonGBRQCI(plan.QCI); known && !nonGBR {
			return errors.New("pgwc PFCP: default EPS bearer cannot use a GBR QCI")
		}
	}
	if len(plan.AdditionalBearers) > 10 {
		return errors.New("pgwc PFCP: more than 10 dedicated bearers requested")
	}
	pdrs := map[uint16]struct{}{1: {}, 2: {}}
	fars := map[uint32]struct{}{1: {}, 2: {}}
	qers := map[uint32]struct{}{1: {}}
	urrs := map[uint32]struct{}{1: {}}
	for index, bearer := range plan.AdditionalBearers {
		if err := validateBearerPlan(bearer); err != nil {
			return fmt.Errorf("pgwc PFCP: dedicated bearer %d: %w", index, err)
		}
		for _, id := range append(append([]uint16(nil), bearer.Rules.UplinkPDRs...), bearer.Rules.DownlinkPDRs...) {
			if _, duplicate := pdrs[id]; duplicate {
				return fmt.Errorf("pgwc PFCP: duplicate PDR ID %d", id)
			}
			pdrs[id] = struct{}{}
		}
		for _, id := range []uint32{bearer.Rules.UplinkFAR, bearer.Rules.DownlinkFAR} {
			if _, duplicate := fars[id]; duplicate {
				return fmt.Errorf("pgwc PFCP: duplicate FAR ID %d", id)
			}
			fars[id] = struct{}{}
		}
		if _, duplicate := qers[bearer.Rules.QER]; duplicate {
			return fmt.Errorf("pgwc PFCP: duplicate QER ID %d", bearer.Rules.QER)
		}
		if _, duplicate := urrs[bearer.Rules.URR]; duplicate {
			return fmt.Errorf("pgwc PFCP: duplicate URR ID %d", bearer.Rules.URR)
		}
		qers[bearer.Rules.QER], urrs[bearer.Rules.URR] = struct{}{}, struct{}{}
	}
	// Every extra URR referenced by a PDR must name one provisioned quota
	// (TS 29.244, tables 7.5.2.2-1 and 7.5.2.4-1).
	referenced := map[uint32]bool{plan.QuotaURR: true}
	for _, bearer := range plan.AdditionalBearers {
		referenced[bearer.QuotaURR] = true
	}
	delete(referenced, 0)
	for _, quota := range plan.Quotas {
		if _, exists := urrs[quota.URRID]; exists {
			return fmt.Errorf("pgwc PFCP: duplicate URR ID %d", quota.URRID)
		}
		if !referenced[quota.URRID] {
			return fmt.Errorf("pgwc PFCP: unreferenced quota URR %d", quota.URRID)
		}
		urrs[quota.URRID] = struct{}{}
		delete(referenced, quota.URRID)
	}
	for id := range referenced {
		return fmt.Errorf("pgwc PFCP: missing quota URR %d", id)
	}
	return nil
}

func validateBearerPlan(plan BearerPlan) error {
	if err := validateTunnel(plan.Local); err != nil {
		return fmt.Errorf("local tunnel: %w", err)
	}
	if err := validateTunnel(plan.Remote); err != nil {
		return fmt.Errorf("remote tunnel: %w", err)
	}
	if plan.QCI == 0 || plan.QCI == 255 || plan.ARP == 0 || plan.ARP > 15 {
		return errors.New("invalid QCI/ARP")
	}
	if err := validateBitrates(plan.UplinkBitrate, plan.DownlinkBitrate); err != nil {
		return err
	}
	if err := validateRuleIDs(plan.Rules); err != nil {
		return err
	}
	uplink, downlink, err := directionalSDFPlans(plan.TFT)
	if err != nil {
		return err
	}
	if len(plan.Rules.UplinkPDRs) != len(uplink) || len(plan.Rules.DownlinkPDRs) != len(downlink) {
		return fmt.Errorf("PDR IDs provide %d uplink/%d downlink entries, TFT requires %d/%d", len(plan.Rules.UplinkPDRs), len(plan.Rules.DownlinkPDRs), len(uplink), len(downlink))
	}
	return nil
}

func validateRuleIDs(ids RuleIDs) error {
	if len(ids.UplinkPDRs) == 0 || len(ids.DownlinkPDRs) == 0 || ids.UplinkFAR == 0 || ids.DownlinkFAR == 0 || ids.UplinkFAR == ids.DownlinkFAR || ids.QER == 0 || ids.QER == pfcp.APNAMBRQERID || ids.URR == 0 {
		return errors.New("invalid dedicated-bearer PFCP rule IDs")
	}
	seen := make(map[uint16]struct{}, len(ids.UplinkPDRs)+len(ids.DownlinkPDRs))
	for _, id := range append(append([]uint16(nil), ids.UplinkPDRs...), ids.DownlinkPDRs...) {
		if id == 0 {
			return errors.New("zero dedicated-bearer PDR ID")
		}
		if _, duplicate := seen[id]; duplicate {
			return fmt.Errorf("duplicate dedicated-bearer PDR ID %d", id)
		}
		seen[id] = struct{}{}
	}
	return nil
}

func validateBitrates(uplink, downlink uint64) error {
	const max = uint64(^uint32(0)) * 1000
	if uplink%1000 != 0 || downlink%1000 != 0 || uplink > max || downlink > max {
		return errors.New("pgwc PFCP: bitrates must be whole kilobits per second within PFCP's 32-bit range")
	}
	return nil
}

func defaultRuleIDs() RuleIDs {
	return RuleIDs{UplinkPDRs: []uint16{1}, DownlinkPDRs: []uint16{2}, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1}
}

// DefaultRuleIDs returns an independent copy of the fixed rule set reserved
// for the default EPS bearer in every PGW-U PFCP session.
func DefaultRuleIDs() RuleIDs { return defaultRuleIDs() }

func installedBearer(plan BearerPlan) Bearer {
	return Bearer{
		Rules: cloneRuleIDs(plan.Rules), Local: canonicalTunnel(plan.Local), Remote: canonicalTunnel(plan.Remote),
		UplinkBitrate: plan.UplinkBitrate, DownlinkBitrate: plan.DownlinkBitrate, QCI: plan.QCI, ARP: plan.ARP,
	}
}

func cloneRuleIDs(ids RuleIDs) RuleIDs {
	ids.UplinkPDRs = append([]uint16(nil), ids.UplinkPDRs...)
	ids.DownlinkPDRs = append([]uint16(nil), ids.DownlinkPDRs...)
	return ids
}

func validateTunnel(tunnel Tunnel) error {
	if tunnel.TEID == 0 || !pfcp.EndpointAddress(tunnel.IP) {
		return errors.New("valid unicast F-TEID is required")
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

func accepted(response pfcp.Message) error {
	causeIE, ok := response.Find(pfcp.IECause)
	if !ok {
		return pfcp.ErrMissingIE
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return err
	}
	if cause != pfcp.CauseRequestAccepted {
		return &RejectedError{Cause: cause, Details: response.RejectionDetails()}
	}
	return nil
}

func canonicalTunnel(tunnel Tunnel) Tunnel {
	tunnel.IP = tunnel.IP.Unmap()
	return tunnel
}

func pdnType(ip netip.Addr, prefix netip.Prefix) uint8 {
	var result uint8
	if ip.IsValid() {
		result |= 1
	}
	if prefix.IsValid() {
		result |= 2
	}
	return result
}

func validPDN(ip netip.Addr, prefix netip.Prefix) bool {
	if pdnType(ip, prefix) == 0 {
		return false
	}
	if ip.IsValid() && (!ip.Is4() || ip.IsUnspecified() || ip.IsMulticast()) {
		return false
	}
	return !prefix.IsValid() || (prefix.Addr().Is6() && !prefix.Addr().Is4In6() && prefix.Addr().IsGlobalUnicast() && prefix.Bits() == 64 && prefix == prefix.Masked())
}
