// Package rules owns the PGW-U's atomically indexed Sxb session state.
package rules

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	ErrNotFound       = errors.New("pgwu rules: session not found")
	ErrConflict       = errors.New("pgwu rules: revision conflict")
	ErrDuplicate      = errors.New("pgwu rules: duplicate session, tunnel, or UE address")
	ErrCapacity       = errors.New("pgwu rules: session capacity reached")
	ErrInvalidSession = errors.New("pgwu rules: invalid session")
	ErrDataplane      = errors.New("pgwu rules: dataplane apply failed")
	ErrPersistence    = errors.New("pgwu rules: durable commit failed")
	ErrPoisoned       = errors.New("pgwu rules: store is poisoned after rollback failure")
)

const (
	DefaultMaxSessions  = 1_000_000
	MaxDedicatedBearers = 10
	MaxFiltersPerBearer = 64
)

type Tunnel struct {
	TEID uint32
	IP   netip.Addr
}

// FlowFilter is one direction-specific SDF attached to a dedicated bearer.
// Filter uses UE-relative local/remote semantics from TS 24.008; the PFCP
// decoder translates the standard SDF Flow Description into this typed form.
type FlowFilter struct {
	PDRID      uint16
	Precedence uint32
	Direction  gtpv2.TFTDirection
	Filter     gtpv2.IPv4PacketFilter
}

// Bearer is an additional EPS bearer within one PGW-U PFCP session. The
// top-level Session forwarding fields remain the default bearer to avoid
// inflating the overwhelmingly common one-bearer session.
// AggregateRate describes the PDN-wide APN-AMBR QER shared by its non-GBR bearers.
type AggregateRate struct {
	QERID       uint32
	UplinkBPS   uint64
	DownlinkBPS uint64
}

// LimitedRate returns the stricter of two rates. Zero represents no limit.
func LimitedRate(bearer, aggregate uint64) uint64 {
	if bearer == 0 {
		return aggregate
	}
	if aggregate == 0 {
		return bearer
	}
	return min(bearer, aggregate)
}

// QuotaURR is an online-charging URR (TS 29.244 clause 5.2.2.2): it measures
// the traffic of every bearer that references it, reports when a threshold
// or quota is reached, and stops their forwarding once a quota is used up.
// Quotas and thresholds count from the URR's latest provisioning: Generation
// grows with every Create or Update URR that carries it.
type QuotaURR struct {
	URRID            uint32 `json:"urr_id"`
	Generation       uint64 `json:"generation"`
	HasVolumeQuota   bool   `json:"has_volume_quota,omitempty"`
	VolumeQuota      uint64 `json:"volume_quota,omitempty"`
	HasUplinkQuota   bool   `json:"has_uplink_quota,omitempty"`
	UplinkQuota      uint64 `json:"uplink_quota,omitempty"`
	HasDownlinkQuota bool   `json:"has_downlink_quota,omitempty"`
	DownlinkQuota    uint64 `json:"downlink_quota,omitempty"`
	HasTimeQuota     bool   `json:"has_time_quota,omitempty"`
	TimeQuota        uint32 `json:"time_quota,omitempty"`
	VolumeThreshold  uint64 `json:"volume_threshold,omitempty"`
	TimeThreshold    uint32 `json:"time_threshold,omitempty"`
}

type Bearer struct {
	DownlinkMark             pfcp.TransportMark `json:"downlink_mark,omitempty"`
	APNAMBRMember            bool               `json:",omitempty"`
	Local                    Tunnel
	Remote                   Tunnel
	UplinkFARID              uint32
	DownlinkFARID            uint32
	UplinkGateOpen           bool
	DownlinkGateOpen         bool
	MaxUplinkBitsPerSecond   uint64
	MaxDownlinkBitsPerSecond uint64
	QERID                    uint32
	URRID                    uint32
	MeasureVolume            bool
	MeasureDuration          bool
	UsageReportingThreshold  uint64
	QCI                      uint8
	ARP                      uint8
	Filters                  []FlowFilter
	// QuotaURRID names the session's QuotaURR this bearer is charged to.
	QuotaURRID uint32 `json:",omitempty"`
}

type Session struct {
	// QuotaRecoveryHold is set only by Restore. WAL v9 preserves the grant
	// but not the confirmed spend or the PFCP report sequence.
	QuotaRecoveryHold bool `json:"-"`

	DownlinkMark             pfcp.TransportMark
	APNAMBR                  AggregateRate `json:",omitzero"`
	CPSEID                   uint64
	UPSEID                   uint64
	Revision                 uint64
	UEIPv4                   netip.Addr
	UEIPv6Prefix             netip.Prefix `json:",omitzero"`
	Local                    Tunnel
	Remote                   Tunnel
	UplinkPDRID              uint16
	DownlinkPDRID            uint16
	UplinkFARID              uint32
	DownlinkFARID            uint32
	UplinkGateOpen           bool
	DownlinkGateOpen         bool
	MaxUplinkBitsPerSecond   uint64
	MaxDownlinkBitsPerSecond uint64
	QERID                    uint32
	URRID                    uint32
	MeasureVolume            bool
	MeasureDuration          bool
	UsageReportingThreshold  uint64
	DedicatedBearers         []Bearer
	ControlPeer              netip.AddrPort
	// QuotaURRs are the session's online-charging URRs; QuotaURRID is the
	// default bearer's. A session with any is journaled as WAL v9.
	QuotaURRs  []QuotaURR `json:",omitempty"`
	QuotaURRID uint32     `json:",omitempty"`
}

// HasQuota reports whether the session is online charged.
func (s Session) HasQuota() bool { return len(s.QuotaURRs) != 0 }

// UsesQuota reports whether a currently installed bearer references this grant.
func (s Session) UsesQuota(id uint32) bool {
	if id == 0 {
		return false
	}
	if s.QuotaURRID == id {
		return true
	}
	for _, b := range s.DedicatedBearers {
		if b.QuotaURRID == id {
			return true
		}
	}
	return false
}

// PacketRule is the complete immutable bearer view consumed by the portable
// packet path. A generation remains active only while every index belongs to
// the same committed session revision.
type PacketRule struct {
	DownlinkMark             pfcp.TransportMark
	APNAMBR                  AggregateRate
	UPSEID                   uint64
	Revision                 uint64
	UEIPv4                   netip.Addr
	UEIPv6Prefix             netip.Prefix `json:",omitzero"`
	Local                    Tunnel
	Remote                   Tunnel
	UplinkGateOpen           bool
	DownlinkGateOpen         bool
	MaxUplinkBitsPerSecond   uint64
	MaxDownlinkBitsPerSecond uint64
	QERID                    uint32
	URRID                    uint32
	MeasureVolume            bool
	MeasureDuration          bool
	UsageReportingThreshold  uint64
	QCI                      uint8
	ARP                      uint8
	Default                  bool
	Filters                  []FlowFilter
	// QuotaURRID is the online-charging URR the bearer's traffic counts
	// against and is stopped by; zero when it is not online charged.
	QuotaURRID uint32
	generation *ruleGeneration
}

// Current reports whether this classified route still belongs to the published generation.
func (r PacketRule) Current() bool { return r.generation != nil && r.generation.active.Load() }

// Observer receives committed in-memory session changes. It is intended for
// telemetry and portable policy state which cannot fail a PFCP transaction.
// Implementations must not call back into Store.
type Observer interface {
	ReconcileSession(Session)
	DeleteSession(uint64)
}

// Applier commits one validated session transition to a forwarding backend.
// Store calls Apply while holding its write lock and commits desired state only
// after Apply succeeds. Implementations must not call back into Store and must
// roll back any partial external mutation before returning an error.
type Applier interface {
	Apply(previous, next *Session) error
}

// Reconciler atomically makes an external dataplane match recovered durable
// state, including removal of stale external entries.
type Reconciler interface {
	ReconcileSessions([]Session) error
}

// Persister durably records a validated transition. Store invokes it after
// the dataplane transition and before committing in-memory indexes, without
// holding its lock: calls for different sessions may run concurrently, while
// calls for one session never overlap.
type Persister interface {
	Commit(previous, next *Session) error
}

type Store struct {
	monitoredPaths map[netip.Addr]map[uint64]netip.AddrPort
	mu             sync.RWMutex
	byUP           map[uint64]*sessionRecord
	byCP           map[uint64]uint64
	uplink         sync.Map // uint32 TEID -> PacketRule
	downlink       sync.Map // netip.Addr -> downlinkRuleSet
	remote         sync.Map // Tunnel (SGW-U S5-U F-TEID) -> remoteRef
	generations    map[uint64]*ruleGeneration
	max            int
	applier        Applier
	persister      Persister
	observer       Observer
	poisoned       error
	installed      atomic.Uint64
	removed        atomic.Uint64

	// In-flight transitions (see commit), by every key they hold, and the
	// creations among them, which count against max.
	claimsUP   map[uint64]*claim
	claimsCP   map[uint64]*claim
	claimsUE   map[netip.Addr]*claim
	claimsTEID map[uint32]*claim
	creating   int
}

type sessionRecord struct {
	current atomic.Pointer[Session]
}

type ruleGeneration struct {
	active atomic.Bool
}

type downlinkCandidate struct {
	filter gtpv2.IPv4PacketFilter
	rule   PacketRule
}

type remoteRef struct {
	upSEID     uint64
	generation *ruleGeneration
}

type downlinkRuleSet struct {
	generation *ruleGeneration
	candidates []downlinkCandidate
	fallback   PacketRule
}

type LifecycleCounters struct {
	Installed uint64
	Removed   uint64
}

func NewStore() *Store { return NewStoreWithLimit(DefaultMaxSessions) }

func NewStoreWithLimit(maxSessions int) *Store {
	return NewStoreWithApplier(maxSessions, nil)
}

func NewStoreWithApplier(maxSessions int, applier Applier) *Store {
	return NewStoreWithParticipants(maxSessions, applier, nil)
}

func NewStoreWithParticipants(maxSessions int, applier Applier, persister Persister) *Store {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	return &Store{
		byUP: make(map[uint64]*sessionRecord), byCP: make(map[uint64]uint64),
		generations: make(map[uint64]*ruleGeneration), max: maxSessions,
		applier: applier, persister: persister,
	}
}

func (s *Store) Create(candidate Session) (Session, error) {
	canonicalize(&candidate)
	if err := validate(candidate); err != nil {
		return Session{}, err
	}
	for _, quota := range candidate.QuotaURRs {
		if !candidate.UsesQuota(quota.URRID) {
			return Session{}, fmt.Errorf("%w: quota URR %d is not referenced at establishment", ErrInvalidSession, quota.URRID)
		}
	}
	candidate.Revision = 1
	keys := transitionKeys(nil, &candidate)
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if err := s.checkMutable(); err != nil {
			return Session{}, err
		}
		if !s.awaitClaims(keys) {
			break
		}
	}
	if _, ok := s.byUP[candidate.UPSEID]; ok {
		return Session{}, ErrDuplicate
	}
	if _, ok := s.byCP[candidate.CPSEID]; ok {
		return Session{}, ErrDuplicate
	}
	for _, address := range candidate.addressKeys() {
		if _, ok := s.downlink.Load(address); ok {
			return Session{}, ErrDuplicate
		}
	}
	if err := s.checkTunnelConflicts(candidate, 0); err != nil {
		return Session{}, err
	}
	if len(s.byUP)+s.creating >= s.max {
		return Session{}, ErrCapacity
	}
	s.creating++
	err := s.commit(nil, &candidate, keys)
	s.creating--
	if err != nil {
		return Session{}, err
	}
	stored := clone(candidate)
	record := &sessionRecord{}
	record.current.Store(&stored)
	s.byUP[candidate.UPSEID] = record
	s.byCP[candidate.CPSEID] = candidate.UPSEID
	generation := &ruleGeneration{}
	s.indexSession(stored, generation)
	s.generations[candidate.UPSEID] = generation
	s.notifySession(stored)
	generation.active.Store(true)
	s.installed.Add(1)
	return clone(stored), nil
}

func (s *Store) FindByUPSEID(seid uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(seid)
}

// ControlVersion identifies a committed PFCP session for a revision-fenced
// deletion (TS 29.244 section 7.5.6) without copying any TFT or bearer data.
func (s *Store) ControlVersion(upSEID uint64) (cpSEID, revision uint64, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record := s.byUP[upSEID]
	if record == nil {
		return 0, 0, false
	}
	current := record.current.Load()
	return current.CPSEID, current.Revision, true
}

// UsageLost is set on restored charged sessions until they are deleted.
// Unrecorded usage cannot be reconstructed from the persisted grant.
func (s *Store) UsageLost(upSEID uint64) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	record := s.byUP[upSEID]
	return record != nil && record.current.Load().QuotaRecoveryHold
}

func (s *Store) FindByCPSEID(seid uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byCP[seid])
}

// LookupUplink is the compatibility control/test lookup. Packet workers use
// LookupUplinkPacket so TFTs are enforced before a bearer is selected.
func (s *Store) LookupUplink(teid uint32) (Session, bool) {
	value, ok := s.uplink.Load(teid)
	if !ok {
		return Session{}, false
	}
	rule := value.(PacketRule)
	if rule.generation == nil || !rule.generation.active.Load() {
		return Session{}, false
	}
	return s.FindByUPSEID(rule.UPSEID)
}

// LookupDownlink is the compatibility control/test lookup. Packet workers use
// LookupDownlinkPacket to classify dedicated-bearer SDFs by precedence.
func (s *Store) LookupDownlink(ue netip.Addr) (Session, bool) {
	value, ok := s.downlink.Load(addressKey(ue))
	if !ok {
		return Session{}, false
	}
	rules := value.(downlinkRuleSet)
	if rules.generation == nil || !rules.generation.active.Load() {
		return Session{}, false
	}
	return s.FindByUPSEID(rules.fallback.UPSEID)
}

// LookupRemote finds the session whose default or dedicated bearer forwards
// downlink to an SGW-U tunnel. The SGW-U names such a tunnel in a GTP-U Error
// Indication when it no longer knows it.
func (s *Store) LookupRemote(remote Tunnel) (uint64, bool) {
	value, ok := s.remote.Load(remoteKey(remote))
	if !ok {
		return 0, false
	}
	ref := value.(remoteRef)
	if ref.generation == nil || !ref.generation.active.Load() {
		return 0, false
	}
	return ref.upSEID, true
}

func remoteKey(tunnel Tunnel) Tunnel {
	return Tunnel{TEID: tunnel.TEID, IP: tunnel.IP.Unmap()}
}

func sessionRemoteTunnels(current Session) []Tunnel {
	out := make([]Tunnel, 0, 1+len(current.DedicatedBearers))
	out = append(out, current.Remote)
	for _, bearer := range current.DedicatedBearers {
		out = append(out, bearer.Remote)
	}
	return out
}

func (s *Store) LookupUplinkPacket(teid uint32, packet []byte) (PacketRule, bool) {
	value, ok := s.uplink.Load(teid)
	if !ok {
		return PacketRule{}, false
	}
	rule := value.(PacketRule)
	if rule.generation == nil || !rule.generation.active.Load() {
		return PacketRule{}, false
	}
	if rule.Default {
		return clonePacketRule(rule), true
	}
	for _, filter := range rule.Filters {
		if filter.Filter.Matches(packet, gtpv2.TFTDirectionUplink) {
			return clonePacketRule(rule), true
		}
	}
	return PacketRule{}, false
}

func (s *Store) LookupDownlinkPacket(ue netip.Addr, packet []byte) (PacketRule, bool) {
	value, ok := s.downlink.Load(addressKey(ue))
	if !ok {
		return PacketRule{}, false
	}
	rules := value.(downlinkRuleSet)
	if rules.generation == nil || !rules.generation.active.Load() {
		return PacketRule{}, false
	}
	for _, candidate := range rules.candidates {
		if candidate.filter.Matches(packet, gtpv2.TFTDirectionDownlink) {
			return clonePacketRule(candidate.rule), true
		}
	}
	return clonePacketRule(rules.fallback), true
}

func (s *Store) Update(upSEID, expectedRevision uint64, mutate func(*Session) error) (Session, error) {
	if mutate == nil {
		return Session{}, fmt.Errorf("%w: nil mutation", ErrInvalidSession)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var record *sessionRecord
	var previous, next Session
	mutated := false
	for {
		if err := s.checkMutable(); err != nil {
			return Session{}, err
		}
		if s.awaitClaims(claimKeys{upSEID: upSEID}) {
			continue
		}
		var ok bool
		record, ok = s.byUP[upSEID]
		if !ok {
			return Session{}, ErrNotFound
		}
		current := record.current.Load()
		if current.QuotaRecoveryHold {
			return Session{}, fmt.Errorf("%w: recovered charging session requires re-establishment", ErrInvalidSession)
		}
		if current.Revision != expectedRevision {
			return Session{}, ErrConflict
		}
		// A revision names one committed state, so a mutation computed
		// before waiting for another session's claim is still current.
		if !mutated {
			next = clone(*current)
			if err := mutate(&next); err != nil {
				return Session{}, err
			}
			canonicalize(&next)
			if next.CPSEID != current.CPSEID || next.UPSEID != current.UPSEID ||
				next.UEIPv4 != current.UEIPv4 || next.UEIPv6Prefix != current.UEIPv6Prefix || next.Local != current.Local || next.ControlPeer != current.ControlPeer {
				return Session{}, fmt.Errorf("%w: immutable identity changed", ErrInvalidSession)
			}
			if err := validate(next); err != nil {
				return Session{}, err
			}
			next.Revision++
			previous = clone(*current)
			mutated = true
		}
		if !s.awaitClaims(transitionKeys(&previous, &next)) {
			break
		}
	}
	if err := s.checkTunnelConflicts(next, upSEID); err != nil {
		return Session{}, err
	}
	if err := s.commit(&previous, &next, transitionKeys(&previous, &next)); err != nil {
		return Session{}, err
	}
	oldGeneration := s.generations[upSEID]
	if oldGeneration != nil {
		oldGeneration.active.Store(false)
	}
	s.unindexSession(previous, oldGeneration)
	stored := clone(next)
	record.current.Store(&stored)
	generation := &ruleGeneration{}
	s.indexSession(stored, generation)
	s.generations[upSEID] = generation
	s.notifySession(stored)
	generation.active.Store(true)
	return clone(stored), nil
}

// ExactReplay recognizes an identical establishment from the same control
// endpoint even when a quick restart reused its one-second recovery timestamp.
// It neither publishes new rules nor changes the durable session or counters.
func (s *Store) ExactReplay(candidate Session) (uint64, bool) {
	if !candidate.ControlPeer.IsValid() {
		return 0, false
	}
	canonicalize(&candidate)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.checkMutable() != nil {
		return 0, false
	}
	id, ok := s.byCP[candidate.CPSEID]
	if !ok {
		return 0, false
	}
	current := s.byUP[id].current.Load()
	candidate.UPSEID = id
	candidate.Revision = current.Revision
	// A session modification removing the last dedicated bearer leaves an
	// empty slice. A fresh PFCP establishment represents the same rules by nil.
	if len(candidate.DedicatedBearers) == 0 && len(current.DedicatedBearers) == 0 {
		candidate.DedicatedBearers = current.DedicatedBearers
	}
	return id, reflect.DeepEqual(candidate, *current)
}

// Reconcile atomically replaces the rule set identified by CP-SEID while
// preserving the UP-SEID used by the existing forwarding path. It is only
// called while the PFCP association is in reconciliation state.
func (s *Store) Reconcile(cpSEID uint64, candidate Session) (Session, error) {
	if cpSEID == 0 || candidate.CPSEID != cpSEID {
		return Session{}, fmt.Errorf("%w: CP-SEID mismatch", ErrInvalidSession)
	}
	canonicalize(&candidate)
	s.mu.Lock()
	defer s.mu.Unlock()
	var upSEID uint64
	var record *sessionRecord
	var previous Session
	for {
		if err := s.checkMutable(); err != nil {
			return Session{}, err
		}
		if s.awaitClaims(claimKeys{cpSEID: cpSEID}) {
			continue
		}
		var ok bool
		upSEID, ok = s.byCP[cpSEID]
		if !ok {
			return Session{}, ErrNotFound
		}
		if s.awaitClaims(claimKeys{upSEID: upSEID}) {
			continue
		}
		record = s.byUP[upSEID]
		current := record.current.Load()
		candidate.UPSEID = upSEID
		if err := validate(candidate); err != nil {
			return Session{}, err
		}
		if candidate.UEIPv4 != current.UEIPv4 || candidate.UEIPv6Prefix != current.UEIPv6Prefix || candidate.Local != current.Local || candidate.ControlPeer != current.ControlPeer {
			return Session{}, fmt.Errorf("%w: reconciliation cannot change UE, default local tunnel, or control owner", ErrInvalidSession)
		}
		candidate.Revision = current.Revision
		if reflect.DeepEqual(candidate, *current) {
			return clone(*current), nil
		}
		// A replay cannot spend a fresh grant or remove the charging
		// association. Quotas change only via explicit Update URR.
		if current.HasQuota() || candidate.HasQuota() {
			return Session{}, fmt.Errorf("%w: charging rules require an explicit update or re-establishment", ErrInvalidSession)
		}
		candidate.Revision = current.Revision + 1
		previous = clone(*current)
		if !s.awaitClaims(transitionKeys(&previous, &candidate)) {
			break
		}
	}
	if err := s.checkTunnelConflicts(candidate, upSEID); err != nil {
		return Session{}, err
	}
	if err := s.commit(&previous, &candidate, transitionKeys(&previous, &candidate)); err != nil {
		return Session{}, err
	}
	oldGeneration := s.generations[upSEID]
	if oldGeneration != nil {
		oldGeneration.active.Store(false)
	}
	s.unindexSession(previous, oldGeneration)
	stored := clone(candidate)
	record.current.Store(&stored)
	generation := &ruleGeneration{}
	s.indexSession(stored, generation)
	s.generations[upSEID] = generation
	s.notifySession(stored)
	generation.active.Store(true)
	return clone(stored), nil
}

func (s *Store) Delete(upSEID, expectedRevision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var record *sessionRecord
	var current *Session
	for {
		if err := s.checkMutable(); err != nil {
			return err
		}
		if s.awaitClaims(claimKeys{upSEID: upSEID}) {
			continue
		}
		var ok bool
		record, ok = s.byUP[upSEID]
		if !ok {
			return ErrNotFound
		}
		current = record.current.Load()
		if current.Revision != expectedRevision {
			return ErrConflict
		}
		if !s.awaitClaims(transitionKeys(current, nil)) {
			break
		}
	}
	previous := clone(*current)
	if err := s.commit(&previous, nil, transitionKeys(&previous, nil)); err != nil {
		return err
	}
	generation := s.generations[upSEID]
	if generation != nil {
		generation.active.Store(false)
	}
	s.unindexSession(previous, generation)
	delete(s.byUP, upSEID)
	delete(s.byCP, current.CPSEID)
	delete(s.generations, upSEID)
	record.current.Store(nil)
	s.notifyDelete(upSEID)
	s.removed.Add(1)
	return nil
}

func (s *Store) DeleteByCPPeerSession(cpSEID uint64) bool {
	current, ok := s.FindByCPSEID(cpSEID)
	if !ok {
		return false
	}
	return s.Delete(current.UPSEID, current.Revision) == nil
}

func (s *Store) Snapshot() []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]uint64, 0, len(s.byUP))
	for id := range s.byUP {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]Session, 0, len(ids))
	for _, id := range ids {
		if current := s.byUP[id].current.Load(); current != nil {
			out = append(out, clone(*current))
		}
	}
	return out
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byUP)
}

func (s *Store) Capacity() int { return s.max }

func (s *Store) LifecycleCounters() LifecycleCounters {
	return LifecycleCounters{Installed: s.installed.Load(), Removed: s.removed.Load()}
}

// SetObserver installs a non-failing observer and immediately reconciles it
// with the complete committed snapshot. It is safe to call once during
// startup after a portable dataplane has been constructed.
func (s *Store) SetObserver(observer Observer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.observer = observer
	if observer == nil {
		return
	}
	for _, record := range s.byUP {
		if current := record.current.Load(); current != nil {
			observer.ReconcileSession(clone(*current))
		}
	}
}

// Restore validates and atomically indexes recovered sessions after making the
// dataplane match them. It deliberately does not append them to Persister: the
// records are already durable.
func (s *Store) Restore(recovered []Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkMutable(); err != nil {
		return err
	}
	if len(s.byUP) != 0 {
		return fmt.Errorf("%w: restore requires an empty store", ErrConflict)
	}
	if len(recovered) > s.max {
		return ErrCapacity
	}
	byUP := make(map[uint64]*sessionRecord, len(recovered))
	byCP := make(map[uint64]uint64, len(recovered))
	seenTunnel := make(map[uint32]struct{}, len(recovered))
	seenUE := make(map[netip.Addr]struct{}, len(recovered))
	canonical := make([]Session, len(recovered))
	for index, current := range recovered {
		current.QuotaRecoveryHold = current.HasQuota()
		canonicalize(&current)
		if current.Revision == 0 {
			return fmt.Errorf("%w: recovered session %d has zero revision", ErrInvalidSession, index)
		}
		if err := validate(current); err != nil {
			return fmt.Errorf("recovered session %d: %w", index, err)
		}
		if _, exists := byUP[current.UPSEID]; exists {
			return ErrDuplicate
		}
		if _, exists := byCP[current.CPSEID]; exists {
			return ErrDuplicate
		}
		for _, address := range current.addressKeys() {
			if _, exists := seenUE[address]; exists {
				return ErrDuplicate
			}
			seenUE[address] = struct{}{}
		}
		for _, tunnel := range sessionLocalTunnels(current) {
			if _, exists := seenTunnel[tunnel.TEID]; exists {
				return ErrDuplicate
			}
			seenTunnel[tunnel.TEID] = struct{}{}
		}
		stored := clone(current)
		record := &sessionRecord{}
		record.current.Store(&stored)
		byUP[current.UPSEID] = record
		byCP[current.CPSEID] = current.UPSEID
		canonical[index] = stored
	}
	if reconciler, ok := s.applier.(Reconciler); ok {
		if err := reconciler.ReconcileSessions(cloneSessions(canonical)); err != nil {
			return fmt.Errorf("%w: %w", ErrDataplane, err)
		}
	} else if s.applier != nil {
		applied := make([]Session, 0, len(canonical))
		for index := range canonical {
			if err := s.applier.Apply(nil, &canonical[index]); err != nil {
				var rollback error
				for appliedIndex := len(applied) - 1; appliedIndex >= 0; appliedIndex-- {
					rollback = errors.Join(rollback, s.applier.Apply(&applied[appliedIndex], nil))
				}
				if rollback != nil {
					s.poisoned = rollback
				}
				return errors.Join(fmt.Errorf("%w: restore session %d: %w", ErrDataplane, index, err), rollback)
			}
			applied = append(applied, clone(canonical[index]))
		}
	}
	s.byUP, s.byCP = byUP, byCP
	for _, current := range canonical {
		generation := &ruleGeneration{}
		s.indexSession(current, generation)
		s.generations[current.UPSEID] = generation
		generation.active.Store(true)
	}
	s.installed.Add(uint64(len(recovered)))
	if s.observer != nil {
		for _, current := range canonical {
			s.observer.ReconcileSession(clone(current))
		}
	}
	return nil
}

func (s *Store) notifySession(current Session) {
	if s.observer != nil {
		s.observer.ReconcileSession(clone(current))
	}
}

func (s *Store) notifyDelete(upSEID uint64) {
	if s.observer != nil {
		s.observer.DeleteSession(upSEID)
	}
}

func (s *Store) apply(previous, next *Session) error {
	if s.applier == nil {
		return nil
	}
	if err := s.applier.Apply(previous, next); err != nil {
		return fmt.Errorf("%w: %w", ErrDataplane, err)
	}
	return nil
}

// commit applies a validated transition to the dataplane and then records it
// durably. It is called, and returns, with mu held, but writes the record with
// mu released. Meanwhile the transition's claim holds its session and every
// key it installs or removes: a transition that needs any of them waits and
// then re-reads the committed state, so overlapping transitions keep the
// order of one lock. Transitions on other sessions apply and record their
// own changes in the meantime, instead of queueing behind this fsync. A
// failed record still rolls the dataplane back and poisons the store.
func (s *Store) commit(previous, next *Session, keys claimKeys) error {
	if err := s.apply(previous, next); err != nil {
		return err
	}
	if s.persister == nil {
		return nil
	}
	held := s.claim(keys)
	s.mu.Unlock()
	err := s.persister.Commit(previous, next)
	s.mu.Lock()
	s.release(held)
	if err != nil {
		var rollback error
		if s.applier != nil {
			rollback = s.applier.Apply(next, previous)
			if rollback != nil {
				s.poisoned = errors.Join(err, rollback)
			}
		}
		if s.poisoned == nil {
			s.poisoned = err
		}
		return errors.Join(fmt.Errorf("%w: %w", ErrPersistence, err), rollback)
	}
	return nil
}

// claimKeys are what a transition owns while its record is written outside
// mu: its session, and the control SEID, UE addresses and local TEIDs that it
// installs or removes. Zero SEIDs are not claimed.
type claimKeys struct {
	upSEID    uint64
	cpSEID    uint64
	addresses []netip.Addr
	teids     []uint32
}

func transitionKeys(previous, next *Session) claimKeys {
	var keys claimKeys
	for _, current := range []*Session{previous, next} {
		if current == nil {
			continue
		}
		keys.upSEID, keys.cpSEID = current.UPSEID, current.CPSEID
		keys.addresses = append(keys.addresses, current.addressKeys()...)
		for _, tunnel := range sessionLocalTunnels(*current) {
			keys.teids = append(keys.teids, tunnel.TEID)
		}
	}
	return keys
}

// claim is an in-flight transition. done closes when it has settled, that
// is, published or rolled back.
type claim struct {
	keys claimKeys
	done chan struct{}
}

// awaitClaims reports false, with mu still held, when no in-flight
// transition holds any of keys. Otherwise it waits with mu released until
// that transition settles and reports true: the caller must re-read every
// committed fact it relies on.
func (s *Store) awaitClaims(keys claimKeys) bool {
	held := s.claimedBy(keys)
	if held == nil {
		return false
	}
	s.mu.Unlock()
	<-held.done
	s.mu.Lock()
	return true
}

func (s *Store) claimedBy(keys claimKeys) *claim {
	if len(s.claimsUP) == 0 {
		return nil
	}
	if held := s.claimsUP[keys.upSEID]; keys.upSEID != 0 && held != nil {
		return held
	}
	if held := s.claimsCP[keys.cpSEID]; keys.cpSEID != 0 && held != nil {
		return held
	}
	for _, address := range keys.addresses {
		if held := s.claimsUE[address]; held != nil {
			return held
		}
	}
	for _, teid := range keys.teids {
		if held := s.claimsTEID[teid]; held != nil {
			return held
		}
	}
	return nil
}

// claim records keys for one transition. The caller has held mu since
// awaitClaims found them all free.
func (s *Store) claim(keys claimKeys) *claim {
	held := &claim{keys: keys, done: make(chan struct{})}
	if s.claimsUP == nil {
		s.claimsUP, s.claimsCP = make(map[uint64]*claim), make(map[uint64]*claim)
		s.claimsUE, s.claimsTEID = make(map[netip.Addr]*claim), make(map[uint32]*claim)
	}
	s.claimsUP[keys.upSEID] = held
	if keys.cpSEID != 0 {
		s.claimsCP[keys.cpSEID] = held
	}
	for _, address := range keys.addresses {
		s.claimsUE[address] = held
	}
	for _, teid := range keys.teids {
		s.claimsTEID[teid] = held
	}
	return held
}

func (s *Store) release(held *claim) {
	keys := held.keys
	if s.claimsUP[keys.upSEID] == held {
		delete(s.claimsUP, keys.upSEID)
	}
	if s.claimsCP[keys.cpSEID] == held {
		delete(s.claimsCP, keys.cpSEID)
	}
	for _, address := range keys.addresses {
		if s.claimsUE[address] == held {
			delete(s.claimsUE, address)
		}
	}
	for _, teid := range keys.teids {
		if s.claimsTEID[teid] == held {
			delete(s.claimsTEID, teid)
		}
	}
	close(held.done)
}

func (s *Store) checkMutable() error {
	if s.poisoned != nil {
		return fmt.Errorf("%w: %v", ErrPoisoned, s.poisoned)
	}
	return nil
}

func (s *Store) findLocked(upSEID uint64) (Session, bool) {
	if upSEID == 0 {
		return Session{}, false
	}
	record, ok := s.byUP[upSEID]
	if !ok {
		return Session{}, false
	}
	return loadRecord(record)
}

func loadRecord(record *sessionRecord) (Session, bool) {
	if record == nil {
		return Session{}, false
	}
	current := record.current.Load()
	if current == nil {
		return Session{}, false
	}
	return clone(*current), true
}

func (s *Store) checkTunnelConflicts(candidate Session, replacingUPSEID uint64) error {
	for _, tunnel := range sessionLocalTunnels(candidate) {
		if value, ok := s.uplink.Load(tunnel.TEID); ok {
			rule := value.(PacketRule)
			if rule.UPSEID != replacingUPSEID {
				return fmt.Errorf("%w: uplink TEID %d", ErrDuplicate, tunnel.TEID)
			}
		}
	}
	return nil
}

// DownlinkFilter is one dedicated-bearer SDF filter in downlink
// classification order.
type DownlinkFilter struct {
	// Bearer indexes Session.DedicatedBearers.
	Bearer int
	Filter FlowFilter
}

// DownlinkFilters lists the dedicated-bearer filters that apply downlink in
// the order LookupDownlinkPacket evaluates them: precedence, then PDR ID,
// then bearer and filter order. The first match selects its bearer and a
// packet none matches takes the default bearer (TS 23.401 clause 4.7.2.2,
// TS 29.244 clause 5.2.1). The kernel fast path compiles the same list.
func DownlinkFilters(current Session) []DownlinkFilter {
	var out []DownlinkFilter
	for index, bearer := range current.DedicatedBearers {
		for _, filter := range bearer.Filters {
			if filter.Filter.AppliesTo(gtpv2.TFTDirectionDownlink) {
				out = append(out, DownlinkFilter{Bearer: index, Filter: filter})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Filter.Precedence != out[j].Filter.Precedence {
			return out[i].Filter.Precedence < out[j].Filter.Precedence
		}
		return out[i].Filter.PDRID < out[j].Filter.PDRID
	})
	return out
}

func (s *Store) indexSession(current Session, generation *ruleGeneration) {
	s.indexMonitoredPaths(current, true)
	fallback := compileDefaultRule(current, generation)
	s.uplink.Store(fallback.Local.TEID, fallback)
	set := downlinkRuleSet{generation: generation, fallback: fallback}
	dedicated := make([]PacketRule, len(current.DedicatedBearers))
	for index := range current.DedicatedBearers {
		dedicated[index] = compileDedicatedRule(current, current.DedicatedBearers[index], generation)
		s.uplink.Store(dedicated[index].Local.TEID, dedicated[index])
	}
	for _, candidate := range DownlinkFilters(current) {
		set.candidates = append(set.candidates, downlinkCandidate{
			filter: candidate.Filter.Filter, rule: dedicated[candidate.Bearer],
		})
	}
	for _, address := range current.addressKeys() {
		s.downlink.Store(address, set)
	}
	for _, tunnel := range sessionRemoteTunnels(current) {
		s.remote.Store(remoteKey(tunnel), remoteRef{upSEID: current.UPSEID, generation: generation})
	}
}

func (s *Store) unindexSession(current Session, generation *ruleGeneration) {
	s.indexMonitoredPaths(current, false)
	for _, tunnel := range sessionLocalTunnels(current) {
		if value, ok := s.uplink.Load(tunnel.TEID); ok && value.(PacketRule).generation == generation {
			s.uplink.Delete(tunnel.TEID)
		}
	}
	for _, address := range current.addressKeys() {
		if value, ok := s.downlink.Load(address); ok && value.(downlinkRuleSet).generation == generation {
			s.downlink.Delete(address)
		}
	}
	for _, tunnel := range sessionRemoteTunnels(current) {
		if value, ok := s.remote.Load(remoteKey(tunnel)); ok && value.(remoteRef).generation == generation {
			s.remote.Delete(remoteKey(tunnel))
		}
	}
}

func compileDefaultRule(current Session, generation *ruleGeneration) PacketRule {
	return PacketRule{
		UPSEID: current.UPSEID, Revision: current.Revision, UEIPv4: current.UEIPv4, UEIPv6Prefix: current.UEIPv6Prefix,
		Local: current.Local, Remote: current.Remote, DownlinkMark: current.DownlinkMark,
		UplinkGateOpen: current.UplinkGateOpen, DownlinkGateOpen: current.DownlinkGateOpen,
		MaxUplinkBitsPerSecond: current.MaxUplinkBitsPerSecond, MaxDownlinkBitsPerSecond: current.MaxDownlinkBitsPerSecond,
		QERID: current.QERID, URRID: current.URRID, MeasureVolume: current.MeasureVolume,
		MeasureDuration: current.MeasureDuration, UsageReportingThreshold: current.UsageReportingThreshold,
		Default: true, APNAMBR: current.APNAMBR, QuotaURRID: current.QuotaURRID, generation: generation,
	}
}

func compileDedicatedRule(current Session, bearer Bearer, generation *ruleGeneration) PacketRule {
	var aggregate AggregateRate
	if bearer.APNAMBRMember {
		aggregate = current.APNAMBR
	}
	return PacketRule{
		UPSEID: current.UPSEID, Revision: current.Revision, UEIPv4: current.UEIPv4, UEIPv6Prefix: current.UEIPv6Prefix,
		Local: bearer.Local, Remote: bearer.Remote, DownlinkMark: bearer.DownlinkMark,
		UplinkGateOpen: bearer.UplinkGateOpen, DownlinkGateOpen: bearer.DownlinkGateOpen,
		MaxUplinkBitsPerSecond: bearer.MaxUplinkBitsPerSecond, MaxDownlinkBitsPerSecond: bearer.MaxDownlinkBitsPerSecond,
		QERID: bearer.QERID, URRID: bearer.URRID, MeasureVolume: bearer.MeasureVolume,
		MeasureDuration: bearer.MeasureDuration, UsageReportingThreshold: bearer.UsageReportingThreshold,
		APNAMBR: aggregate, QCI: bearer.QCI, ARP: bearer.ARP, Filters: cloneFilters(bearer.Filters), QuotaURRID: bearer.QuotaURRID, generation: generation,
	}
}

func sessionLocalTunnels(current Session) []Tunnel {
	out := make([]Tunnel, 0, 1+len(current.DedicatedBearers))
	out = append(out, current.Local)
	for _, bearer := range current.DedicatedBearers {
		out = append(out, bearer.Local)
	}
	return out
}

// IPv4 uses exact addresses. EPS allocates a unique /64 per IPv6 PDN
// connection, including every privacy address the UE creates on that link.
func addressKey(address netip.Addr) netip.Addr {
	address = address.Unmap()
	if address.Is6() {
		return netip.PrefixFrom(address, 64).Masked().Addr()
	}
	return address
}

func (s Session) addressKeys() []netip.Addr {
	keys := make([]netip.Addr, 0, 2)
	if s.UEIPv4.IsValid() {
		keys = append(keys, s.UEIPv4)
	}
	if s.UEIPv6Prefix.IsValid() {
		keys = append(keys, s.UEIPv6Prefix.Addr())
	}
	return keys
}

func canonicalize(candidate *Session) {
	candidate.UEIPv4 = candidate.UEIPv4.Unmap()
	candidate.Local.IP = candidate.Local.IP.Unmap()
	candidate.Remote.IP = candidate.Remote.IP.Unmap()
	if candidate.ControlPeer.IsValid() {
		candidate.ControlPeer = netip.AddrPortFrom(candidate.ControlPeer.Addr().Unmap(), candidate.ControlPeer.Port())
	}
	for index := range candidate.DedicatedBearers {
		bearer := &candidate.DedicatedBearers[index]
		bearer.Local.IP = bearer.Local.IP.Unmap()
		bearer.Remote.IP = bearer.Remote.IP.Unmap()
		for filterIndex := range bearer.Filters {
			filter := &bearer.Filters[filterIndex]
			filter.Filter.Direction = filter.Direction
			if filter.Filter.LocalAddress.IsValid() {
				filter.Filter.LocalAddress = filter.Filter.LocalAddress.Unmap()
			}
			if filter.Filter.LocalAddressMask.IsValid() {
				filter.Filter.LocalAddressMask = filter.Filter.LocalAddressMask.Unmap()
			}
			if filter.Filter.RemoteAddress.IsValid() {
				filter.Filter.RemoteAddress = filter.Filter.RemoteAddress.Unmap()
			}
			if filter.Filter.RemoteAddressMask.IsValid() {
				filter.Filter.RemoteAddressMask = filter.Filter.RemoteAddressMask.Unmap()
			}
		}
		sort.SliceStable(bearer.Filters, func(i, j int) bool {
			if bearer.Filters[i].Precedence != bearer.Filters[j].Precedence {
				return bearer.Filters[i].Precedence < bearer.Filters[j].Precedence
			}
			if bearer.Filters[i].Direction != bearer.Filters[j].Direction {
				return bearer.Filters[i].Direction < bearer.Filters[j].Direction
			}
			return bearer.Filters[i].PDRID < bearer.Filters[j].PDRID
		})
	}
	sort.SliceStable(candidate.DedicatedBearers, func(i, j int) bool {
		if candidate.DedicatedBearers[i].QERID != candidate.DedicatedBearers[j].QERID {
			return candidate.DedicatedBearers[i].QERID < candidate.DedicatedBearers[j].QERID
		}
		return candidate.DedicatedBearers[i].Local.TEID < candidate.DedicatedBearers[j].Local.TEID
	})
}

// HasTransportMarking reports whether any active downlink FAR requests marking.
func (s Session) HasTransportMarking() bool {
	if s.DownlinkMark != 0 {
		return true
	}
	for _, b := range s.DedicatedBearers {
		if b.DownlinkMark != 0 {
			return true
		}
	}
	return false
}
func validate(candidate Session) error {
	if candidate.DownlinkMark > 64 {
		return fmt.Errorf("%w: invalid default downlink transport marking", ErrInvalidSession)
	}

	if candidate.CPSEID == 0 || candidate.UPSEID == 0 {
		return fmt.Errorf("%w: CP-SEID and UP-SEID are required", ErrInvalidSession)
	}
	if !candidate.UEIPv4.IsValid() && !candidate.UEIPv6Prefix.IsValid() {
		return fmt.Errorf("%w: missing UE IPv4 address or IPv6 prefix", ErrInvalidSession)
	}
	if v4 := candidate.UEIPv4; v4.IsValid() && (!v4.Is4() || v4.IsUnspecified() || v4.IsMulticast()) {
		return fmt.Errorf("%w: invalid UE IPv4 address", ErrInvalidSession)
	}
	if p := candidate.UEIPv6Prefix; p.IsValid() && (!p.Addr().Is6() || p.Addr().Is4In6() || !p.Addr().IsGlobalUnicast() || p.Addr().Zone() != "" || p.Bits() != 64 || p.Masked() != p) {
		return fmt.Errorf("%w: UE IPv6 prefix must be a canonical unicast /64", ErrInvalidSession)
	}
	if err := validateTunnel("default local", candidate.Local); err != nil {
		return err
	}
	if err := validateTunnel("default remote", candidate.Remote); err != nil {
		return err
	}
	if !pfcp.SameEndpointFamily(candidate.Local.IP, candidate.Remote.IP) {
		return fmt.Errorf("%w: default S5-U endpoints must have the same address family", ErrInvalidSession)
	}
	legacyRuleIDs := candidate.UplinkPDRID == 0 && candidate.DownlinkPDRID == 0 && candidate.UplinkFARID == 0 && candidate.DownlinkFARID == 0
	if !legacyRuleIDs && (candidate.UplinkPDRID == 0 || candidate.DownlinkPDRID == 0 || candidate.UplinkPDRID == candidate.DownlinkPDRID ||
		candidate.UplinkFARID == 0 || candidate.DownlinkFARID == 0 || candidate.UplinkFARID == candidate.DownlinkFARID) {
		return fmt.Errorf("%w: default bearer has invalid rule IDs", ErrInvalidSession)
	}
	if candidate.ControlPeer.IsValid() && (!pfcp.EndpointAddress(candidate.ControlPeer.Addr()) || candidate.ControlPeer.Port() == 0) {
		return fmt.Errorf("%w: invalid control peer", ErrInvalidSession)
	}
	if err := validateUsage(candidate.URRID, candidate.MeasureVolume, candidate.MeasureDuration, candidate.UsageReportingThreshold); err != nil {
		return fmt.Errorf("default bearer: %w", err)
	}
	if len(candidate.DedicatedBearers) > MaxDedicatedBearers {
		return fmt.Errorf("%w: %d dedicated bearers exceeds %d", ErrInvalidSession, len(candidate.DedicatedBearers), MaxDedicatedBearers)
	}
	seenTEID := map[uint32]struct{}{candidate.Local.TEID: {}}
	seenQER := make(map[uint32]struct{}, 1+len(candidate.DedicatedBearers))
	seenURR := make(map[uint32]struct{}, 1+len(candidate.DedicatedBearers))
	seenFAR := make(map[uint32]struct{}, 2*len(candidate.DedicatedBearers))
	seenPDR := make(map[uint16]struct{}, 2*len(candidate.DedicatedBearers))
	if !legacyRuleIDs {
		seenFAR[candidate.UplinkFARID], seenFAR[candidate.DownlinkFARID] = struct{}{}, struct{}{}
		seenPDR[candidate.UplinkPDRID], seenPDR[candidate.DownlinkPDRID] = struct{}{}, struct{}{}
	}
	if candidate.QERID != 0 {
		seenQER[candidate.QERID] = struct{}{}
	}
	if aggregate := candidate.APNAMBR; aggregate != (AggregateRate{}) {
		if aggregate.QERID == 0 || aggregate.QERID == candidate.QERID || (aggregate.UplinkBPS == 0 && aggregate.DownlinkBPS == 0) {
			return fmt.Errorf("%w: invalid APN-AMBR QER", ErrInvalidSession)
		}
		seenQER[aggregate.QERID] = struct{}{}
	}
	if candidate.URRID != 0 {
		seenURR[candidate.URRID] = struct{}{}
	}
	for index, bearer := range candidate.DedicatedBearers {
		if bearer.DownlinkMark > 64 {
			return fmt.Errorf("%w: invalid dedicated downlink transport marking", ErrInvalidSession)
		}
		if err := validateTunnel(fmt.Sprintf("dedicated bearer %d local", index), bearer.Local); err != nil {
			return err
		}
		if err := validateTunnel(fmt.Sprintf("dedicated bearer %d remote", index), bearer.Remote); err != nil {
			return err
		}
		if !pfcp.SameEndpointFamily(candidate.Local.IP, bearer.Local.IP) || !pfcp.SameEndpointFamily(bearer.Local.IP, bearer.Remote.IP) {
			return fmt.Errorf("%w: dedicated S5-U endpoints must match the worker family", ErrInvalidSession)
		}
		if bearer.APNAMBRMember && candidate.APNAMBR.QERID == 0 {
			return fmt.Errorf("%w: dedicated bearer references missing APN-AMBR QER", ErrInvalidSession)
		}
		if candidate.APNAMBR.QERID != 0 && bearer.QCI != 0 {
			nonGBR, known := gtpv2.NonGBRQCI(bearer.QCI)
			if !known || nonGBR != bearer.APNAMBRMember {
				return fmt.Errorf("%w: QCI %d disagrees with APN-AMBR membership", ErrInvalidSession, bearer.QCI)
			}
		}
		if _, duplicate := seenTEID[bearer.Local.TEID]; duplicate {
			return fmt.Errorf("%w: duplicate local TEID %d", ErrInvalidSession, bearer.Local.TEID)
		}
		seenTEID[bearer.Local.TEID] = struct{}{}
		if bearer.QERID == 0 || bearer.URRID == 0 || bearer.UplinkFARID == 0 || bearer.DownlinkFARID == 0 || bearer.UplinkFARID == bearer.DownlinkFARID {
			return fmt.Errorf("%w: dedicated bearer %d has invalid rule IDs", ErrInvalidSession, index)
		}
		for _, farID := range []uint32{bearer.UplinkFARID, bearer.DownlinkFARID} {
			if _, duplicate := seenFAR[farID]; duplicate {
				return fmt.Errorf("%w: duplicate FAR ID %d", ErrInvalidSession, farID)
			}
			seenFAR[farID] = struct{}{}
		}
		if _, duplicate := seenQER[bearer.QERID]; duplicate {
			return fmt.Errorf("%w: duplicate QER ID %d", ErrInvalidSession, bearer.QERID)
		}
		if _, duplicate := seenURR[bearer.URRID]; duplicate {
			return fmt.Errorf("%w: duplicate URR ID %d", ErrInvalidSession, bearer.URRID)
		}
		seenQER[bearer.QERID], seenURR[bearer.URRID] = struct{}{}, struct{}{}
		// ARP zero is an explicit "not present on Sxb" value. Standard LTE
		// PFCP QERs do not carry ARP, while a deployment can still infer QCI 1
		// from its dedicated S5-U address. A non-zero ARP without QCI remains
		// invalid, as does the reserved QCI value 255.
		if (bearer.QCI == 0 && bearer.ARP != 0) || bearer.QCI == 255 || bearer.ARP > 15 {
			return fmt.Errorf("%w: dedicated bearer %d has invalid QCI/ARP metadata", ErrInvalidSession, index)
		}
		if err := validateUsage(bearer.URRID, bearer.MeasureVolume, bearer.MeasureDuration, bearer.UsageReportingThreshold); err != nil {
			return fmt.Errorf("dedicated bearer %d: %w", index, err)
		}
		if len(bearer.Filters) == 0 || len(bearer.Filters) > MaxFiltersPerBearer {
			return fmt.Errorf("%w: dedicated bearer %d has %d filters", ErrInvalidSession, index, len(bearer.Filters))
		}
		uplink, downlink := false, false
		for filterIndex, filter := range bearer.Filters {
			if filter.PDRID == 0 {
				return fmt.Errorf("%w: dedicated bearer %d filter %d has zero PDR ID", ErrInvalidSession, index, filterIndex)
			}
			if _, duplicate := seenPDR[filter.PDRID]; duplicate {
				return fmt.Errorf("%w: dedicated bearer %d duplicates PDR ID %d", ErrInvalidSession, index, filter.PDRID)
			}
			seenPDR[filter.PDRID] = struct{}{}
			switch filter.Direction {
			case gtpv2.TFTDirectionUplink:
				uplink = true
			case gtpv2.TFTDirectionDownlink:
				downlink = true
			case gtpv2.TFTDirectionBidirectional:
				uplink, downlink = true, true
			default:
				return fmt.Errorf("%w: dedicated bearer %d filter %d has invalid direction", ErrInvalidSession, index, filterIndex)
			}
			for _, address := range []netip.Addr{filter.Filter.LocalAddress, filter.Filter.RemoteAddress} {
				if (address.Is4() && !candidate.UEIPv4.IsValid()) || (address.Is6() && !candidate.UEIPv6Prefix.IsValid()) {
					return fmt.Errorf("%w: TFT address family disagrees with the PDN", ErrInvalidSession)
				}
			}
			if err := validatePacketFilter(filter.Filter); err != nil {
				return fmt.Errorf("%w: dedicated bearer %d filter %d: %v", ErrInvalidSession, index, filterIndex, err)
			}
		}
		if !uplink || !downlink {
			return fmt.Errorf("%w: dedicated bearer %d must have uplink and downlink filters", ErrInvalidSession, index)
		}
	}
	return validateQuotas(candidate, seenURR)
}

// validateQuotas checks the online-charging URRs: unique IDs apart from the
// bearers' telemetry URRs, and every bearer reference resolved. Removing the
// last bearer does not remove its session-scoped charging URR.
func validateQuotas(candidate Session, telemetry map[uint32]struct{}) error {
	if len(candidate.QuotaURRs) > MaxDedicatedBearers+1 {
		return fmt.Errorf("%w: too many quota URRs", ErrInvalidSession)
	}
	quotas := make(map[uint32]struct{}, len(candidate.QuotaURRs))
	for _, q := range candidate.QuotaURRs {
		if q.URRID == 0 || q.Generation == 0 {
			return fmt.Errorf("%w: quota URR without ID or generation", ErrInvalidSession)
		}
		if _, clash := telemetry[q.URRID]; clash {
			return fmt.Errorf("%w: quota URR %d is also a bearer URR", ErrInvalidSession, q.URRID)
		}
		if _, duplicate := quotas[q.URRID]; duplicate {
			return fmt.Errorf("%w: duplicate quota URR %d", ErrInvalidSession, q.URRID)
		}
		if q.HasVolumeQuota && q.VolumeThreshold > q.VolumeQuota || q.HasTimeQuota && q.TimeThreshold > q.TimeQuota {
			return fmt.Errorf("%w: quota URR %d threshold exceeds its quota", ErrInvalidSession, q.URRID)
		}
		quotas[q.URRID] = struct{}{}
	}
	reference := func(id uint32, owner string) error {
		if id == 0 {
			return nil
		}
		if _, ok := quotas[id]; !ok {
			return fmt.Errorf("%w: %s references missing quota URR %d", ErrInvalidSession, owner, id)
		}
		return nil
	}
	if err := reference(candidate.QuotaURRID, "default bearer"); err != nil {
		return err
	}
	for index, bearer := range candidate.DedicatedBearers {
		if err := reference(bearer.QuotaURRID, fmt.Sprintf("dedicated bearer %d", index)); err != nil {
			return err
		}
	}
	return nil
}

func validatePacketFilter(filter gtpv2.IPv4PacketFilter) error {
	if filter.Direction != gtpv2.TFTDirectionDownlink && filter.Direction != gtpv2.TFTDirectionUplink && filter.Direction != gtpv2.TFTDirectionBidirectional {
		return errors.New("invalid packet-filter direction")
	}
	if err := validateFilterAddress("local", filter.HasLocalAddress, filter.LocalAddress, filter.LocalAddressMask); err != nil {
		return err
	}
	if err := validateFilterAddress("remote", filter.HasRemoteAddress, filter.RemoteAddress, filter.RemoteAddressMask); err != nil {
		return err
	}
	if !filter.HasProtocol && filter.Protocol != 0 {
		return errors.New("protocol value is present without protocol matching")
	}
	if err := validateFilterPort("local", filter.HasLocalPort, filter.LocalPortLow, filter.LocalPortHigh); err != nil {
		return err
	}
	if err := validateFilterPort("remote", filter.HasRemotePort, filter.RemotePortLow, filter.RemotePortHigh); err != nil {
		return err
	}
	if (filter.HasLocalPort || filter.HasRemotePort) && filter.HasProtocol && filter.Protocol != 6 && filter.Protocol != 17 && filter.Protocol != 132 {
		return fmt.Errorf("port matching is unsupported for IP protocol %d", filter.Protocol)
	}
	if !filter.HasTypeOfService && (filter.TypeOfService != 0 || filter.TypeOfServiceMask != 0) {
		return errors.New("ToS value is present without ToS matching")
	}
	return nil
}

func validateFilterAddress(name string, present bool, address, mask netip.Addr) error {
	if !present {
		if address.IsValid() || mask.IsValid() {
			return fmt.Errorf("%s address value is present without address matching", name)
		}
		return nil
	}
	if !address.IsValid() || address.Is4In6() || address.Zone() != "" || address.IsMulticast() || address.BitLen() != mask.BitLen() || (address.IsUnspecified() != mask.IsUnspecified()) {
		return fmt.Errorf("invalid %s IP address or mask", name)
	}
	return nil
}

func validateFilterPort(name string, present bool, low, high uint16) error {
	if !present {
		if low != 0 || high != 0 {
			return fmt.Errorf("%s port value is present without port matching", name)
		}
		return nil
	}
	if low > high {
		return fmt.Errorf("descending %s port range", name)
	}
	return nil
}

func validateTunnel(name string, tunnel Tunnel) error {
	if tunnel.TEID == 0 || !pfcp.EndpointAddress(tunnel.IP) {
		return fmt.Errorf("%w: invalid %s tunnel", ErrInvalidSession, name)
	}
	return nil
}

func validateUsage(urrID uint32, measureVolume, measureDuration bool, threshold uint64) error {
	if urrID == 0 && (measureVolume || measureDuration || threshold != 0) {
		return fmt.Errorf("%w: usage policy requires a URR ID", ErrInvalidSession)
	}
	if urrID != 0 && !measureVolume && !measureDuration {
		return fmt.Errorf("%w: URR requires volume or duration measurement", ErrInvalidSession)
	}
	if threshold != 0 && !measureVolume {
		return fmt.Errorf("%w: usage threshold requires volume measurement", ErrInvalidSession)
	}
	return nil
}

func clone(in Session) Session {
	out := in
	if in.QuotaURRs != nil {
		out.QuotaURRs = append([]QuotaURR(nil), in.QuotaURRs...)
	}
	if in.DedicatedBearers == nil {
		out.DedicatedBearers = nil
		return out
	}
	out.DedicatedBearers = make([]Bearer, len(in.DedicatedBearers))
	for index, bearer := range in.DedicatedBearers {
		out.DedicatedBearers[index] = bearer
		out.DedicatedBearers[index].Filters = cloneFilters(bearer.Filters)
	}
	return out
}

func cloneSessions(in []Session) []Session {
	out := make([]Session, len(in))
	for index := range in {
		out[index] = clone(in[index])
	}
	return out
}

func cloneFilters(in []FlowFilter) []FlowFilter {
	return append([]FlowFilter(nil), in...)
}

func clonePacketRule(in PacketRule) PacketRule {
	in.Filters = cloneFilters(in.Filters)
	return in
}

// WithMissingTunnel waits out an atomic replacement before reporting a missing
// TEID. A poisoned durable store cannot establish that absence reliably.
func (s *Store) WithMissingTunnel(teid uint32, send func()) {
	if !s.mu.TryRLock() {
		return
	}
	defer s.mu.RUnlock()
	if _, known := s.uplink.Load(teid); !known && s.poisoned == nil {
		send()
	}
}
