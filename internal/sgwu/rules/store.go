// Package rules owns SGW-U PFCP session rules and validates rule references atomically.
package rules

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

var (
	ErrNotFound       = errors.New("sgwu rules: session not found")
	ErrConflict       = errors.New("sgwu rules: revision conflict")
	ErrDuplicate      = errors.New("sgwu rules: duplicate SEID")
	ErrCapacity       = errors.New("sgwu rules: session capacity reached")
	ErrInvalidSession = errors.New("sgwu rules: invalid PFCP session")
)

const DefaultMaxSessions = 1_000_000

type SourceInterface uint8

const (
	SourceAccess SourceInterface = iota
	SourceCore
)

type DestinationInterface uint8

const (
	DestinationAccess DestinationInterface = iota
	DestinationCore
)

type ApplyAction uint8

const (
	ActionDrop ApplyAction = 1 << iota
	ActionForward
	ActionBuffer
	ActionNotifyControlPlane
)

type FTEID struct {
	TEID uint32
	IP   netip.Addr
}

type PDR struct {
	ID              uint16
	Precedence      uint32
	SourceInterface SourceInterface
	LocalFTEID      FTEID
	FARID           uint32
	QERIDs          []uint32
	URRIDs          []uint32
}

type FAR struct {
	TransportMark        pfcp.TransportMark
	ID                   uint32
	ApplyAction          ApplyAction
	DestinationInterface DestinationInterface
	OuterHeader          *FTEID
	BARID                uint8
}

type QER struct {
	GuaranteedUplinkBPS, GuaranteedDownlinkBPS uint64
	localQCI                                   uint8
	ID                                         uint32
	UplinkGateOpen                             bool
	DownlinkGateOpen                           bool
	MaxUplinkBitsPerSecond                     uint64
	MaxDownlinkBitsPerSecond                   uint64
	QCI                                        uint8
	ARP                                        uint8
	PreemptionCapable                          bool
	PreemptionVulnerable                       bool
}

type BAR struct {
	ID                        uint8
	DownlinkNotificationDelay time.Duration
}

type URR struct {
	ID                 uint32
	MeasureVolume      bool
	MeasureDuration    bool
	ReportingThreshold uint64
}

type Session struct {
	CPSEID           uint64
	UPSEID           uint64
	PDNType          uint8
	Revision         uint64
	lastModification uint32
	hasModification  bool
	PDRs             map[uint16]PDR
	FARs             map[uint32]FAR
	QERs             map[uint32]QER
	URRs             map[uint32]URR
	BARs             map[uint8]BAR
}

// PacketRule is an immutable packet-path view of one matched PDR and its
// referenced rules. QoS is selected from the first QER carrying LTE metadata.
type PacketRule struct {
	// AccessPeer is the admitted eNB address on the reverse FAR of this bearer.
	// A missing, idle or ambiguous reverse rule has no authorized access peer.
	AccessPeer netip.Addr
	// BufferEpoch identifies one uninterrupted buffering rule for a downlink PDR.
	BufferEpoch uint64
	UPSEID      uint64
	Revision    uint64
	PDR         PDR
	FAR         FAR
	QER         QER
	QERs        []QER
	URRs        []URR
	BAR         BAR
	generation  *ruleGeneration
}

// Active reports whether the immutable packet view still belongs to the
// currently committed session generation. Standalone rules used by policy
// unit tests have no generation and are treated as active.
func (r PacketRule) Active() bool {
	return r.generation == nil || r.generation.active.Load()
}

type ruleGeneration struct {
	active atomic.Bool
}

type Store struct {
	nextBufferEpoch       uint64 // under mu
	monitoredPaths        map[UserPath]map[uint64]struct{}
	voiceLimit, voiceUsed [2]uint64
	imsPeers              map[netip.Addr]struct{}
	mu                    sync.RWMutex
	byUP                  map[uint64]*Session
	byCP                  map[uint64]uint64
	byTunnel              sync.Map // tunnelKey -> PacketRule
	accessFARs            map[FTEID][]uint64
	byPDR                 sync.Map // pdrKey -> PacketRule
	generations           map[uint64]*ruleGeneration
	max                   int
	installed             atomic.Uint64
	removed               atomic.Uint64
}

type LifecycleCounters struct {
	Installed uint64
	Removed   uint64
}

func NewStore() *Store {
	return NewStoreWithLimit(DefaultMaxSessions)
}

func NewStoreWithLimit(maxSessions int) *Store {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	return &Store{
		accessFARs:  make(map[FTEID][]uint64),
		byUP:        make(map[uint64]*Session),
		byCP:        make(map[uint64]uint64),
		generations: make(map[uint64]*ruleGeneration),
		max:         maxSessions,
	}
}

type tunnelKey struct {
	Source SourceInterface
	TEID   uint32
}

type pdrKey struct {
	UPSEID uint64
	PDRID  uint16
}

func (s *Store) Create(candidate Session) (Session, error) {
	stored, err := s.install(candidate)
	if err != nil {
		return Session{}, err
	}
	return clone(*stored), nil
}

// Install commits a session when the caller does not need a snapshot of the
// published rules, as in a PFCP Session Establishment Response (TS 29.244
// 7.5.3). Both entry points detach the stored state from the caller.
func (s *Store) Install(candidate Session) error {
	_, err := s.install(candidate)
	return err
}

// Once published, each stored version is immutable. Updates and reconciliation
// replace the entire version while readers may finish copying an earlier one.
func (s *Store) install(candidate Session) (*Session, error) {
	if err := validate(candidate); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.byUP[candidate.UPSEID]; exists {
		return nil, ErrDuplicate
	}
	if _, exists := s.byCP[candidate.CPSEID]; exists {
		return nil, ErrDuplicate
	}
	if err := s.checkTunnelConflicts(candidate, 0); err != nil {
		return nil, err
	}
	if len(s.byUP) >= s.max {
		return nil, ErrCapacity
	}
	candidate = clone(candidate)
	s.classifyIMSBearers(&candidate)
	if err := s.replaceVoiceReservation(nil, &candidate); err != nil {
		return nil, err
	}
	candidate.Revision = 1
	s.byUP[candidate.UPSEID] = &candidate
	s.byCP[candidate.CPSEID] = candidate.UPSEID
	generation := &ruleGeneration{}
	s.indexSession(candidate, generation)
	s.generations[candidate.UPSEID] = generation
	generation.active.Store(true)
	s.installed.Add(1)
	return &candidate, nil
}

func (s *Store) FindByUPSEID(seid uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stored, ok := s.byUP[seid]
	if !ok {
		return Session{}, false
	}
	return clone(*stored), true
}

// ControlVersion returns the PFCP response SEID and the revision that must
// match when updating or deleting rules. Neither value references rule data.
func (s *Store) ControlVersion(upSEID uint64) (cpSEID, revision uint64, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	current, ok := s.byUP[upSEID]
	if !ok {
		return 0, 0, false
	}
	return current.CPSEID, current.Revision, true
}

func (s *Store) FindByCPSEID(seid uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	upSEID, ok := s.byCP[seid]
	if !ok {
		return Session{}, false
	}
	return clone(*s.byUP[upSEID]), true
}

// NoteModification fences a discard against newer accepted rule changes.
// A discard from before a peer restart/reconciliation is ambiguous until the
// new control generation has confirmed its first rule change.
func (session *Session) NoteModification(sequence uint32, discarding bool) bool {
	delta := (sequence - session.lastModification) & 0xffffff
	newer := delta != 0 && delta < 0x800000
	if discarding && (!session.hasModification || !newer) {
		return false
	}
	if !session.hasModification || newer {
		session.lastModification = sequence
		session.hasModification = true
	}
	return true
}

func (s *Store) Update(upSEID, expectedRevision uint64, mutate func(*Session) error) (Session, error) {
	return s.update(upSEID, expectedRevision, clone, mutate, true, nil)
}

// Apply performs the same revision-checked mutation as Update when the caller
// needs only the outcome, as in a PFCP Session Modification Response.
func (s *Store) Apply(upSEID, expectedRevision uint64, mutate func(*Session) error) error {
	return s.ApplyAndDiscard(upSEID, expectedRevision, mutate, nil)
}

// ApplyAndDiscard runs the buffer operation only after validation and commit,
// while another modification cannot activate or replace the same session.
// discard must only touch the buffer; it must not call the rule store.
func (s *Store) ApplyAndDiscard(upSEID, expectedRevision uint64, mutate func(*Session) error, discard func()) error {
	_, err := s.update(upSEID, expectedRevision, clone, mutate, false, discard)
	return err
}

// ApplyFARs updates only forwarding rules (TS 29.244 7.5.4). Immutable PDR,
// URR and BAR maps are shared with the prior version. Only the FAR map is
// exposed to the mutation; local IMS classification may also update QERs.
func (s *Store) ApplyFARs(upSEID, expectedRevision uint64, sequence uint32, mutate func(map[uint32]FAR) error) error {
	if mutate == nil {
		return fmt.Errorf("%w: nil FAR mutation", ErrInvalidSession)
	}
	detachForwarding := func(in Session) Session {
		in.FARs = cloneFARs(in.FARs)
		if len(s.imsPeers) > 0 {
			in.QERs = maps.Clone(in.QERs)
		}
		return in
	}
	_, err := s.update(upSEID, expectedRevision, detachForwarding, func(next *Session) error {
		next.NoteModification(sequence, false)
		return mutate(next.FARs)
	}, false, nil)
	return err
}

func (s *Store) update(upSEID, expectedRevision uint64, detach func(Session) Session, mutate func(*Session) error, snapshot bool, discard func()) (Session, error) {
	if mutate == nil {
		return Session{}, fmt.Errorf("%w: nil mutation", ErrInvalidSession)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.byUP[upSEID]
	if !ok {
		return Session{}, ErrNotFound
	}
	if current.Revision != expectedRevision {
		return Session{}, ErrConflict
	}
	next := detach(*current)
	if err := mutate(&next); err != nil {
		return Session{}, err
	}
	if next.CPSEID != current.CPSEID || next.UPSEID != current.UPSEID || next.PDNType != current.PDNType {
		return Session{}, fmt.Errorf("%w: SEIDs and PDN type are immutable", ErrInvalidSession)
	}
	if err := validate(next); err != nil {
		return Session{}, err
	}
	if err := s.checkTunnelConflicts(next, upSEID); err != nil {
		return Session{}, err
	}
	s.classifyIMSBearers(&next)
	if err := s.replaceVoiceReservation(current, &next); err != nil {
		return Session{}, err
	}
	next.Revision++
	if generation := s.generations[upSEID]; generation != nil {
		generation.active.Store(false)
	}
	s.unindexSession(*current, next.PDRs)
	stored := detach(next)
	s.byUP[upSEID] = &stored
	generation := &ruleGeneration{}
	s.indexSession(next, generation)
	s.generations[upSEID] = generation
	generation.active.Store(true)
	if discard != nil {
		discard()
	}
	if snapshot {
		return clone(next), nil
	}
	return Session{}, nil
}

// Reconcile atomically replaces a CP-owned rule set while preserving its
// existing UP-SEID, allowing the packet path to remain stable through PFCP
// control-plane recovery.
func (s *Store) Reconcile(cpSEID uint64, candidate Session) (Session, error) {
	if cpSEID == 0 || candidate.CPSEID != cpSEID {
		return Session{}, fmt.Errorf("%w: CP-SEID mismatch", ErrInvalidSession)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	upSEID, ok := s.byCP[cpSEID]
	if !ok {
		return Session{}, ErrNotFound
	}
	current := s.byUP[upSEID]
	if candidate.PDNType != current.PDNType {
		return Session{}, fmt.Errorf("%w: reconciliation changed PDN type", ErrInvalidSession)
	}
	candidate.UPSEID = upSEID
	if err := validate(candidate); err != nil {
		return Session{}, err
	}
	if err := s.checkTunnelConflicts(candidate, upSEID); err != nil {
		return Session{}, err
	}
	candidate.Revision = current.Revision
	candidate = clone(candidate)
	s.classifyIMSBearers(&candidate)
	if reflect.DeepEqual(candidate, *current) {
		return clone(*current), nil
	}
	if err := s.replaceVoiceReservation(current, &candidate); err != nil {
		return Session{}, err
	}
	candidate.Revision = current.Revision + 1
	if generation := s.generations[upSEID]; generation != nil {
		generation.active.Store(false)
	}
	s.unindexSession(*current, candidate.PDRs)
	stored := clone(candidate)
	s.byUP[upSEID] = &stored
	generation := &ruleGeneration{}
	s.indexSession(candidate, generation)
	s.generations[upSEID] = generation
	generation.active.Store(true)
	return clone(candidate), nil
}

func (s *Store) Delete(upSEID, expectedRevision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.byUP[upSEID]
	if !ok {
		return ErrNotFound
	}
	if current.Revision != expectedRevision {
		return ErrConflict
	}
	if err := s.replaceVoiceReservation(current, nil); err != nil {
		return err
	}
	delete(s.byUP, upSEID)
	delete(s.byCP, current.CPSEID)
	if generation := s.generations[upSEID]; generation != nil {
		generation.active.Store(false)
	}
	s.unindexSession(*current, nil)
	delete(s.generations, upSEID)
	s.removed.Add(1)
	return nil
}

func (s *Store) Capacity() int { return s.max }

// Len returns the number of installed sessions.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byUP)
}

func (s *Store) LifecycleCounters() LifecycleCounters {
	return LifecycleCounters{Installed: s.installed.Load(), Removed: s.removed.Load()}
}

// Lookup resolves the highest-precedence PDR and its FAR in constant time for
// an incoming GTP-U tunnel. PFCP validation guarantees that the FAR exists.
func (s *Store) Lookup(source SourceInterface, teid uint32) (PDR, FAR, bool) {
	_, pdr, far, ok := s.LookupSession(source, teid)
	return pdr, far, ok
}

// LookupSession also returns the owning UP-SEID. The user plane uses it to
// identify the PFCP session when reporting the first downlink packet for an
// idle bearer.
func (s *Store) LookupSession(source SourceInterface, teid uint32) (uint64, PDR, FAR, bool) {
	matched, ok := s.LookupPacket(source, teid)
	if !ok {
		return 0, PDR{}, FAR{}, false
	}
	return matched.UPSEID, matched.PDR, matched.FAR, true
}

// LookupPacket returns the complete immutable rule view used by the hot path.
func (s *Store) LookupPacket(source SourceInterface, teid uint32) (PacketRule, bool) {
	value, ok := s.byTunnel.Load(tunnelKey{Source: source, TEID: teid})
	if !ok {
		return PacketRule{}, false
	}
	matched := value.(PacketRule)
	if matched.generation == nil || !matched.generation.active.Load() {
		return PacketRule{}, false
	}
	return matched, true
}

// LookupByPDR resolves a previously matched bearer after a PFCP update. It is
// used when releasing buffered packets and therefore does not depend on a
// tunnel index that may have changed during handover.
func (s *Store) LookupByPDR(upSEID uint64, pdrID uint16) (PacketRule, bool) {
	value, ok := s.byPDR.Load(pdrKey{UPSEID: upSEID, PDRID: pdrID})
	if !ok {
		return PacketRule{}, false
	}
	matched := value.(PacketRule)
	if matched.generation == nil || !matched.generation.active.Load() {
		return PacketRule{}, false
	}
	return matched, true
}

// BufferingEpoch reads a committed buffering policy, waiting for any in-flight
// update to publish its immutable PDR. Zero means the policy is unavailable.
func (s *Store) BufferingEpoch(upSEID uint64, pdrID uint16, delay time.Duration) uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rule, ok := s.LookupByPDR(upSEID, pdrID)
	if !ok || rule.BAR.DownlinkNotificationDelay != delay {
		return 0
	}
	return rule.BufferEpoch
}

// WithBufferingPDR keeps the BAR and FAR stable for one report datagram.
// The caller releases all locks before awaiting an acknowledgement or retry.
func (s *Store) WithBufferingPDR(upSEID uint64, pdrID uint16, delay time.Duration, bufferEpoch uint64, write func()) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rule, ok := s.LookupByPDR(upSEID, pdrID)
	if ok && (bufferEpoch == 0 || rule.BufferEpoch == bufferEpoch) && rule.FAR.ApplyAction == ActionBuffer|ActionNotifyControlPlane && rule.BAR.DownlinkNotificationDelay == delay {
		write()
	}
}

func compilePacketRule(session Session, pdrID uint16) (PacketRule, bool) {
	pdr, ok := session.PDRs[pdrID]
	if !ok {
		return PacketRule{}, false
	}
	far, ok := session.FARs[pdr.FARID]
	if !ok {
		return PacketRule{}, false
	}
	pdr.QERIDs = append([]uint32(nil), pdr.QERIDs...)
	pdr.URRIDs = append([]uint32(nil), pdr.URRIDs...)
	if far.OuterHeader != nil {
		outer := *far.OuterHeader
		far.OuterHeader = &outer
	}
	matched := PacketRule{UPSEID: session.UPSEID, Revision: session.Revision, PDR: pdr, FAR: far}
	if pdr.SourceInterface == SourceAccess {
		matched.AccessPeer = bearerAccessPeer(session, pdr)
	}
	for _, qerID := range pdr.QERIDs {
		qer, exists := session.QERs[qerID]
		if !exists {
			return PacketRule{}, false
		}
		if qer.QCI == 0 {
			qer.QCI = qer.localQCI
		}
		matched.QERs = append(matched.QERs, qer)
		if matched.QER.ID == 0 || (qer.QCI != 0 && matched.QER.QCI == 0) {
			matched.QER = qer
		}
	}
	for _, urrID := range pdr.URRIDs {
		urr, exists := session.URRs[urrID]
		if !exists {
			return PacketRule{}, false
		}
		matched.URRs = append(matched.URRs, urr)
	}
	if far.BARID != 0 {
		bar, exists := session.BARs[far.BARID]
		if !exists {
			return PacketRule{}, false
		}
		matched.BAR = bar
	}
	return matched, true
}

// BearerAccessPeer is the eNB admitted to send on an uplink PDR, resolved
// exactly as the portable packet path resolves PacketRule.AccessPeer. Kernel
// fast paths use it to bind each uplink tunnel to its bearer's eNB. An invalid
// address means no eNB is admitted (idle, mid-change or ambiguous bearer).
func BearerAccessPeer(session Session, up PDR) netip.Addr {
	return bearerAccessPeer(session, up)
}

// The native SGW-C installs one unique usage rule per bearer, referenced by
// both PDR directions. Resolve it at PFCP commit time, outside the packet loop.
func bearerAccessPeer(session Session, up PDR) netip.Addr {
	if len(up.URRIDs) != 1 {
		return netip.Addr{}
	}
	var peer netip.Addr
	for _, down := range session.PDRs {
		if down.SourceInterface != SourceCore || len(down.URRIDs) != 1 || down.URRIDs[0] != up.URRIDs[0] {
			continue
		}
		far := session.FARs[down.FARID]
		if peer.IsValid() || far.DestinationInterface != DestinationAccess || far.ApplyAction != ActionForward || far.OuterHeader == nil || !pfcp.EndpointAddress(far.OuterHeader.IP) {
			return netip.Addr{}
		}
		peer = far.OuterHeader.IP.Unmap()
	}
	return peer
}

func (s *Store) GatesOpen(source SourceInterface, pdr PDR) bool {
	matched, ok := s.LookupPacket(source, pdr.LocalFTEID.TEID)
	if !ok || matched.PDR.ID != pdr.ID {
		return false
	}
	for _, qer := range matched.QERs {
		if source == SourceAccess && !qer.UplinkGateOpen {
			return false
		}
		if source == SourceCore && !qer.DownlinkGateOpen {
			return false
		}
	}
	return true
}

func (s *Store) Snapshot() []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Session, 0, len(s.byUP))
	for _, session := range s.byUP {
		out = append(out, clone(*session))
	}
	return out
}

func validate(candidate Session) error {
	if candidate.PDNType > 3 {
		return fmt.Errorf("%w: unsupported LTE PDN type", ErrInvalidSession)
	}
	if candidate.CPSEID == 0 || candidate.UPSEID == 0 {
		return fmt.Errorf("%w: CP-SEID and UP-SEID are required", ErrInvalidSession)
	}
	if len(candidate.PDRs) == 0 {
		return fmt.Errorf("%w: at least one PDR is required", ErrInvalidSession)
	}
	for id, pdr := range candidate.PDRs {
		if id == 0 || id != pdr.ID || pdr.LocalFTEID.TEID == 0 || !pdr.LocalFTEID.IP.IsValid() {
			return fmt.Errorf("%w: malformed PDR %d", ErrInvalidSession, id)
		}
		if _, exists := candidate.FARs[pdr.FARID]; !exists {
			return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(id), pfcp.IEFARID, "%w: PDR %d references missing FAR %d", ErrInvalidSession, id, pdr.FARID)
		}
		for _, qerID := range pdr.QERIDs {
			if _, exists := candidate.QERs[qerID]; !exists {
				return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(id), pfcp.IEQERID, "%w: PDR %d references missing QER %d", ErrInvalidSession, id, qerID)
			}
		}
		for _, urrID := range pdr.URRIDs {
			if _, exists := candidate.URRs[urrID]; !exists {
				return pfcp.RuleIEErrorf(pfcp.RulePDR, uint32(id), pfcp.IEURRID, "%w: PDR %d references missing URR %d", ErrInvalidSession, id, urrID)
			}
		}
	}
	for id, far := range candidate.FARs {
		if id == 0 || id != far.ID || far.ApplyAction == 0 || far.TransportMark > 64 {
			return fmt.Errorf("%w: malformed FAR %d", ErrInvalidSession, id)
		}
		if far.ApplyAction&ActionDrop != 0 && far.ApplyAction&ActionForward != 0 {
			return fmt.Errorf("%w: FAR %d combines DROP and FORWARD", ErrInvalidSession, id)
		}
		if far.ApplyAction&ActionForward != 0 && (far.OuterHeader == nil || far.OuterHeader.TEID == 0 || !far.OuterHeader.IP.IsValid()) {
			return fmt.Errorf("%w: forwarding FAR %d lacks outer header", ErrInvalidSession, id)
		}
		if far.BARID != 0 {
			if _, exists := candidate.BARs[far.BARID]; !exists {
				return pfcp.RuleIEErrorf(pfcp.RuleFAR, id, pfcp.IEBARID, "%w: FAR %d references missing BAR %d", ErrInvalidSession, id, far.BARID)
			}
		}
	}
	for id, qer := range candidate.QERs {
		if id == 0 || id != qer.ID {
			return fmt.Errorf("%w: malformed QER %d", ErrInvalidSession, id)
		}
		if qer.GuaranteedUplinkBPS > qer.MaxUplinkBitsPerSecond || qer.GuaranteedDownlinkBPS > qer.MaxDownlinkBitsPerSecond {
			return fmt.Errorf("%w: GBR above MBR", ErrInvalidSession)
		}
		if (qer.QCI == 0) != (qer.ARP == 0) || qer.ARP > 15 {
			return fmt.Errorf("%w: malformed QER %d bearer QoS metadata", ErrInvalidSession, id)
		}
	}
	for id, urr := range candidate.URRs {
		if id == 0 || id != urr.ID || (!urr.MeasureVolume && !urr.MeasureDuration) {
			return fmt.Errorf("%w: malformed URR %d", ErrInvalidSession, id)
		}
	}
	for id, bar := range candidate.BARs {
		if id == 0 || id != bar.ID || bar.DownlinkNotificationDelay < 0 || bar.DownlinkNotificationDelay > 12_750*time.Millisecond || bar.DownlinkNotificationDelay%(50*time.Millisecond) != 0 {
			return fmt.Errorf("%w: malformed BAR %d", ErrInvalidSession, id)
		}
	}
	return nil
}

func (s *Store) checkTunnelConflicts(candidate Session, replacingUPSEID uint64) error {
	for _, pdr := range candidate.PDRs {
		key := tunnelKey{Source: pdr.SourceInterface, TEID: pdr.LocalFTEID.TEID}
		if value, ok := s.byTunnel.Load(key); ok && value.(PacketRule).UPSEID != replacingUPSEID {
			return fmt.Errorf("%w: tunnel source=%d teid=%d", ErrDuplicate, key.Source, key.TEID)
		}
	}
	return nil
}

func (s *Store) indexSession(candidate Session, generation *ruleGeneration) {
	s.indexAccessFARs(candidate, 1)
	s.indexUserPaths(candidate, true)
	for _, pdr := range candidate.PDRs {
		matched, ok := compilePacketRule(candidate, pdr.ID)
		if !ok {
			continue
		}
		matched.generation = generation
		keyPDR := pdrKey{UPSEID: candidate.UPSEID, PDRID: pdr.ID}
		if eligibleBufferingRule(matched) {
			prior, exists := s.byPDR.Load(keyPDR)
			if exists && sameBufferingPolicy(prior.(PacketRule), matched) {
				matched.BufferEpoch = prior.(PacketRule).BufferEpoch
			} else {
				s.nextBufferEpoch++
				matched.BufferEpoch = s.nextBufferEpoch
			}
		}
		s.byPDR.Store(keyPDR, matched)
		key := tunnelKey{Source: pdr.SourceInterface, TEID: pdr.LocalFTEID.TEID}
		value, exists := s.byTunnel.Load(key)
		if !exists || value.(PacketRule).PDR.Precedence > pdr.Precedence {
			s.byTunnel.Store(key, matched)
		}
	}
}

func eligibleBufferingRule(rule PacketRule) bool {
	if rule.PDR.SourceInterface != SourceCore || rule.FAR.ApplyAction != ActionBuffer|ActionNotifyControlPlane {
		return false
	}
	for _, qer := range rule.QERs {
		if !qer.DownlinkGateOpen {
			return false
		}
	}
	return true
}

// Only the fields authorizing this notification are relevant. Reapplying an
// identical rule or modifying a sibling must not lose a buffered packet's page.
func sameBufferingPolicy(old, next PacketRule) bool {
	return old.BufferEpoch != 0 && old.PDR.LocalFTEID == next.PDR.LocalFTEID &&
		old.PDR.Precedence == next.PDR.Precedence && old.FAR.ID == next.FAR.ID &&
		old.FAR.DestinationInterface == next.FAR.DestinationInterface && old.BAR == next.BAR &&
		old.QER.ID == next.QER.ID && old.QER.QCI == next.QER.QCI && old.QER.ARP == next.QER.ARP
}

func (s *Store) unindexSession(candidate Session, replacements map[uint16]PDR) {
	s.indexAccessFARs(candidate, -1)
	s.indexUserPaths(candidate, false)
	for _, pdr := range candidate.PDRs {
		// Replacements are already inactive. Keep their entry until indexSession
		// can carry the buffering epoch across an equivalent update.
		if _, replacing := replacements[pdr.ID]; !replacing {
			s.byPDR.Delete(pdrKey{UPSEID: candidate.UPSEID, PDRID: pdr.ID})
		}
		key := tunnelKey{Source: pdr.SourceInterface, TEID: pdr.LocalFTEID.TEID}
		if value, ok := s.byTunnel.Load(key); ok && value.(PacketRule).UPSEID == candidate.UPSEID {
			s.byTunnel.Delete(key)
		}
	}
}

func clone(in Session) Session {
	out := in
	out.PDRs = make(map[uint16]PDR, len(in.PDRs))
	for id, pdr := range in.PDRs {
		pdr.QERIDs = append([]uint32(nil), pdr.QERIDs...)
		pdr.URRIDs = append([]uint32(nil), pdr.URRIDs...)
		out.PDRs[id] = pdr
	}
	out.FARs = cloneFARs(in.FARs)
	out.QERs = make(map[uint32]QER, len(in.QERs))
	for id, qer := range in.QERs {
		out.QERs[id] = qer
	}
	out.URRs = make(map[uint32]URR, len(in.URRs))
	for id, urr := range in.URRs {
		out.URRs[id] = urr
	}
	out.BARs = make(map[uint8]BAR, len(in.BARs))
	for id, bar := range in.BARs {
		out.BARs[id] = bar
	}
	return out
}

func cloneFARs(in map[uint32]FAR) map[uint32]FAR {
	out := make(map[uint32]FAR, len(in))
	for id, far := range in {
		if far.OuterHeader != nil {
			outer := *far.OuterHeader
			far.OuterHeader = &outer
		}
		out[id] = far
	}
	return out
}

// WithMissingTunnel rechecks an apparent miss across a complete store
// transaction. Intermediate index generations during a handover are invisible.
func (s *Store) WithMissingTunnel(source SourceInterface, teid uint32, send func()) {
	if !s.mu.TryRLock() {
		return
	}
	defer s.mu.RUnlock()
	if _, known := s.byTunnel.Load(tunnelKey{Source: source, TEID: teid}); !known {
		send()
	}
}

// AccessTunnel identifies an exact committed generation, even if a later
// session reuses its TEIDs, SEIDs and initial revision.
type AccessTunnel struct {
	UPSEID, CPSEID uint64
	generation     *ruleGeneration
}

// WithAccessTunnelOwner holds the unique currently forwarding owner stable
// across a short, nonblocking control datagram write.
func (s *Store) WithAccessTunnelOwner(remote FTEID, action func(AccessTunnel)) {
	if !s.mu.TryRLock() {
		return
	}
	defer s.mu.RUnlock()
	owners := s.accessFARs[remote]
	if len(owners) != 1 {
		return
	}
	up := owners[0]
	action(AccessTunnel{UPSEID: up, CPSEID: s.byUP[up].CPSEID, generation: s.generations[up]})
}

func (s *Store) indexAccessFARs(session Session, delta int) {
	for _, pdr := range session.PDRs {
		if pdr.SourceInterface != SourceCore {
			continue
		}
		far := session.FARs[pdr.FARID]
		if far.DestinationInterface != DestinationAccess || far.ApplyAction&ActionForward == 0 || far.OuterHeader == nil {
			continue
		}
		key := *far.OuterHeader
		owners := s.accessFARs[key]
		if delta > 0 {
			s.accessFARs[key] = append(owners, session.UPSEID)
			continue
		}
		for index, up := range owners {
			if up == session.UPSEID {
				owners[index] = owners[len(owners)-1]
				owners = owners[:len(owners)-1]
				break
			}
		}
		if len(owners) == 0 {
			delete(s.accessFARs, key)
		} else {
			s.accessFARs[key] = owners
		}
	}
}
