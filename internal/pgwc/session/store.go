// Package session owns PGW-C PDN session state and its packet/control-plane
// lookup indexes.
package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/claims"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var (
	ErrNotFound       = errors.New("pgwc session: not found")
	ErrConflict       = errors.New("pgwc session: revision conflict")
	ErrDuplicate      = errors.New("pgwc session: duplicate owner, tunnel, or UE address")
	ErrCapacity       = errors.New("pgwc session: capacity reached")
	ErrInvalidSession = errors.New("pgwc session: invalid session")
	ErrPersistence    = errors.New("pgwc session: durable commit failed")
	ErrPoisoned       = errors.New("pgwc session: store is poisoned after a durable failure")
)

const (
	DefaultMaxSessions  = 1_000_000
	MaxDedicatedBearers = 10
	MaxCommandReceipts  = 32
)

type State string

const (
	StateActive   State = "active"
	StateDeleting State = "deleting"
)

type FTEID struct {
	TEID uint32
	IP   netip.Addr
}

// RuleIDs are the durable Sxb rules owned by one dedicated EPS bearer. A TFT
// filter can expand into multiple standards-based SDF PDRs.
type RuleIDs struct {
	UplinkPDRs   []uint16
	DownlinkPDRs []uint16
	UplinkFAR    uint32
	DownlinkFAR  uint32
	QER          uint32
	URR          uint32
}

type Bearer struct {
	GxRuleName           []byte `json:",omitempty"`
	ChargingID           uint32 `json:"ChargingID,omitempty"`
	PolicyID             string
	EBI                  uint8
	QCI                  uint8
	ARP                  uint8
	PreemptionCapable    bool
	PreemptionVulnerable bool
	UplinkMBR            uint64
	DownlinkMBR          uint64
	UplinkGBR            uint64
	DownlinkGBR          uint64
	SGWUser              FTEID
	PGWUser              FTEID
	Rules                RuleIDs
	TFT                  []byte
}

type DefaultRule struct {
	Owner   string
	Closed  bool `json:",omitempty"`
	Pending bool `json:",omitempty"`
}

// DownlinkSwitch retains the target of an atomic SGW relocation until Sxb
// confirms every changed FAR. The live tunnels stay available for rollback.
const (
	SwitchRestoreClosed = "establish-closed"
	SwitchRestoreGates  = "restore-gates"
)

type DownlinkSwitch struct {
	SGWCommandSender gtpv2.FTEID `json:",omitzero"`
	Restore          string      `json:",omitempty"`
	Control          FTEID
	Bearers          map[uint8]FTEID
}

// BearerCommand is the exact S5 transaction that owns one dedicated bearer.
type BearerCommand struct {
	Dynamic   bool `json:",omitempty"`
	Peer      netip.AddrPort
	Sequence  uint32
	EBI       uint8
	UserTEID  uint32
	Until     time.Time
	Confirmed bool `json:",omitempty"`
}

// DefaultPreemption retains the two Gx ARP flags supplied to the access
// network. Older PDN records have no evidence for a repeated grant.
type DefaultPreemption struct {
	Recorded, Capable, Vulnerable bool
}
type Session struct {
	// Access is the reference point of the PDN connection's access leg:
	// empty for S5/S8 (3GPP access), AccessS2b or AccessS2a for WLAN through
	// an ePDG or a TWAN (TS 23.402). For S2a and S2b, SGWControl and SGWUser,
	// and each dedicated bearer's SGWUser, hold the TWAN's or ePDG's F-TEIDs.
	Access Access `json:",omitempty"`
	// PreviousAccess is the leg a handover moved the PDN connection away
	// from, until its peer confirms the release (TS 23.402 clauses 8.2.1 and
	// 8.6.2). Nothing is forwarded on it any more.
	PreviousAccess *AccessLeg `json:",omitempty"`
	// AAASessionID is the S6b Diameter session with the 3GPP AAA server
	// (TS 29.273 clause 9) that registered this PGW for the PDN connection.
	AAASessionID string `json:",omitempty"`

	RateCommand         *SubscribedRateCommand  `json:",omitempty"`
	RecentRateCommands  []SubscribedRateCommand `json:",omitempty"`
	SGWCommandSender    gtpv2.FTEID             `json:",omitzero"`
	GxDefaultPreemption DefaultPreemption       `json:",omitzero"`
	BearerCommand       *BearerCommand          `json:",omitempty"`
	LastCommands        []BearerCommand         `json:",omitempty"`
	Switch              *DownlinkSwitch         `json:",omitempty"`
	DefaultRule         DefaultRule             `json:",omitzero"`
	ChargingID          uint32                  `json:"ChargingID,omitempty"`
	GxSessionID         string                  `json:"GxSessionID,omitempty"`
	ID                  uint64
	Revision            uint64
	SubscriberKey       string
	APN                 string
	State               State
	EBI                 uint8
	QCI                 uint8
	ARP                 uint8
	UplinkMBR           uint64
	DownlinkMBR         uint64
	UplinkGBR           uint64
	DownlinkGBR         uint64
	APNAMBRUplinkBPS    uint64
	APNAMBRDownlinkBPS  uint64
	UEIPv4              netip.Addr
	UEIPv6Prefix        netip.Prefix `json:",omitzero"`
	SGWControl          FTEID
	PGWControl          FTEID
	SGWUser             FTEID
	PGWUser             FTEID
	PFCPControlSEID     uint64
	PFCPUserSEID        uint64
	DedicatedBearers    map[uint8]Bearer
	CreatedAt           time.Time
	UpdatedAt           time.Time
}

// Persister durably records a validated transition. The store calls it
// without holding its lock: calls for different PDNs may run concurrently,
// while calls for one PDN never overlap.
type Persister interface {
	Commit(previous, next *Session) error
}

type Store struct {
	mu          sync.RWMutex
	byID        map[uint64]*Session
	byControl   map[uint32]uint64
	byOwner     map[string]uint64
	byGxSession map[string]uint64
	byBearer    map[bearerOwner]uint64
	byUE        map[netip.Addr]uint64
	byPFCP      map[uint64]uint64
	byAAA       map[string]uint64
	nextID      atomic.Uint64
	now         func() time.Time
	max         int
	persister   Persister
	poisoned    error

	// claims holds the transitions whose record is being written outside
	// mu (see persist); creating counts the creations among them.
	claims   claims.Set
	creating int
}

func NewStore() *Store { return NewStoreWithLimit(DefaultMaxSessions) }

func NewStoreWithLimit(maxSessions int) *Store {
	return NewStoreWithPersister(maxSessions, nil)
}

func NewStoreWithPersister(maxSessions int, persister Persister) *Store {
	if maxSessions <= 0 {
		maxSessions = DefaultMaxSessions
	}
	return &Store{
		byID: make(map[uint64]*Session), byControl: make(map[uint32]uint64),
		byOwner: make(map[string]uint64), byBearer: make(map[bearerOwner]uint64), byUE: make(map[netip.Addr]uint64),
		byGxSession: make(map[string]uint64), byPFCP: make(map[uint64]uint64), byAAA: make(map[string]uint64), now: time.Now, max: maxSessions, persister: persister,
	}
}

func (s *Store) Create(candidate Session) (Session, error) {
	canonicalize(&candidate)
	if err := validate(candidate); err != nil {
		return Session{}, err
	}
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
	owner := ownerKey(candidate.SubscriberKey, candidate.APN)
	if _, ok := s.byOwner[owner]; ok {
		return Session{}, ErrDuplicate
	}
	if _, ok := s.byBearer[bearerOwnerKey(candidate.SubscriberKey, candidate.Access, candidate.EBI)]; ok {
		return Session{}, ErrDuplicate
	}
	for ebi := range candidate.DedicatedBearers {
		if _, ok := s.byBearer[bearerOwnerKey(candidate.SubscriberKey, candidate.Access, ebi)]; ok {
			return Session{}, ErrDuplicate
		}
	}
	if _, occupied := s.byGxSession[candidate.GxSessionID]; occupied {
		return Session{}, ErrDuplicate
	}
	if _, occupied := s.byAAA[candidate.AAASessionID]; occupied {
		return Session{}, ErrDuplicate
	}
	if _, ok := s.byControl[candidate.PGWControl.TEID]; ok {
		return Session{}, ErrDuplicate
	}
	for _, key := range candidate.addressKeys() {
		if _, ok := s.byUE[key]; ok {
			return Session{}, ErrDuplicate
		}
	}
	if _, ok := s.byPFCP[candidate.PFCPControlSEID]; ok {
		return Session{}, ErrDuplicate
	}
	if len(s.byID)+s.creating >= s.max {
		return Session{}, ErrCapacity
	}
	now := s.now().UTC()
	candidate.ID = s.nextID.Add(1)
	candidate.Revision = 1
	candidate.CreatedAt = now
	candidate.UpdatedAt = now
	s.creating++
	err := s.persist(nil, &candidate, append(keys, idKey(candidate.ID)))
	s.creating--
	if err != nil {
		return Session{}, err
	}
	stored := clone(candidate)
	s.byID[candidate.ID] = &stored
	s.byControl[candidate.PGWControl.TEID] = candidate.ID
	s.byOwner[owner] = candidate.ID
	s.byBearer[bearerOwnerKey(candidate.SubscriberKey, candidate.Access, candidate.EBI)] = candidate.ID
	for ebi := range candidate.DedicatedBearers {
		s.byBearer[bearerOwnerKey(candidate.SubscriberKey, candidate.Access, ebi)] = candidate.ID
	}
	for _, key := range candidate.addressKeys() {
		s.byUE[key] = candidate.ID
	}
	if candidate.GxSessionID != "" {
		s.byGxSession[candidate.GxSessionID] = candidate.ID
	}
	if candidate.AAASessionID != "" {
		s.byAAA[candidate.AAASessionID] = candidate.ID
	}
	s.byPFCP[candidate.PFCPControlSEID] = candidate.ID
	return clone(candidate), nil
}

func (s *Store) Find(id uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stored, ok := s.byID[id]
	if !ok {
		return Session{}, false
	}
	return clone(*stored), true
}

// ControlOwner returns the immutable keys needed to acquire a PDN's locks.
// The procedure reads its current bearer and policy state after locking.
func (s *Store) ControlOwner(teid uint32) (id uint64, subscriber string, found bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	current := s.byID[s.byControl[teid]]
	if current == nil {
		return 0, "", false
	}
	return current.ID, current.SubscriberKey, true
}

func (s *Store) FindByControlTEID(teid uint32) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byControl[teid])
}

// FindByGxSessionID resolves a PCRF rule or release to the committed PDN.
func (s *Store) FindByGxSessionID(id string) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byGxSession[id])
}

// FindByAAASessionID resolves an S6b request of the 3GPP AAA server
// (TS 29.273 clause 9) to the PDN connection it registered.
func (s *Store) FindByAAASessionID(id string) (Session, bool) {
	if id == "" {
		return Session{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byAAA[id])
}

func (s *Store) FindByOwner(subscriber, apn string) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byOwner[ownerKey(subscriber, apn)])
}

// FindBySubscriberAndEBI resolves the PDN that owns an EPS bearer identity
// on S5/S8. Create Session collision handling is defined on this tuple
// independently of APN and control TEID, so it has a dedicated constant-time
// index.
func (s *Store) FindBySubscriberAndEBI(subscriber string, ebi uint8) (Session, bool) {
	return s.FindByAccessBearer(subscriber, AccessS5, ebi)
}

// FindByAccessBearer resolves the PDN that owns an EPS bearer identity on
// one access. TS 29.274 clause 7.2.1 identifies a colliding PDN connection by
// [IMSI, EPS Bearer ID, interface type]: the MME, an ePDG and a TWAN each
// assign EBIs of their own, so an IMS PDN over WLAN and an internet PDN over
// E-UTRAN may both use EBI 5.
func (s *Store) FindByAccessBearer(subscriber string, access Access, ebi uint8) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byBearer[bearerOwnerKey(subscriber, access, ebi)])
}

func (s Session) addressKeys() []netip.Addr {
	var keys []netip.Addr
	if s.UEIPv4.IsValid() {
		keys = append(keys, s.UEIPv4)
	}
	if s.UEIPv6Prefix.IsValid() {
		keys = append(keys, s.UEIPv6Prefix.Addr())
	}
	return keys
}

// FindByUEAddress resolves a UE IPv4 address or any address in its assigned /64.
func (s *Store) FindByUEAddress(addr netip.Addr) (Session, bool) {
	addr = addr.Unmap()
	if addr.Is6() {
		addr = netip.PrefixFrom(addr, 64).Masked().Addr()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byUE[addr])
}

func (s *Store) FindByUEIPv4(addr netip.Addr) (Session, bool) {
	if !addr.Unmap().Is4() {
		return Session{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byUE[addr.Unmap()])
}

func (s *Store) FindByPFCPControlSEID(seid uint64) (Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.findLocked(s.byPFCP[seid])
}

func (s *Store) Update(id, expectedRevision uint64, mutate func(*Session) error) (Session, error) {
	return s.update(id, expectedRevision, mutate, false)
}

// Handover moves a PDN connection to another access (TS 23.402 clauses 8.2
// and 8.6) in one durable transition. mutate must change Access and may
// change the default EBI, the access peer's F-TEIDs, the dedicated bearers
// and PreviousAccess. The UE addresses, the PGW's own F-TEIDs, the PFCP
// SEIDs, the Gx session and the charging identifiers stay, which is what
// keeps the UE's IP address and the PGW-U session across the handover.
func (s *Store) Handover(id, expectedRevision uint64, mutate func(*Session) error) (Session, error) {
	return s.update(id, expectedRevision, mutate, true)
}

func (s *Store) update(id, expectedRevision uint64, mutate func(*Session) error, handover bool) (Session, error) {
	if mutate == nil {
		return Session{}, fmt.Errorf("%w: nil mutation", ErrInvalidSession)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var current *Session
	var previous, next Session
	mutated := false
	for {
		if err := s.checkMutable(); err != nil {
			return Session{}, err
		}
		if s.awaitClaims([]any{idKey(id)}) {
			continue
		}
		var ok bool
		current, ok = s.byID[id]
		if !ok {
			return Session{}, ErrNotFound
		}
		if current.Revision != expectedRevision {
			return Session{}, ErrConflict
		}
		if current.State == StateDeleting {
			return Session{}, fmt.Errorf("%w: PDN is withdrawing", ErrConflict)
		}
		// A revision names one committed state, so a mutation computed
		// before waiting for another PDN's claim is still current.
		if !mutated {
			next = clone(*current)
			if err := mutate(&next); err != nil {
				return Session{}, err
			}
			canonicalize(&next)
			if next.ID != current.ID || next.SubscriberKey != current.SubscriberKey ||
				!strings.EqualFold(next.APN, current.APN) || next.UEIPv4 != current.UEIPv4 || next.UEIPv6Prefix != current.UEIPv6Prefix ||
				next.PGWControl != current.PGWControl || next.PGWUser != current.PGWUser ||
				next.PFCPControlSEID != current.PFCPControlSEID || next.PFCPUserSEID != current.PFCPUserSEID ||
				next.DefaultRule.Owner != current.DefaultRule.Owner || !chargingIDsUnchanged(*current, next) ||
				!aaaSessionKept(*current, next, handover) || !accessChangeAllowed(*current, next, handover) {
				return Session{}, fmt.Errorf("%w: immutable identity changed", ErrInvalidSession)
			}
			if err := validate(next); err != nil {
				return Session{}, err
			}
			next.Revision++
			next.UpdatedAt = s.now().UTC()
			previous = clone(*current)
			mutated = true
		}
		if !s.awaitClaims(transitionKeys(&previous, &next)) {
			break
		}
	}
	for _, key := range next.bearerKeys() {
		if ownerID, exists := s.byBearer[key]; exists && ownerID != id {
			return Session{}, ErrDuplicate
		}
	}
	if next.GxSessionID != current.GxSessionID && s.byGxSession[next.GxSessionID] != 0 {
		return Session{}, ErrDuplicate
	}
	if next.AAASessionID != current.AAASessionID && s.byAAA[next.AAASessionID] != 0 {
		return Session{}, ErrDuplicate
	}
	if err := s.persist(&previous, &next, transitionKeys(&previous, &next)); err != nil {
		return Session{}, err
	}
	if next.AAASessionID != current.AAASessionID {
		delete(s.byAAA, current.AAASessionID)
		if next.AAASessionID != "" {
			s.byAAA[next.AAASessionID] = id
		}
	}
	if next.GxSessionID != current.GxSessionID {
		delete(s.byGxSession, current.GxSessionID)
		if next.GxSessionID != "" {
			s.byGxSession[next.GxSessionID] = id
		}
	}
	for _, key := range previous.bearerKeys() {
		delete(s.byBearer, key)
	}
	for _, key := range next.bearerKeys() {
		s.byBearer[key] = id
	}
	stored := clone(next)
	s.byID[id] = &stored
	return clone(next), nil
}

// bearerKeys lists the bearer index entries of a PDN: its default and
// dedicated EBIs on its access.
func (s Session) bearerKeys() []bearerOwner {
	keys := make([]bearerOwner, 0, 1+len(s.DedicatedBearers))
	keys = append(keys, bearerOwnerKey(s.SubscriberKey, s.Access, s.EBI))
	for ebi := range s.DedicatedBearers {
		keys = append(keys, bearerOwnerKey(s.SubscriberKey, s.Access, ebi))
	}
	return keys
}

// ReconcilePFCPUserSEID records a replacement UP-SEID after the PGW-U has
// restarted and the PGW-C has replayed the authoritative session. All other
// session identity remains immutable.
func (s *Store) ReconcilePFCPUserSEID(id, expectedRevision, upSEID uint64) (Session, error) {
	if upSEID == 0 {
		return Session{}, fmt.Errorf("%w: zero reconciled UP-SEID", ErrInvalidSession)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var previous, next Session
	for {
		if err := s.checkMutable(); err != nil {
			return Session{}, err
		}
		if s.awaitClaims([]any{idKey(id)}) {
			continue
		}
		current, ok := s.byID[id]
		if !ok {
			return Session{}, ErrNotFound
		}
		if current.Revision != expectedRevision {
			return Session{}, ErrConflict
		}
		if current.State == StateDeleting {
			return Session{}, fmt.Errorf("%w: cannot replay withdrawing PDN", ErrConflict)
		}
		if current.PFCPUserSEID == upSEID {
			return clone(*current), nil
		}
		next = clone(*current)
		next.PFCPUserSEID = upSEID
		next.Revision++
		next.UpdatedAt = s.now().UTC()
		previous = clone(*current)
		if !s.awaitClaims(transitionKeys(&previous, &next)) {
			break
		}
	}
	if err := s.persist(&previous, &next, transitionKeys(&previous, &next)); err != nil {
		return Session{}, err
	}
	stored := clone(next)
	s.byID[id] = &stored
	return clone(next), nil
}

func (s *Store) Delete(id, expectedRevision uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var current *Session
	for {
		if err := s.checkMutable(); err != nil {
			return err
		}
		if s.awaitClaims([]any{idKey(id)}) {
			continue
		}
		var ok bool
		current, ok = s.byID[id]
		if !ok {
			return ErrNotFound
		}
		if current.Revision != expectedRevision {
			return ErrConflict
		}
		if !s.awaitClaims(transitionKeys(current, nil)) {
			break
		}
	}
	previous := clone(*current)
	if err := s.persist(&previous, nil, transitionKeys(&previous, nil)); err != nil {
		return err
	}
	delete(s.byID, id)
	if current.GxSessionID != "" {
		delete(s.byGxSession, current.GxSessionID)
	}
	if current.AAASessionID != "" {
		delete(s.byAAA, current.AAASessionID)
	}
	delete(s.byControl, current.PGWControl.TEID)
	delete(s.byOwner, ownerKey(current.SubscriberKey, current.APN))
	for _, key := range current.bearerKeys() {
		delete(s.byBearer, key)
	}
	for _, key := range current.addressKeys() {
		delete(s.byUE, key)
	}
	delete(s.byPFCP, current.PFCPControlSEID)
	return nil
}

func (s *Store) Snapshot() []Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := make([]uint64, 0, len(s.byID))
	for id := range s.byID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	out := make([]Session, 0, len(ids))
	for _, id := range ids {
		out = append(out, clone(*s.byID[id]))
	}
	return out
}

func (s *Store) Count() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.byID)
}

func (s *Store) Capacity() int { return s.max }

func (s *Store) Restore(recovered []Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkMutable(); err != nil {
		return err
	}
	if len(s.byID) != 0 {
		return fmt.Errorf("%w: restore requires an empty store", ErrConflict)
	}
	if len(recovered) > s.max {
		return ErrCapacity
	}
	byID := make(map[uint64]*Session, len(recovered))
	byControl := make(map[uint32]uint64, len(recovered))
	byOwner := make(map[string]uint64, len(recovered))
	byGxSession := make(map[string]uint64)
	byBearer := make(map[bearerOwner]uint64, len(recovered))
	byUE := make(map[netip.Addr]uint64, len(recovered))
	byPFCP := make(map[uint64]uint64, len(recovered))
	byAAA := make(map[string]uint64)
	var maxID uint64
	for index, candidate := range recovered {
		canonicalize(&candidate)
		if err := validateWALSession(candidate); err != nil {
			return fmt.Errorf("recovered PGW-C session %d: %w", index, err)
		}
		if _, exists := byID[candidate.ID]; exists {
			return ErrDuplicate
		}
		if candidate.GxSessionID != "" {
			if _, exists := byGxSession[candidate.GxSessionID]; exists {
				return ErrDuplicate
			}
			byGxSession[candidate.GxSessionID] = candidate.ID
		}
		if candidate.AAASessionID != "" {
			if _, exists := byAAA[candidate.AAASessionID]; exists {
				return ErrDuplicate
			}
			byAAA[candidate.AAASessionID] = candidate.ID
		}
		if _, exists := byControl[candidate.PGWControl.TEID]; exists {
			return ErrDuplicate
		}
		owner := ownerKey(candidate.SubscriberKey, candidate.APN)
		if _, exists := byOwner[owner]; exists {
			return ErrDuplicate
		}
		bearer := bearerOwnerKey(candidate.SubscriberKey, candidate.Access, candidate.EBI)
		if _, exists := byBearer[bearer]; exists {
			return ErrDuplicate
		}
		for ebi := range candidate.DedicatedBearers {
			key := bearerOwnerKey(candidate.SubscriberKey, candidate.Access, ebi)
			if _, exists := byBearer[key]; exists {
				return ErrDuplicate
			}
			byBearer[key] = candidate.ID
		}
		for _, key := range candidate.addressKeys() {
			if _, exists := byUE[key]; exists {
				return ErrDuplicate
			}
		}
		if _, exists := byPFCP[candidate.PFCPControlSEID]; exists {
			return ErrDuplicate
		}
		stored := clone(candidate)
		byID[candidate.ID] = &stored
		byControl[candidate.PGWControl.TEID] = candidate.ID
		byOwner[owner] = candidate.ID
		byBearer[bearer] = candidate.ID
		for _, key := range candidate.addressKeys() {
			byUE[key] = candidate.ID
		}
		byPFCP[candidate.PFCPControlSEID] = candidate.ID
		if candidate.ID > maxID {
			maxID = candidate.ID
		}
	}
	s.byID, s.byControl, s.byOwner, s.byBearer, s.byUE, s.byPFCP = byID, byControl, byOwner, byBearer, byUE, byPFCP
	s.byGxSession = byGxSession
	s.byAAA = byAAA
	s.nextID.Store(maxID)
	return nil
}

// persist records a validated transition durably before the caller
// publishes it. It is called, and returns, with mu held, but writes the
// record with mu released. Meanwhile the transition's claim holds its PDN and
// every key it adds or removes: a transition that needs any of them waits and
// then re-reads the committed state, so overlapping transitions keep the
// order of one lock, while transitions of other PDNs record theirs
// concurrently and share fsyncs. A failed record poisons the store, as before.
func (s *Store) persist(previous, next *Session, keys []any) error {
	if s.persister == nil {
		return nil
	}
	held := s.claims.Take(keys)
	s.mu.Unlock()
	err := s.persister.Commit(previous, next)
	s.mu.Lock()
	s.claims.Release(held)
	if err != nil {
		s.poisoned = err
		return fmt.Errorf("%w: %w", ErrPersistence, err)
	}
	return nil
}

// awaitClaims reports false, with mu still held, when no in-flight
// transition claims any of keys. Otherwise it waits with mu released until
// that transition settles and reports true: the caller must re-read every
// committed fact it relies on.
func (s *Store) awaitClaims(keys []any) bool {
	held := s.claims.Holder(keys)
	if held == nil {
		return false
	}
	s.mu.Unlock()
	<-held.Done()
	s.mu.Lock()
	return true
}

// Claim keys: one named type per index, so equal values never collide.
type (
	idKey      uint64
	controlKey uint32
	ownerClaim string
	gxKey      string
	aaaKey     string
	bearerKey  bearerOwner
	ueKey      netip.Addr
	pfcpKey    uint64
)

// transitionKeys lists every index entry a transition adds, keeps or removes.
func transitionKeys(previous, next *Session) []any {
	var keys []any
	for _, current := range []*Session{previous, next} {
		if current == nil {
			continue
		}
		if current.ID != 0 {
			keys = append(keys, idKey(current.ID))
		}
		keys = append(keys,
			controlKey(current.PGWControl.TEID),
			ownerClaim(ownerKey(current.SubscriberKey, current.APN)),
			pfcpKey(current.PFCPControlSEID),
		)
		if current.GxSessionID != "" {
			keys = append(keys, gxKey(current.GxSessionID))
		}
		if current.AAASessionID != "" {
			keys = append(keys, aaaKey(current.AAASessionID))
		}
		for _, key := range current.bearerKeys() {
			keys = append(keys, bearerKey(key))
		}
		for _, address := range current.addressKeys() {
			keys = append(keys, ueKey(address))
		}
	}
	return keys
}

func (s *Store) checkMutable() error {
	if s.poisoned != nil {
		return fmt.Errorf("%w: %v", ErrPoisoned, s.poisoned)
	}
	return nil
}

func (s *Store) findLocked(id uint64) (Session, bool) {
	if id == 0 {
		return Session{}, false
	}
	stored, ok := s.byID[id]
	if !ok {
		return Session{}, false
	}
	return clone(*stored), true
}

func canonicalize(candidate *Session) {
	candidate.APN = strings.ToLower(strings.TrimSpace(candidate.APN))
	candidate.UEIPv4 = candidate.UEIPv4.Unmap()
	candidate.SGWControl.IP = candidate.SGWControl.IP.Unmap()
	candidate.PGWControl.IP = candidate.PGWControl.IP.Unmap()
	candidate.SGWUser.IP = candidate.SGWUser.IP.Unmap()
	candidate.PGWUser.IP = candidate.PGWUser.IP.Unmap()
	if leg := candidate.PreviousAccess; leg != nil {
		v := *leg // never write through a pointer the caller may share
		v.Control.IP = v.Control.IP.Unmap()
		candidate.PreviousAccess = &v
	}
	for ebi, bearer := range candidate.DedicatedBearers {
		bearer.PolicyID = strings.TrimSpace(bearer.PolicyID)
		bearer.SGWUser.IP = bearer.SGWUser.IP.Unmap()
		bearer.PGWUser.IP = bearer.PGWUser.IP.Unmap()
		candidate.DedicatedBearers[ebi] = bearer
	}
}

// ValidCommandSender checks the complete per-interface S5-C offer against
// the endpoint selected for normal routing (TS 29.274 §§7.2.17.1 and 8.22).
func ValidCommandSender(f gtpv2.FTEID, owner FTEID) bool {
	return f.InterfaceType == gtpv2.InterfaceS5S8SGWGTPC && f.TEID != 0 && f.TEID == owner.TEID &&
		f.InFamily(owner.IP).UserAddress() == owner.IP &&
		(!f.IPv4.IsValid() || f.IPv4.Is4() && pfcp.EndpointAddress(f.IPv4)) &&
		(!f.IPv6.IsValid() || f.IPv6.Is6() && pfcp.EndpointAddress(f.IPv6))
}

func validate(candidate Session) error {
	if err := validateRateCommands(candidate); err != nil {
		return err
	}
	if err := validateAccess(candidate); err != nil {
		return err
	}
	if f := candidate.SGWCommandSender; f != (gtpv2.FTEID{}) && !ValidCommandSender(f, candidate.SGWControl) {
		return fmt.Errorf("%w: inconsistent dedicated command SGW sender", ErrInvalidSession)
	}
	if sw := candidate.Switch; sw != nil && sw.SGWCommandSender != (gtpv2.FTEID{}) && !ValidCommandSender(sw.SGWCommandSender, sw.Control) {
		return fmt.Errorf("%w: inconsistent relocation command SGW sender", ErrInvalidSession)
	}
	if p := candidate.GxDefaultPreemption; p != (DefaultPreemption{}) && (!p.Recorded || candidate.GxSessionID == "") {
		return fmt.Errorf("%w: default preemption requires its original policy binding", ErrInvalidSession)
	}
	if c := candidate.BearerCommand; c != nil {
		b, ok := candidate.DedicatedBearers[c.EBI]
		if !c.valid() || !ok || c.UserTEID != b.PGWUser.TEID || c.Peer.Addr() != candidate.SGWControl.IP || c.Dynamic != (candidate.GxSessionID != "") || c.Dynamic && len(b.GxRuleName) == 0 || candidate.Switch != nil {
			return fmt.Errorf("%w: invalid dedicated bearer command owner", ErrInvalidSession)
		}
	}
	if len(candidate.LastCommands) > MaxCommandReceipts {
		return fmt.Errorf("%w: too many command receipts", ErrInvalidSession)
	}
	for _, c := range candidate.LastCommands {
		if c.EBI == candidate.EBI || !c.valid() {
			return fmt.Errorf("%w: invalid dedicated bearer command receipt", ErrInvalidSession)
		}
	}
	if r := candidate.DefaultRule; r != (DefaultRule{}) && (candidate.GxSessionID == "" || !ValidPolicyID(r.Owner) || candidate.QCI < 5 || candidate.QCI > 9) {
		return fmt.Errorf("%w: invalid predefined default rule", ErrInvalidSession)
	}
	if candidate.SubscriberKey == "" || candidate.APN == "" || len(candidate.APN) > 100 ||
		strings.ContainsAny(candidate.APN, " \t\r\n") {
		return fmt.Errorf("%w: owner and APN are required", ErrInvalidSession)
	}
	if candidate.State != StateActive && candidate.State != StateDeleting {
		return fmt.Errorf("%w: invalid state %q", ErrInvalidSession, candidate.State)
	}
	if candidate.Switch != nil {
		intent := candidate.Switch
		if intent.Restore != "" && intent.Restore != SwitchRestoreClosed && intent.Restore != SwitchRestoreGates {
			return fmt.Errorf("%w: unknown downlink recovery phase", ErrInvalidSession)
		}
		if intent.Control.TEID == 0 || !pfcp.SameEndpointFamily(candidate.PGWControl.IP, intent.Control.IP) || intent.Control.IP == candidate.SGWControl.IP || len(intent.Bearers) != 1+len(candidate.DedicatedBearers) {
			return fmt.Errorf("%w: invalid pending SGW switch", ErrInvalidSession)
		}
		for ebi, dest := range intent.Bearers {
			_, dedicated := candidate.DedicatedBearers[ebi]
			if (ebi != candidate.EBI && !dedicated) || dest.TEID == 0 || !pfcp.SameEndpointFamily(candidate.PGWUser.IP, dest.IP) {
				return fmt.Errorf("%w: switch contains invalid bearer or tunnel", ErrInvalidSession)
			}
		}
	}
	if candidate.EBI < 5 || candidate.EBI > 15 || candidate.QCI == 0 || candidate.ARP == 0 || candidate.ARP > 15 {
		return fmt.Errorf("%w: invalid default bearer", ErrInvalidSession)
	}
	if !candidate.UEIPv4.IsValid() && !candidate.UEIPv6Prefix.IsValid() {
		return fmt.Errorf("%w: missing UE PDN addresses", ErrInvalidSession)
	}
	if p := candidate.UEIPv6Prefix; p.IsValid() && (!p.Addr().Is6() || p.Addr().Is4In6() || p.Addr().Zone() != "" || !p.Addr().IsGlobalUnicast() || p.Bits() != 64 || p != p.Masked()) {
		return fmt.Errorf("%w: invalid UE IPv6 prefix", ErrInvalidSession)
	}
	if candidate.UEIPv4.IsValid() && (!candidate.UEIPv4.Is4() || candidate.UEIPv4.IsUnspecified() || candidate.UEIPv4.IsMulticast()) {
		return fmt.Errorf("%w: invalid UE IPv4 address", ErrInvalidSession)
	}
	// TS 29.274 8.22: independently validate each control/user transport leg.
	if !pfcp.SameEndpointFamily(candidate.SGWControl.IP, candidate.PGWControl.IP) || !pfcp.SameEndpointFamily(candidate.SGWUser.IP, candidate.PGWUser.IP) {
		return fmt.Errorf("%w: incompatible control or user-plane tunnel families", ErrInvalidSession)
	}
	for name, tunnel := range map[string]FTEID{
		"SGW control": candidate.SGWControl, "PGW control": candidate.PGWControl,
		"SGW user": candidate.SGWUser, "PGW user": candidate.PGWUser,
	} {
		if tunnel.TEID == 0 || !pfcp.EndpointAddress(tunnel.IP) {
			return fmt.Errorf("%w: invalid %s F-TEID", ErrInvalidSession, name)
		}
	}
	if candidate.PFCPControlSEID == 0 || candidate.PFCPUserSEID == 0 {
		return fmt.Errorf("%w: PFCP SEIDs are required", ErrInvalidSession)
	}
	if len(candidate.DedicatedBearers) > MaxDedicatedBearers {
		return fmt.Errorf("%w: too many dedicated bearers", ErrInvalidSession)
	}
	usedPDR := map[uint16]struct{}{1: {}, 2: {}}
	usedFAR := map[uint32]struct{}{1: {}, 2: {}}
	usedQER := map[uint32]struct{}{1: {}}
	usedURR := map[uint32]struct{}{1: {}}
	localTEID := map[uint32]struct{}{candidate.PGWUser.TEID: {}}
	remoteTEID := map[uint32]struct{}{candidate.SGWUser.TEID: {}}
	policyIDs := make(map[string]struct{}, len(candidate.DedicatedBearers))
	for key, bearer := range candidate.DedicatedBearers {
		if len(bearer.GxRuleName) > 0 && (len(bearer.GxRuleName) > 255 || candidate.GxSessionID == "" || bearer.PolicyID != GxRuleID(candidate.GxSessionID, bearer.GxRuleName)) {
			return fmt.Errorf("%w: Gx bearer rule owner mismatch", ErrInvalidSession)
		}

		if err := validateDedicatedBearer(key, bearer); err != nil {
			return err
		}
		if key == candidate.EBI {
			return fmt.Errorf("%w: dedicated bearer reuses default EBI %d", ErrInvalidSession, key)
		}
		if _, duplicate := localTEID[bearer.PGWUser.TEID]; duplicate {
			return fmt.Errorf("%w: duplicate local user-plane TEID %d", ErrInvalidSession, bearer.PGWUser.TEID)
		}
		if _, duplicate := remoteTEID[bearer.SGWUser.TEID]; duplicate {
			return fmt.Errorf("%w: duplicate remote user-plane TEID %d", ErrInvalidSession, bearer.SGWUser.TEID)
		}
		localTEID[bearer.PGWUser.TEID], remoteTEID[bearer.SGWUser.TEID] = struct{}{}, struct{}{}
		if bearer.PolicyID != "" {
			if !ValidPolicyID(bearer.PolicyID) {
				return fmt.Errorf("%w: invalid dedicated-bearer policy identity", ErrInvalidSession)
			}
			if _, duplicate := policyIDs[bearer.PolicyID]; duplicate {
				return fmt.Errorf("%w: duplicate dedicated-bearer policy identity", ErrInvalidSession)
			}
			policyIDs[bearer.PolicyID] = struct{}{}
		}
		for _, id := range append(append([]uint16(nil), bearer.Rules.UplinkPDRs...), bearer.Rules.DownlinkPDRs...) {
			if _, duplicate := usedPDR[id]; duplicate {
				return fmt.Errorf("%w: duplicate PDR ID %d", ErrInvalidSession, id)
			}
			usedPDR[id] = struct{}{}
		}
		for _, id := range []uint32{bearer.Rules.UplinkFAR, bearer.Rules.DownlinkFAR} {
			if _, duplicate := usedFAR[id]; duplicate {
				return fmt.Errorf("%w: duplicate FAR ID %d", ErrInvalidSession, id)
			}
			usedFAR[id] = struct{}{}
		}
		if _, duplicate := usedQER[bearer.Rules.QER]; duplicate {
			return fmt.Errorf("%w: duplicate QER ID %d", ErrInvalidSession, bearer.Rules.QER)
		}
		if _, duplicate := usedURR[bearer.Rules.URR]; duplicate {
			return fmt.Errorf("%w: duplicate URR ID %d", ErrInvalidSession, bearer.Rules.URR)
		}
		usedQER[bearer.Rules.QER], usedURR[bearer.Rules.URR] = struct{}{}, struct{}{}
	}
	return nil
}

// ValidPolicyID validates the stable, URL-safe identity assigned by an
// authoritative policy service to one dedicated bearer.
func ValidPolicyID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for index := range value {
		character := value[index]
		if character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || index > 0 && strings.ContainsRune("_.:-", rune(character)) {
			continue
		}
		return false
	}
	return true
}

func validateDedicatedBearer(key uint8, bearer Bearer) error {
	if key != bearer.EBI || bearer.EBI < 5 || bearer.EBI > 15 || bearer.QCI == 0 || bearer.QCI == 255 || bearer.ARP == 0 || bearer.ARP > 15 {
		return fmt.Errorf("%w: invalid dedicated bearer identity or QoS", ErrInvalidSession)
	}
	for name, tunnel := range map[string]FTEID{"SGW user": bearer.SGWUser, "PGW user": bearer.PGWUser} {
		if tunnel.TEID == 0 || !pfcp.EndpointAddress(tunnel.IP) {
			return fmt.Errorf("%w: invalid dedicated-bearer %s F-TEID", ErrInvalidSession, name)
		}
	}
	const maxBitrate = uint64(^uint32(0)) * 1000
	for _, rate := range []uint64{bearer.UplinkMBR, bearer.DownlinkMBR, bearer.UplinkGBR, bearer.DownlinkGBR} {
		if rate%1000 != 0 || rate > maxBitrate {
			return fmt.Errorf("%w: dedicated-bearer bitrate is outside the PFCP range", ErrInvalidSession)
		}
	}
	if bearer.UplinkGBR > bearer.UplinkMBR || bearer.DownlinkGBR > bearer.DownlinkMBR {
		return fmt.Errorf("%w: dedicated-bearer GBR exceeds MBR", ErrInvalidSession)
	}
	if len(bearer.Rules.UplinkPDRs) == 0 || len(bearer.Rules.DownlinkPDRs) == 0 ||
		bearer.Rules.UplinkFAR == 0 || bearer.Rules.DownlinkFAR == 0 || bearer.Rules.UplinkFAR == bearer.Rules.DownlinkFAR || bearer.Rules.QER == 0 || bearer.Rules.URR == 0 {
		return fmt.Errorf("%w: incomplete dedicated-bearer PFCP rule IDs", ErrInvalidSession)
	}
	seenPDR := make(map[uint16]struct{}, len(bearer.Rules.UplinkPDRs)+len(bearer.Rules.DownlinkPDRs))
	for _, id := range append(append([]uint16(nil), bearer.Rules.UplinkPDRs...), bearer.Rules.DownlinkPDRs...) {
		if id == 0 {
			return fmt.Errorf("%w: zero dedicated-bearer PDR ID", ErrInvalidSession)
		}
		if _, duplicate := seenPDR[id]; duplicate {
			return fmt.Errorf("%w: duplicate dedicated-bearer PDR ID %d", ErrInvalidSession, id)
		}
		seenPDR[id] = struct{}{}
	}
	tft, err := gtpv2.ParseBearerTFT(bearer.TFT)
	if err != nil || tft.Operation != gtpv2.TFTOperationCreate {
		return fmt.Errorf("%w: invalid dedicated-bearer TFT: %v", ErrInvalidSession, err)
	}
	uplink, downlink := 0, 0
	for _, filter := range tft.Filters {
		compiled, err := filter.IP()
		if err != nil {
			return fmt.Errorf("%w: unsupported dedicated-bearer TFT: %v", ErrInvalidSession, err)
		}
		expansion := 1
		if !compiled.HasProtocol && (compiled.HasLocalPort || compiled.HasRemotePort) {
			expansion = 2
		}
		switch filter.Direction {
		case gtpv2.TFTDirectionUplink:
			uplink += expansion
		case gtpv2.TFTDirectionDownlink:
			downlink += expansion
		case gtpv2.TFTDirectionBidirectional:
			uplink += expansion
			downlink += expansion
		default:
			return fmt.Errorf("%w: unsupported dedicated-bearer TFT direction", ErrInvalidSession)
		}
	}
	if uplink != len(bearer.Rules.UplinkPDRs) || downlink != len(bearer.Rules.DownlinkPDRs) || uplink+downlink > 64 {
		return fmt.Errorf("%w: TFT and PFCP PDR counts do not match", ErrInvalidSession)
	}
	return nil
}

// GxRuleID binds an opaque PCRF rule name to its exact Diameter session.
func GxRuleID(id string, name []byte) string {
	h := sha256.New()
	h.Write([]byte(id))
	h.Write([]byte{0})
	h.Write(name)
	return "gx-" + hex.EncodeToString(h.Sum(nil)[:24])
}
func (c BearerCommand) valid() bool {
	return c.EBI >= 5 && c.EBI <= 15 && c.UserTEID != 0 && c.Sequence >= 0x800000 && c.Sequence <= 0xffffff && pfcp.EndpointAddress(c.Peer.Addr()) && c.Peer.Port() != 0 && !c.Until.IsZero()
}
func clone(candidate Session) Session {
	out := candidate
	out.RecentRateCommands = slices.Clone(candidate.RecentRateCommands)
	if c := candidate.RateCommand; c != nil {
		v := *c
		out.RateCommand = &v
	}
	out.LastCommands = slices.Clone(candidate.LastCommands)
	if c := candidate.BearerCommand; c != nil {
		v := *c
		out.BearerCommand = &v
	}
	if candidate.Switch != nil {
		out.Switch = &DownlinkSwitch{SGWCommandSender: candidate.Switch.SGWCommandSender, Restore: candidate.Switch.Restore, Control: candidate.Switch.Control, Bearers: maps.Clone(candidate.Switch.Bearers)}
	}
	if leg := candidate.PreviousAccess; leg != nil {
		v := *leg
		out.PreviousAccess = &v
	}
	if candidate.DedicatedBearers != nil {
		out.DedicatedBearers = make(map[uint8]Bearer, len(candidate.DedicatedBearers))
		for ebi, bearer := range candidate.DedicatedBearers {
			bearer.Rules.UplinkPDRs = append([]uint16(nil), bearer.Rules.UplinkPDRs...)
			bearer.Rules.DownlinkPDRs = append([]uint16(nil), bearer.Rules.DownlinkPDRs...)
			bearer.GxRuleName = slices.Clone(bearer.GxRuleName)
			bearer.TFT = append([]byte(nil), bearer.TFT...)
			out.DedicatedBearers[ebi] = bearer
		}
	}
	return out
}

func ownerKey(subscriber, apn string) string {
	return subscriber + "\x00" + strings.ToLower(strings.TrimSpace(apn))
}

type bearerOwner struct {
	subscriber string
	access     Access
	ebi        uint8
}

func bearerOwnerKey(subscriber string, access Access, ebi uint8) bearerOwner {
	return bearerOwner{subscriber: subscriber, access: access, ebi: ebi}
}

// IDsForSGW snapshots only identities. The gateway rechecks the live owner
// under its PDN lock before marking, including after a concurrent relocation.
func (s *Store) IDsForSGW(peer netip.Addr) []uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []uint64
	for id, r := range s.byID {
		if r.SGWControl.IP == peer || r.Switch != nil && r.Switch.Control.IP == peer {
			ids = append(ids, id)
		}
	}
	return ids
}
