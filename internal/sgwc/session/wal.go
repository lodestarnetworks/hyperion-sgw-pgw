package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// The SGW-C journal holds two data record formats.
//
// Format 1 records (snapshot, upsert, delete) each carry one session, and an
// upsert must keep the session's S11 control context, MME control F-TEID
// included. Every SGW-C release reads format 1.
//
// Format 2 holds one record type, relocate: a Modify Bearer from a new MME
// (TS 29.274 clause 7.2.7) moves every PDN connection of one S11 context to
// the new MME control F-TEID at once, so the record carries the next state of
// all of them and is applied whole or not at all. Releases built before MME
// relocation (H7) stop at the first format 2 record with "unsupported record
// version", exit, and leave the journal unchanged.
//
// Compaction writes format 1 snapshots, which already hold the new MME
// F-TEIDs, so it removes every format 2 record. Close compacts whenever the
// journal holds one, and RewriteWAL does the same for a stopped service, so
// MME-only relocation remains rollback compatible. Format 1 sessions created
// during inter-SGW transfer carry an optional target marker. Before downgrade,
// RewriteWAL strips completed markers and refuses any ambiguous transfer.
const (
	sgwcWALMagic         = "LSNSGWC1"
	walOperationUpsert   = "upsert"
	walOperationDelete   = "delete"
	walOperationSnapshot = "snapshot"
	walOperationRelocate = "relocate"
	walFormatSession     = 1
	walFormatRelocation  = 2
	// A UE has at most eleven EPS bearer identities and therefore at most
	// eleven PDN connections on one S11 context.
	maxRelocationSessions = 11
	DefaultWALMaxBytes    = controlstate.DefaultMaxBytes
)

type WALStats = controlstate.Stats

type WAL struct {
	mu            sync.Mutex
	journal       *controlstate.Journal
	snapshots     map[uint64][]byte
	snapshotBytes int64
	// s11 names the live sessions on each SGW S11 TEID, so a relocation can
	// be checked to cover the whole S11 context.
	s11 s11Members
	// A stopped rewrite must also fold already-deleted target SGW histories.
	replayedSGWTransfer bool
}

type walRecord struct {
	Operation string  `json:"operation"`
	Session   Session `json:"session"`
}

// walRelocationRecord is the format 2 record. Sessions is the next state of
// every PDN connection on the S11 context, in ascending ID order.
type walRelocationRecord struct {
	Operation  string    `json:"operation"`
	S11TEID    uint32    `json:"s11_teid"`
	MMEControl FTEID     `json:"mme_control"`
	Sessions   []Session `json:"sessions"`
}

type s11Members map[uint32]map[uint64]struct{}

func (m s11Members) add(candidate Session) {
	ids := m[candidate.S11Control.TEID]
	if ids == nil {
		ids = make(map[uint64]struct{})
		m[candidate.S11Control.TEID] = ids
	}
	ids[candidate.ID] = struct{}{}
}

func (m s11Members) remove(candidate Session) {
	ids := m[candidate.S11Control.TEID]
	delete(ids, candidate.ID)
	if len(ids) == 0 {
		delete(m, candidate.S11Control.TEID)
	}
}

func OpenWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8) (*WAL, []Session, error) {
	return openWAL(path, maxBytes, identity, recoverySeed, false)
}

// CheckWALIdentity compares the SGW-C journal at path with identity from its
// header alone, beside a running owner (controlstate.CheckIdentity).
func CheckWALIdentity(path string, identity []byte) (bool, error) {
	return controlstate.CheckIdentity(path, sgwcWALMagic, identity)
}

func openWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8, strict bool) (*WAL, []Session, error) {
	return openObservedWAL(path, maxBytes, identity, recoverySeed, strict, nil)
}

// observe receives validated ordinary records under the original journal
// lock. Stopped migrations can prove the initial lifetime before export.
func openObservedWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8, strict bool, observe func(walRecord)) (*WAL, []Session, error) {
	byID := make(map[uint64]Session)
	members := make(s11Members)
	snapshotPhase := true
	var replayedSGWTransfer bool
	journal, err := controlstate.OpenReplayVersions(controlstate.Config{
		Path: path, Magic: sgwcWALMagic, Identity: identity,
		MaxBytes: maxBytes, MaxRecordBytes: controlstate.DefaultMaxRecord, RecoverySeed: recoverySeed,
		MaxDataVersion: walFormatRelocation, ExistingOnly: strict, StrictTail: strict,
	}, func(index uint64, version uint8, raw []byte) error {
		if version == walFormatRelocation {
			snapshotPhase = false
			record, err := decodeRelocationRecord(raw)
			if err != nil {
				return fmt.Errorf("%w: SGW-C relocation record %d: %v", controlstate.ErrCorrupt, index, err)
			}
			if err := validateRelocation(record, byID, members); err != nil {
				return fmt.Errorf("%w: SGW-C relocation record %d: %v", controlstate.ErrCorrupt, index, err)
			}
			for _, next := range record.Sessions {
				byID[next.ID] = clone(next)
			}
			return nil
		}
		record, err := decodeWALRecord(raw)
		if err != nil {
			return fmt.Errorf("%w: SGW-C record %d: %v", controlstate.ErrCorrupt, index, err)
		}
		replayedSGWTransfer = replayedSGWTransfer || record.Session.Relocation != ""
		current, exists := byID[record.Session.ID]
		switch record.Operation {
		case walOperationSnapshot:
			if !snapshotPhase || exists {
				return fmt.Errorf("%w: SGW-C snapshot record is misplaced or duplicated at %d", controlstate.ErrCorrupt, index)
			}
			byID[record.Session.ID] = clone(record.Session)
			members.add(record.Session)
		case walOperationUpsert:
			snapshotPhase = false
			if !exists && record.Session.Revision != 1 {
				return fmt.Errorf("%w: SGW-C initial revision %d in record %d", controlstate.ErrCorrupt, record.Session.Revision, index)
			}
			if exists && !validWALUpdate(current, record.Session) {
				return fmt.Errorf("%w: SGW-C non-monotonic or identity-changing update in record %d", controlstate.ErrCorrupt, index)
			}
			byID[record.Session.ID] = clone(record.Session)
			if !exists {
				members.add(record.Session)
			}
		case walOperationDelete:
			snapshotPhase = false
			if !exists || !reflect.DeepEqual(current, record.Session) {
				return fmt.Errorf("%w: SGW-C delete does not match live session in record %d", controlstate.ErrCorrupt, index)
			}
			delete(byID, record.Session.ID)
			members.remove(current)
		default:
			return fmt.Errorf("%w: unknown SGW-C operation %q", controlstate.ErrCorrupt, record.Operation)
		}
		if observe != nil {
			observe(record)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("open SGW-C state: %w", err)
	}
	closeOnError := func(cause error) (*WAL, []Session, error) {
		_ = journal.Close()
		return nil, nil, cause
	}
	recovered := make([]Session, 0, len(byID))
	for _, candidate := range byID {
		recovered = append(recovered, candidate)
	}
	sort.Slice(recovered, func(i, j int) bool { return recovered[i].ID < recovered[j].ID })
	if err := validateRecoveredIndexes(recovered); err != nil {
		return closeOnError(fmt.Errorf("%w: recovered SGW-C index validation: %v", controlstate.ErrCorrupt, err))
	}
	snapshots := make(map[uint64][]byte, len(recovered))
	var snapshotBytes int64
	for _, candidate := range recovered {
		encoded, err := encodeWALRecord(walOperationSnapshot, candidate)
		if err != nil {
			return closeOnError(fmt.Errorf("encode recovered SGW-C snapshot: %w", err))
		}
		snapshots[candidate.ID] = encoded
		snapshotBytes += controlstate.DataFrameBytes(len(encoded))
	}
	return &WAL{journal: journal, snapshots: snapshots, snapshotBytes: snapshotBytes, s11: members, replayedSGWTransfer: replayedSGWTransfer}, recovered, nil
}

func validateRecoveredIndexes(recovered []Session) error {
	owners := make(map[string]struct{}, len(recovered))
	s5 := make(map[uint32]struct{}, len(recovered))
	pfcp := make(map[uint64]struct{}, len(recovered))
	type s11Owner struct {
		subscriber string
		mme        FTEID
		local      FTEID
		bearers    uint16
	}
	s11 := make(map[uint32]s11Owner)
	for _, candidate := range recovered {
		owner := ownerKey(candidate.SubscriberKey, candidate.APN)
		if _, exists := owners[owner]; exists {
			return ErrDuplicate
		}
		owners[owner] = struct{}{}
		if _, exists := s5[candidate.S5Control.TEID]; exists {
			return ErrDuplicate
		}
		s5[candidate.S5Control.TEID] = struct{}{}
		if _, exists := pfcp[candidate.PFCPControlSEID]; exists {
			return ErrDuplicate
		}
		pfcp[candidate.PFCPControlSEID] = struct{}{}
		current := s11[candidate.S11Control.TEID]
		if current.subscriber != "" && (current.subscriber != candidate.SubscriberKey || current.mme != candidate.MMEControl || current.local != candidate.S11Control) {
			return ErrDuplicate
		}
		for ebi := range candidate.Bearers {
			bit := uint16(1) << ebi
			if current.bearers&bit != 0 {
				return ErrDuplicate
			}
			current.bearers |= bit
		}
		current.subscriber, current.mme, current.local = candidate.SubscriberKey, candidate.MMEControl, candidate.S11Control
		s11[candidate.S11Control.TEID] = current
	}
	return nil
}

// Start commits a new SGW-C ownership epoch after the caller has validated and
// restored every recovered session and dependent allocator.
func (w *WAL) Start() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.journal.Start(); err != nil {
		return fmt.Errorf("start SGW-C state: %w", err)
	}
	return nil
}

// Commit durably records one transition. It encodes the transition before
// taking the WAL lock and writes the record under it, so records keep the
// order of the snapshots they are checked against, but it waits for the fsync
// after releasing the lock: concurrent transitions of different PDNs then
// share fsyncs instead of acknowledging one at a time.
func (w *WAL) Commit(previous, next *Session) error {
	if w == nil {
		return nil
	}
	record := walRecord{Operation: walOperationUpsert}
	if next != nil {
		record.Session = clone(*next)
	} else if previous != nil {
		record.Operation = walOperationDelete
		record.Session = clone(*previous)
	} else {
		return errors.New("SGW-C state transition is empty")
	}
	if err := validateWALSession(record.Session); err != nil {
		return err
	}
	var expectedPrevious []byte
	if previous != nil {
		var err error
		expectedPrevious, err = encodeWALRecord(walOperationSnapshot, *previous)
		if err != nil {
			return fmt.Errorf("encode prior SGW-C state snapshot: %w", err)
		}
		if next != nil && !validWALUpdate(*previous, *next) {
			return errors.New("SGW-C durable update is non-monotonic or changes immutable identity")
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode SGW-C state transition: %w", err)
	}
	var nextSnapshot []byte
	if next != nil {
		nextSnapshot, err = encodeWALRecord(walOperationSnapshot, *next)
		if err != nil {
			return fmt.Errorf("encode SGW-C state snapshot: %w", err)
		}
	}
	w.mu.Lock()
	written, err := w.writeTransitionLocked(record, previous, next, expectedPrevious, encoded, nextSnapshot)
	w.mu.Unlock()
	if err != nil {
		return err
	}
	if err := w.journal.Sync(written); err != nil {
		return fmt.Errorf("commit SGW-C state transition: %w", err)
	}
	return nil
}

func (w *WAL) writeTransitionLocked(record walRecord, previous, next *Session, expectedPrevious, encoded, nextSnapshot []byte) (controlstate.Written, error) {
	priorSnapshot, exists := w.snapshots[record.Session.ID]
	if previous == nil {
		if exists || next == nil || next.Revision != 1 {
			return controlstate.Written{}, errors.New("SGW-C durable create does not match journal state")
		}
	} else if !exists || !bytes.Equal(priorSnapshot, expectedPrevious) {
		return controlstate.Written{}, errors.New("SGW-C durable transition does not match journal state")
	}
	if w.journal.NeedsCompaction(w.snapshotBytes, len(encoded)) {
		if err := w.compactLocked(); err != nil {
			return controlstate.Written{}, fmt.Errorf("compact SGW-C state before transition: %w", err)
		}
	}
	written, err := w.journal.Write(encoded)
	if err != nil {
		return controlstate.Written{}, fmt.Errorf("commit SGW-C state transition: %w", err)
	}
	if prior, ok := w.snapshots[record.Session.ID]; ok {
		w.snapshotBytes -= controlstate.DataFrameBytes(len(prior))
	}
	switch {
	case next == nil:
		delete(w.snapshots, record.Session.ID)
		w.s11.remove(*previous)
	default:
		w.snapshots[next.ID] = nextSnapshot
		w.snapshotBytes += controlstate.DataFrameBytes(len(nextSnapshot))
		if previous == nil {
			w.s11.add(*next)
		}
	}
	return written, nil
}

// CommitRelocation durably records one MME relocation of an S11 context as a
// single format 2 record. previous and next hold every PDN connection on the
// context, in ascending ID order; next differs in the MME control F-TEID and
// may carry the rest of the same Modify Bearer.
func (w *WAL) CommitRelocation(previous, next []Session) error {
	if w == nil {
		return nil
	}
	written, err := w.writeRelocation(previous, next)
	if err != nil {
		return err
	}
	if err := w.journal.Sync(written); err != nil {
		return fmt.Errorf("commit SGW-C MME relocation: %w", err)
	}
	return nil
}

func (w *WAL) writeRelocation(previous, next []Session) (controlstate.Written, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(previous) == 0 || len(previous) != len(next) {
		return controlstate.Written{}, errors.New("SGW-C relocation must name every PDN connection of the S11 context once")
	}
	live := make(map[uint64]Session, len(previous))
	for index, prior := range previous {
		if prior.ID != next[index].ID {
			return controlstate.Written{}, errors.New("SGW-C relocation previous and next sessions are not aligned")
		}
		expected, err := encodeWALRecord(walOperationSnapshot, prior)
		if err != nil {
			return controlstate.Written{}, fmt.Errorf("encode prior SGW-C state snapshot: %w", err)
		}
		if stored, exists := w.snapshots[prior.ID]; !exists || !bytes.Equal(stored, expected) {
			return controlstate.Written{}, errors.New("SGW-C durable relocation does not match journal state")
		}
		live[prior.ID] = prior
	}
	record := walRelocationRecord{
		Operation: walOperationRelocate, S11TEID: next[0].S11Control.TEID, MMEControl: next[0].MMEControl,
		Sessions: make([]Session, 0, len(next)),
	}
	for _, candidate := range next {
		record.Sessions = append(record.Sessions, clone(candidate))
	}
	if err := validateRelocation(record, live, w.s11); err != nil {
		return controlstate.Written{}, err
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return controlstate.Written{}, fmt.Errorf("encode SGW-C relocation: %w", err)
	}
	nextSnapshots := make([][]byte, len(next))
	for index, candidate := range next {
		if nextSnapshots[index], err = encodeWALRecord(walOperationSnapshot, candidate); err != nil {
			return controlstate.Written{}, fmt.Errorf("encode SGW-C state snapshot: %w", err)
		}
	}
	if w.journal.NeedsCompaction(w.snapshotBytes, len(encoded)) {
		if err := w.compactLocked(); err != nil {
			return controlstate.Written{}, fmt.Errorf("compact SGW-C state before relocation: %w", err)
		}
	}
	written, err := w.journal.WriteVersion(walFormatRelocation, encoded)
	if err != nil {
		return controlstate.Written{}, fmt.Errorf("commit SGW-C MME relocation: %w", err)
	}
	for index, candidate := range next {
		w.snapshotBytes -= controlstate.DataFrameBytes(len(w.snapshots[candidate.ID]))
		w.snapshots[candidate.ID] = nextSnapshots[index]
		w.snapshotBytes += controlstate.DataFrameBytes(len(nextSnapshots[index]))
	}
	return written, nil
}

// Compact rewrites the journal as format 1 snapshots of the live sessions.
func (w *WAL) Compact() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.compactLocked()
}

func (w *WAL) compactLocked() error {
	return w.journal.Compact(w.sortedSnapshots())
}

func (w *WAL) sortedSnapshots() [][]byte {
	ids := make([]uint64, 0, len(w.snapshots))
	for id := range w.snapshots {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	records := make([][]byte, 0, len(ids))
	for _, id := range ids {
		records = append(records, w.snapshots[id])
	}
	return records
}

func encodeWALRecord(operation string, candidate Session) ([]byte, error) {
	return json.Marshal(walRecord{Operation: operation, Session: clone(candidate)})
}

// FreshStart reports whether the WAL held no earlier boot, i.e. whether this
// process starts without any session state carried over.
func (w *WAL) FreshStart() bool {
	if w == nil {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journal.FreshStart()
}

func (w *WAL) RecoveryCounter() uint8 {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journal.RecoveryCounter()
}

func (w *WAL) Stats() WALStats {
	if w == nil {
		return WALStats{}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journal.Stats()
}

// Close releases the journal. If it holds relocation records, which releases
// built before MME relocation cannot replay, Close first compacts into format 1.
// A stopped RewriteWAL also removes completed target SGW transfer markers.
func (w *WAL) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var rewriteErr error
	if w.journal.Writable() && w.journal.Stats().ExtendedRecords > 0 {
		if err := w.compactLocked(); err != nil {
			rewriteErr = fmt.Errorf("rewrite SGW-C relocation records for older releases: %w", err)
		}
	}
	return errors.Join(rewriteErr, w.journal.Close())
}

// RewriteWAL validates the journal of a stopped SGW-C as a start would and,
// if it holds relocation records, rewrites it as format 1 snapshots that every
// SGW-C release can replay. It returns the number of live sessions and of
// relocation records folded into them. A running SGW-C holds the journal lock,
// so RewriteWAL then fails with controlstate.ErrLocked and changes nothing.
func RewriteWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8, maxSessions int) (int, uint64, error) {
	return RewriteWALGuarded(path, maxBytes, identity, recoverySeed, maxSessions, nil)
}

// RewriteWALGuarded holds the primary WAL owner throughout subordinate
// journal checks and conversion. A daemon cannot originate a new command
// between a successful debt check and rewriting the PDN snapshots.
func RewriteWALGuarded(path string, maxBytes int64, identity []byte, recoverySeed uint8, maxSessions int, check func() error) (int, uint64, error) {
	// The guarded converter must not repair a torn primary before checking its sidecars.
	wal, recovered, err := openWAL(path, maxBytes, identity, recoverySeed, check != nil)
	if err != nil {
		return 0, 0, err
	}
	if check != nil {
		if err := check(); err != nil {
			return 0, 0, errors.Join(err, wal.Close())
		}
	}
	relocations := wal.Stats().ExtendedRecords
	if err := NewStoreWithPersister(maxSessions, wal).Restore(recovered); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("restore SGW-C sessions: %w", err), wal.Close())
	}
	if relocations == 0 && !wal.replayedSGWTransfer {
		return len(recovered), 0, wal.Close()
	}
	// Older strict readers cannot decode the target SGW transfer marker.
	// A completed handoff is an ordinary owned PDN on those releases. A
	// prepared one has uncertain S5 ownership, so never erase its retry fence.
	records := make([][]byte, 0, len(recovered))
	for _, current := range recovered {
		if current.Relocation == RelocationPrepared {
			return 0, 0, errors.Join(errors.New("resolve pending SGW transfer before rollback"), wal.Close())
		}
		current.Relocation = ""
		record, err := encodeWALRecord(walOperationSnapshot, current)
		if err != nil {
			return 0, 0, errors.Join(err, wal.Close())
		}
		records = append(records, record)
	}
	if err := wal.journal.CompactRecovered(records); err != nil {
		return 0, 0, errors.Join(fmt.Errorf("compact SGW-C state: %w", err), wal.Close())
	}
	return len(recovered), relocations, wal.Close()
}

func decodeWALRecord(raw []byte) (walRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record walRecord
	if err := decoder.Decode(&record); err != nil {
		return walRecord{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return walRecord{}, errors.New("multiple JSON values")
		}
		return walRecord{}, err
	}
	if err := validateWALSession(record.Session); err != nil {
		return walRecord{}, err
	}
	return record, nil
}

func validateWALSession(candidate Session) error {
	if candidate.ID == 0 || candidate.Revision == 0 || candidate.CreatedAt.IsZero() || candidate.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: durable SGW-C identity, revision, and timestamps are required", ErrInvalidSession)
	}
	if candidate.UpdatedAt.Before(candidate.CreatedAt) {
		return fmt.Errorf("%w: durable SGW-C timestamps are reversed", ErrInvalidSession)
	}
	return validate(candidate)
}

func validWALUpdate(previous, next Session) bool {
	return next.ID == previous.ID && next.Revision == previous.Revision+1 &&
		next.SubscriberKey == previous.SubscriberKey && strings.EqualFold(next.APN, previous.APN) && next.PDNType == previous.PDNType &&
		next.S11Control == previous.S11Control && next.MMEControl == previous.MMEControl &&
		next.PFCPControlSEID == previous.PFCPControlSEID && next.CreatedAt.Equal(previous.CreatedAt)
}

// validWALRelocation is validWALUpdate for one session of a relocation
// record: only the MME control F-TEID may leave the S11 context, and the S5
// control tunnel and PFCP session stay as they are.
func validWALRelocation(previous, next Session) bool {
	return next.ID == previous.ID && next.Revision == previous.Revision+1 &&
		next.SubscriberKey == previous.SubscriberKey && strings.EqualFold(next.APN, previous.APN) && next.PDNType == previous.PDNType &&
		next.S11Control == previous.S11Control && next.S5Control == previous.S5Control &&
		next.PFCPControlSEID == previous.PFCPControlSEID && next.PFCPUserSEID == previous.PFCPUserSEID &&
		next.CreatedAt.Equal(previous.CreatedAt)
}

func decodeRelocationRecord(raw []byte) (walRelocationRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record walRelocationRecord
	if err := decoder.Decode(&record); err != nil {
		return walRelocationRecord{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return walRelocationRecord{}, errors.New("multiple JSON values")
		}
		return walRelocationRecord{}, err
	}
	return record, nil
}

// validateRelocation checks a relocation record against the live sessions
// before it is written and again on replay. The record must name every
// session of its S11 context exactly once, move them all from one MME control
// F-TEID to another, and otherwise be an ordinary monotonic update.
func validateRelocation(record walRelocationRecord, live map[uint64]Session, members s11Members) error {
	if record.Operation != walOperationRelocate {
		return fmt.Errorf("unknown SGW-C relocation operation %q", record.Operation)
	}
	if record.S11TEID == 0 || record.MMEControl.TEID == 0 || !pfcp.EndpointAddress(record.MMEControl.IP) {
		return errors.New("SGW-C relocation needs an S11 TEID and a canonical MME control F-TEID")
	}
	if len(record.Sessions) == 0 || len(record.Sessions) > maxRelocationSessions {
		return fmt.Errorf("SGW-C relocation names %d sessions, want 1-%d", len(record.Sessions), maxRelocationSessions)
	}
	context := members[record.S11TEID]
	if len(context) != len(record.Sessions) {
		return fmt.Errorf("SGW-C relocation names %d of the %d PDN connections on its S11 context", len(record.Sessions), len(context))
	}
	var previousMME FTEID
	for index, next := range record.Sessions {
		if index > 0 && next.ID <= record.Sessions[index-1].ID {
			return errors.New("SGW-C relocation sessions are not in ascending ID order")
		}
		if _, member := context[next.ID]; !member {
			return fmt.Errorf("SGW-C relocation names session %d outside its S11 context", next.ID)
		}
		previous, exists := live[next.ID]
		if !exists {
			return fmt.Errorf("SGW-C relocation names unknown session %d", next.ID)
		}
		if err := validateWALSession(next); err != nil {
			return err
		}
		if next.S11Control.TEID != record.S11TEID || next.MMEControl != record.MMEControl {
			return fmt.Errorf("SGW-C relocation session %d disagrees with the record's S11 TEID or MME F-TEID", next.ID)
		}
		if !validWALRelocation(previous, next) {
			return fmt.Errorf("SGW-C relocation of session %d is non-monotonic or changes immutable identity", next.ID)
		}
		if index == 0 {
			previousMME = previous.MMEControl
		} else if previous.MMEControl != previousMME {
			return errors.New("SGW-C S11 context had more than one MME control F-TEID")
		}
	}
	if previousMME == record.MMEControl {
		return errors.New("SGW-C relocation does not change the MME control F-TEID")
	}
	return nil
}

// WithStoppedControlWAL strictly validates the primary journal and excludes a
// concurrent service start while checking its dependent rollback sidecars.
func WithStoppedControlWAL(path string, limit int64, identity []byte, check func(*controlstate.Journal, int) error) (result error) {
	w, live, err := openWAL(path, limit, identity, 0, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, w.journal.Close()) }()
	return check(w.journal, len(live))
}

// WithStoppedSessions opens a stopped SGW-C journal strictly, without
// changing it, and passes its live PDN connections to check.
func WithStoppedSessions(path string, limit int64, identity []byte, check func([]Session) error) (result error) {
	w, live, err := openWAL(path, limit, identity, 0, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, w.journal.Close()) }()
	return check(live)
}

// WithDrainedControlWAL keeps the daemon ownership fence until every
// control-plane journal and epoch is staged and published as one directory.
func WithDrainedControlWAL(path string, limit int64, identity []byte, export func(*controlstate.Journal) error) error {
	return WithStoppedControlWAL(path, limit, identity, func(j *controlstate.Journal, live int) error {
		if live != 0 {
			return errors.New("drain all PDNs and resolve all transfers before changing the control transport identity")
		}
		return export(j)
	})
}
