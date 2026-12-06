package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

const (
	pgwcWALMagic         = "LSNPGWC1"
	walOperationUpsert   = "upsert"
	walOperationDelete   = "delete"
	walOperationSnapshot = "snapshot"
	DefaultWALMaxBytes   = controlstate.DefaultMaxBytes
)

type WALStats = controlstate.Stats

type WAL struct {
	mu            sync.Mutex
	journal       *controlstate.Journal
	snapshots     map[uint64][]byte
	snapshotBytes int64
}

type walRecord struct {
	Operation string  `json:"operation"`
	Session   Session `json:"session"`
}

func OpenWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8) (*WAL, []Session, error) {
	return openWAL(path, maxBytes, identity, recoverySeed, false)
}

// CheckWALIdentity compares the PGW-C journal at path with identity from its
// header alone, beside a running owner (controlstate.CheckIdentity).
func CheckWALIdentity(path string, identity []byte) (bool, error) {
	return controlstate.CheckIdentity(path, pgwcWALMagic, identity)
}

func openWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8, existingOnly bool) (*WAL, []Session, error) {
	return openObservedWAL(path, maxBytes, identity, recoverySeed, existingOnly, nil)
}

func openObservedWAL(path string, maxBytes int64, identity []byte, recoverySeed uint8, existingOnly bool, observe func(walRecord)) (*WAL, []Session, error) {
	byID := make(map[uint64]Session)
	snapshotPhase := true
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: path, Magic: pgwcWALMagic, Identity: identity, ExistingOnly: existingOnly, StrictTail: existingOnly,
		MaxBytes: maxBytes, MaxRecordBytes: controlstate.DefaultMaxRecord, RecoverySeed: recoverySeed,
	}, func(index uint64, raw []byte) error {
		record, err := decodeWALRecord(raw)
		if err != nil {
			return fmt.Errorf("%w: PGW-C record %d: %v", controlstate.ErrCorrupt, index, err)
		}
		current, exists := byID[record.Session.ID]
		switch record.Operation {
		case walOperationSnapshot:
			if !snapshotPhase || exists {
				return fmt.Errorf("%w: PGW-C snapshot record is misplaced or duplicated at %d", controlstate.ErrCorrupt, index)
			}
			byID[record.Session.ID] = record.Session
		case walOperationUpsert:
			snapshotPhase = false
			if !exists && record.Session.Revision != 1 {
				return fmt.Errorf("%w: PGW-C initial revision %d in record %d", controlstate.ErrCorrupt, record.Session.Revision, index)
			}
			if exists && !validWALUpdate(current, record.Session) {
				return fmt.Errorf("%w: PGW-C non-monotonic or identity-changing update in record %d", controlstate.ErrCorrupt, index)
			}
			byID[record.Session.ID] = record.Session
		case walOperationDelete:
			snapshotPhase = false
			if !exists || !reflect.DeepEqual(current, record.Session) {
				return fmt.Errorf("%w: PGW-C delete does not match live session in record %d", controlstate.ErrCorrupt, index)
			}
			delete(byID, record.Session.ID)
		default:
			return fmt.Errorf("%w: unknown PGW-C operation %q", controlstate.ErrCorrupt, record.Operation)
		}
		if observe != nil {
			observe(record)
		}
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("open PGW-C state: %w", err)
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
		return closeOnError(fmt.Errorf("%w: recovered PGW-C index validation: %v", controlstate.ErrCorrupt, err))
	}
	snapshots := make(map[uint64][]byte, len(recovered))
	var snapshotBytes int64
	for _, candidate := range recovered {
		encoded, err := encodeWALRecord(walOperationSnapshot, candidate)
		if err != nil {
			return closeOnError(fmt.Errorf("encode recovered PGW-C snapshot: %w", err))
		}
		snapshots[candidate.ID] = encoded
		snapshotBytes += controlstate.DataFrameBytes(len(encoded))
	}
	return &WAL{journal: journal, snapshots: snapshots, snapshotBytes: snapshotBytes}, recovered, nil
}

func validateRecoveredIndexes(recovered []Session) error {
	owners := make(map[string]struct{}, len(recovered))
	gxOwners := make(map[string]struct{})
	controls := make(map[uint32]struct{}, len(recovered))
	addresses := make(map[netip.Addr]struct{}, len(recovered))
	pfcp := make(map[uint64]struct{}, len(recovered))
	for _, candidate := range recovered {
		if candidate.GxSessionID != "" {
			if _, exists := gxOwners[candidate.GxSessionID]; exists {
				return ErrDuplicate
			}
			gxOwners[candidate.GxSessionID] = struct{}{}
		}
		owner := ownerKey(candidate.SubscriberKey, candidate.APN)
		if _, exists := owners[owner]; exists {
			return ErrDuplicate
		}
		owners[owner] = struct{}{}
		if _, exists := controls[candidate.PGWControl.TEID]; exists {
			return ErrDuplicate
		}
		controls[candidate.PGWControl.TEID] = struct{}{}
		for _, key := range candidate.addressKeys() {
			if _, exists := addresses[key]; exists {
				return ErrDuplicate
			}
			addresses[key] = struct{}{}
		}
		if _, exists := pfcp[candidate.PFCPControlSEID]; exists {
			return ErrDuplicate
		}
		pfcp[candidate.PFCPControlSEID] = struct{}{}
	}
	return nil
}

// Start commits a new PGW-C ownership epoch after the caller has validated and
// restored every recovered session, UE lease, and dependent allocator.
func (w *WAL) Start() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.journal.Start(); err != nil {
		return fmt.Errorf("start PGW-C state: %w", err)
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
		record.Session = *next
	} else if previous != nil {
		record.Operation = walOperationDelete
		record.Session = *previous
	} else {
		return errors.New("PGW-C state transition is empty")
	}
	if err := validateWALSession(record.Session); err != nil {
		return err
	}
	var expectedPrevious []byte
	if previous != nil {
		var err error
		expectedPrevious, err = encodeWALRecord(walOperationSnapshot, *previous)
		if err != nil {
			return fmt.Errorf("encode prior PGW-C state snapshot: %w", err)
		}
		if next != nil && !validWALUpdate(*previous, *next) {
			return errors.New("PGW-C durable update is non-monotonic or changes immutable identity")
		}
	}
	encoded, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode PGW-C state transition: %w", err)
	}
	var nextSnapshot []byte
	if next != nil {
		nextSnapshot, err = encodeWALRecord(walOperationSnapshot, *next)
		if err != nil {
			return fmt.Errorf("encode PGW-C state snapshot: %w", err)
		}
	}
	w.mu.Lock()
	priorSnapshot, exists := w.snapshots[record.Session.ID]
	if previous == nil {
		if exists || next == nil || next.Revision != 1 {
			w.mu.Unlock()
			return errors.New("PGW-C durable create does not match journal state")
		}
	} else if !exists || !bytes.Equal(priorSnapshot, expectedPrevious) {
		w.mu.Unlock()
		return errors.New("PGW-C durable transition does not match journal state")
	}
	if w.journal.NeedsCompaction(w.snapshotBytes, len(encoded)) {
		if err := w.compactLocked(); err != nil {
			w.mu.Unlock()
			return fmt.Errorf("compact PGW-C state before transition: %w", err)
		}
	}
	written, err := w.journal.Write(encoded)
	if err != nil {
		w.mu.Unlock()
		return fmt.Errorf("commit PGW-C state transition: %w", err)
	}
	if prior, ok := w.snapshots[record.Session.ID]; ok {
		w.snapshotBytes -= controlstate.DataFrameBytes(len(prior))
	}
	if next == nil {
		delete(w.snapshots, record.Session.ID)
	} else {
		w.snapshots[next.ID] = nextSnapshot
		w.snapshotBytes += controlstate.DataFrameBytes(len(nextSnapshot))
	}
	w.mu.Unlock()
	if err := w.journal.Sync(written); err != nil {
		return fmt.Errorf("commit PGW-C state transition: %w", err)
	}
	return nil
}

func (w *WAL) compactLocked() error {
	ids := make([]uint64, 0, len(w.snapshots))
	for id := range w.snapshots {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	records := make([][]byte, 0, len(ids))
	for _, id := range ids {
		records = append(records, w.snapshots[id])
	}
	return w.journal.Compact(records)
}

func encodeWALRecord(operation string, candidate Session) ([]byte, error) {
	return json.Marshal(walRecord{Operation: operation, Session: candidate})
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

func (w *WAL) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journal.Close()
}

func decodeWALRecord(raw []byte) (walRecord, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var record walRecord
	if err := decoder.Decode(&record); err != nil {
		return walRecord{}, err
	}
	canonicalize(&record.Session)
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
		return fmt.Errorf("%w: durable PGW-C identity, revision, and timestamps are required", ErrInvalidSession)
	}
	if candidate.UpdatedAt.Before(candidate.CreatedAt) {
		return fmt.Errorf("%w: durable PGW-C timestamps are reversed", ErrInvalidSession)
	}
	canonicalize(&candidate)
	return validate(candidate)
}

// validWALUpdate also admits a handover record, which changes the access and
// may change the default EBI (see Store.Handover). Older releases reject such
// a record, which is why rollback needs WritePreNon3GPPWAL.
func validWALUpdate(previous, next Session) bool {
	return next.ID == previous.ID && next.Revision == previous.Revision+1 &&
		next.SubscriberKey == previous.SubscriberKey && next.GxSessionID == previous.GxSessionID && strings.EqualFold(next.APN, previous.APN) &&
		next.UEIPv4 == previous.UEIPv4 && next.UEIPv6Prefix == previous.UEIPv6Prefix && next.PGWControl == previous.PGWControl &&
		next.PGWUser == previous.PGWUser && next.PFCPControlSEID == previous.PFCPControlSEID &&
		next.DefaultRule.Owner == previous.DefaultRule.Owner && aaaSessionKept(previous, next, true) &&
		(next.EBI == previous.EBI || next.Access != previous.Access) && next.CreatedAt.Equal(previous.CreatedAt) && chargingIDsUnchanged(previous, next)
}

// WithRestartWithdrawalsDrained holds the existing PGW-C WAL exclusively
// through the paired sidecar check. Strict replay refuses an incomplete tail.
func WithRestartWithdrawalsDrained(path string, maxBytes int64, identity []byte, seed uint8, check func() error) (result error) {
	w, pdns, err := openWAL(path, maxBytes, identity, seed, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, w.Close()) }()
	for _, s := range pdns {
		if s.State == StateDeleting {
			return errors.New("restart withdrawals remain in PGW-C WAL")
		}
	}
	return check()
}

// WithDrainedControlWAL keeps the daemon ownership fence until every
// control-plane journal and epoch is staged and published as one directory.
func WithDrainedControlWAL(path string, limit int64, identity []byte, export func(*controlstate.Journal) error) (result error) {
	w, live, err := openWAL(path, limit, identity, 0, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, w.journal.Close()) }()
	if len(live) != 0 {
		return errors.New("drain all PDNs and resolve all transfers before changing the control transport identity")
	}
	return export(w.journal)
}
