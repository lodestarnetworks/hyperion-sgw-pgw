// Package charging allocates the per-IP-CAN-bearer EPC Charging Identifier (TS 32.251 5.1.3).
package charging

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

const (
	blockSize      = 256
	ledgerMaxBytes = 1 << 20
)

var ErrExhausted = errors.New("PGW charging identifier space exhausted")

type Allocator struct {
	mu     sync.Mutex
	wal    *controlstate.Journal
	next   uint64
	high   uint32
	legacy map[uint32]struct{}
}

func config(path string, identity []byte, existing bool) controlstate.Config {
	return controlstate.Config{Path: path, Magic: "LSNCHID1", Identity: identity, ExistingOnly: existing, MaxBytes: ledgerMaxBytes, MaxRecordBytes: 64}
}

func mark(high uint32) []byte { return binary.BigEndian.AppendUint32(nil, high) }

// Provision creates the initial marker once. Ordinary startup never substitutes
// a fresh ledger for a missing checkpoint.
func Provision(path string, identity []byte) (err error) {
	if _, e := os.Lstat(path); e == nil {
		return errors.New("charging ledger already exists")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	j, records, err := controlstate.Open(config(path, identity, false))
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, j.Close()) }()
	if !j.FreshStart() || len(records) != 0 {
		return errors.New("charging ledger already initialized")
	}
	if err = j.Start(); err != nil {
		return err
	}
	return j.Append(mark(0))
}

func Open(path string, identity []byte, recovered []session.Session) (*Allocator, error) {
	a := &Allocator{legacy: make(map[uint32]struct{})}
	j, err := readReserved(path, identity, a, false)

	if err != nil {
		return nil, err
	}
	fail := func(e error) (*Allocator, error) { return nil, errors.Join(e, j.Close()) }
	if j.Stats().DataRecords == 0 {
		return fail(errors.New("charging ledger has no provisioned high-water mark"))
	}
	// Legacy TEID-derived values may lie anywhere in the 32-bit range.
	// Keep them excluded for this ownership epoch even if the bearer drains.
	seen := make(map[uint32]bool)
	validate := func(explicit, id uint32) error {
		if id == 0 || seen[id] || explicit > a.high {
			return errors.New("recovered charging identifiers are zero, duplicate or outside the reserved range")
		}
		seen[id] = true
		if explicit == 0 {
			a.legacy[id] = struct{}{}
		}
		return nil
	}
	for _, s := range recovered {
		if err := validate(s.ChargingID, s.EffectiveChargingID()); err != nil {
			return fail(err)
		}
		for _, b := range s.DedicatedBearers {
			if err := validate(b.ChargingID, b.EffectiveChargingID()); err != nil {
				return fail(err)
			}
		}
	}
	if j.Stats().Bytes >= ledgerMaxBytes/2 {
		if err := j.CompactRecovered([][]byte{mark(a.high)}); err != nil {
			return fail(err)
		}
	}
	if err := j.Start(); err != nil {
		return fail(err)
	}
	a.wal = j
	a.next = uint64(a.high) + 1
	return a, nil
}

func (a *Allocator) Allocate() (uint32, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.wal.Writable() {
		return 0, errors.New("charging ledger is unavailable")
	}
	for a.next <= math.MaxUint32 {
		if a.next > uint64(a.high) {
			// Only publish the first ID of a new block after its upper bound is durable.
			high := uint32(min(uint64(a.high)+blockSize, uint64(math.MaxUint32)))
			if a.wal.NeedsCompaction(controlstate.DataFrameBytes(4), 4) {
				if err := a.wal.Compact([][]byte{mark(a.high)}); err != nil {
					return 0, err
				}
			}
			if err := a.wal.Append(mark(high)); err != nil {
				return 0, fmt.Errorf("reserve charging identifiers: %w", err)
			}
			a.high = high
		}
		id := uint32(a.next)
		a.next++
		if _, exists := a.legacy[id]; !exists {
			return id, nil
		}
	}
	return 0, ErrExhausted
}

func (a *Allocator) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.wal.Close()
}

func readReserved(path string, identity []byte, a *Allocator, strict bool) (*controlstate.Journal, error) {
	cfg := config(path, identity, true)
	cfg.StrictTail = strict
	return controlstate.OpenReplay(cfg, func(index uint64, raw []byte) error {
		if len(raw) != 4 {
			return errors.New("malformed charging high-water record")
		}
		v := binary.BigEndian.Uint32(raw)
		if index > 0 && v <= a.high {
			return errors.New("charging high-water did not advance")
		}
		a.high = v
		return nil
	})
}

// ExportReserved keeps every validated high-water allocation under the same
// owner. Advancing or provisioning the allocator would consume a new epoch.
func ExportReserved(from, to string, source, target []byte) (result error) {
	j, err := readReserved(from, source, &Allocator{}, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, j.Close()) }()
	if j.Stats().DataRecords == 0 {
		return errors.New("charging ledger has no high-water mark")
	}
	return j.WriteRollbackJournal(to, target, nil)
}
