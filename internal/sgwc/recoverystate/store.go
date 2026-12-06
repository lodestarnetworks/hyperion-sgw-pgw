// Package recoverystate durably records GTPv2-C peer restart counters without
// changing the SGW-C subscriber-session WAL format. Keeping the journals
// separate preserves downgrade/rollback compatibility with older SGW-C builds.
package recoverystate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

const (
	journalMagic = "LSNSGPR1"
	maxPeers     = 4096
)

type record struct {
	Key     string `json:"key"`
	Counter uint8  `json:"counter"`
}

type Store struct {
	mu            sync.Mutex
	journal       *controlstate.Journal
	counters      map[string]uint8
	snapshots     map[string][]byte
	snapshotBytes int64
	migratePorts  bool
}

func Open(path string, maxBytes int64, identity []byte) (*Store, error) {
	return open(path, maxBytes, identity, false)
}

func open(path string, maxBytes int64, identity []byte, strict bool) (*Store, error) {
	legacy := make(map[string]uint8)
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: path, Magic: journalMagic, Identity: identity, MaxBytes: maxBytes,
		MaxRecordBytes: 512, ExistingOnly: strict, StrictTail: strict,
	}, func(index uint64, raw []byte) error {
		record, err := decodeRecord(raw)
		if err != nil {
			return fmt.Errorf("peer-recovery record %d: %w", index, err)
		}
		legacy[record.Key] = record.Counter
		if len(legacy) > maxPeers {
			return fmt.Errorf("peer-recovery state exceeds %d entries", maxPeers)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("open SGW-C peer-recovery state: %w", err)
	}
	closeOnError := func(cause error) (*Store, error) {
		return nil, errors.Join(cause, journal.Close())
	}
	counters := make(map[string]uint8, len(legacy))
	migratePorts := false
	for old, counter := range legacy {
		key, err := nodeKey(old)
		if err != nil {
			return closeOnError(err)
		}
		if previous, exists := counters[key]; exists && previous != counter {
			return closeOnError(fmt.Errorf("conflicting historical recovery counters for %s", key))
		}
		counters[key] = counter
		migratePorts = migratePorts || old != key
	}
	snapshots := make(map[string][]byte, len(counters))
	var snapshotBytes int64
	for key, counter := range counters {
		encoded, err := encodeRecord(key, counter)
		if err != nil {
			return closeOnError(err)
		}
		snapshots[key] = encoded
		snapshotBytes += controlstate.DataFrameBytes(len(encoded))
	}
	return &Store{journal: journal, counters: counters, snapshots: snapshots, snapshotBytes: snapshotBytes, migratePorts: migratePorts}, nil
}

func (s *Store) Start() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.migratePorts {
		// Retire obsolete port aliases before allowing another counter update.
		// The old reader can still decode each canonical :2123 record.
		if err := s.journal.CompactRecovered(s.snapshotRecords()); err != nil {
			return fmt.Errorf("migrate historical recovery ports: %w", err)
		}
		s.migratePorts = false
	}
	if err := s.journal.Start(); err != nil {
		return fmt.Errorf("start SGW-C peer-recovery state: %w", err)
	}
	return nil
}

func (s *Store) Snapshot() map[string]uint8 {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]uint8, len(s.counters))
	for key, counter := range s.counters {
		out[key] = counter
	}
	return out
}

func (s *Store) Commit(key string, counter uint8) error {
	if s == nil {
		return nil
	}
	key, err := nodeKey(key)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if current, ok := s.counters[key]; ok && current == counter {
		return nil
	}
	if _, exists := s.counters[key]; !exists && len(s.counters) >= maxPeers {
		return fmt.Errorf("peer-recovery state capacity %d reached", maxPeers)
	}
	encoded, err := encodeRecord(key, counter)
	if err != nil {
		return err
	}
	if s.journal.NeedsCompaction(s.snapshotBytes, len(encoded)) {
		if err := s.journal.Compact(s.snapshotRecords()); err != nil {
			return fmt.Errorf("compact SGW-C peer-recovery state: %w", err)
		}
	}
	if err := s.journal.Append(encoded); err != nil {
		return fmt.Errorf("commit SGW-C peer-recovery state: %w", err)
	}
	if prior, ok := s.snapshots[key]; ok {
		s.snapshotBytes -= controlstate.DataFrameBytes(len(prior))
	}
	s.counters[key] = counter
	s.snapshots[key] = encoded
	s.snapshotBytes += controlstate.DataFrameBytes(len(encoded))
	return nil
}

func (s *Store) snapshotRecords() [][]byte {
	keys := make([]string, 0, len(s.snapshots))
	for key := range s.snapshots {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	records := make([][]byte, 0, len(keys))
	for _, key := range keys {
		records = append(records, s.snapshots[key])
	}
	return records
}

func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.journal.Close()
}

func encodeRecord(key string, counter uint8) ([]byte, error) {
	if err := validateKey(key); err != nil {
		return nil, err
	}
	return json.Marshal(record{Key: key, Counter: counter})
}

func decodeRecord(raw []byte) (record, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value record
	if err := decoder.Decode(&value); err != nil {
		return record{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return record{}, errors.New("multiple JSON values")
		}
		return record{}, err
	}
	if err := validateKey(value.Key); err != nil {
		return record{}, err
	}
	return value, nil
}

func validateKey(key string) error {
	_, err := nodeKey(key)
	return err
}

func nodeKey(key string) (string, error) {
	side, rawPeer, ok := strings.Cut(key, "|")
	if !ok || side != "s11" && side != "s5" {
		return "", errors.New("peer-recovery key must identify s11 or s5")
	}
	peer, err := netip.ParseAddrPort(rawPeer)
	if err != nil || !pfcp.EndpointAddress(peer.Addr()) || peer.Port() == 0 || peer.String() != rawPeer {
		return "", errors.New("peer-recovery key must contain a canonical unicast endpoint")
	}
	return side + "|" + netip.AddrPortFrom(peer.Addr(), 2123).String(), nil
}

// ExportIPv4Peers preserves canonical IPv4 MME and PGW observations. IPv6
// nodes are retired only on the fully drained, separately stored target.
func ExportIPv4Peers(from, to string, limit int64, source, target []byte) (result error) {
	s, err := open(from, limit, source, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, s.Close()) }()
	keys := make([]string, 0, len(s.counters))
	for k := range s.counters {
		_, raw, _ := strings.Cut(k, "|")
		p, err := netip.ParseAddrPort(raw)
		if err != nil {
			return err
		}
		if p.Addr().Is4() {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	rows := make([][]byte, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, s.snapshots[k])
	}
	return s.journal.WriteRollbackJournal(to, target, rows)
}
