// Package peerstate journals an observed S5 restart before individual PDNs
// can be marked in the separate PGW-C session WAL.
package peerstate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type Epoch struct {
	Counter uint8
	Marking bool
}
type record struct {
	Peer  netip.Addr
	Epoch Epoch
}
type Store struct {
	mu    sync.Mutex
	j     *controlstate.Journal
	peers map[netip.Addr]Epoch
	bytes int64
}

func Open(path string, maxBytes int64, identity []byte) (*Store, error) {
	return open(path, maxBytes, identity, false)
}
func open(path string, maxBytes int64, identity []byte, strict bool) (*Store, error) {
	s := &Store{peers: map[netip.Addr]Epoch{}}
	j, err := controlstate.OpenReplay(controlstate.Config{ExistingOnly: strict, StrictTail: strict, Path: path, Magic: "LSNPGR01", Identity: identity, MaxBytes: maxBytes, MaxRecordBytes: 256}, func(_ uint64, b []byte) error {
		var r record
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		canonical, _ := json.Marshal(r)
		if !bytes.Equal(b, canonical) {
			return errors.New("invalid S5 peer recovery record")
		}
		if previous, exists := s.peers[r.Peer]; exists && !validNext(previous, r.Epoch) {
			return errors.New("invalid S5 recovery transition")
		}
		if !pfcp.EndpointAddress(r.Peer) {
			return errors.New("invalid S5 recovery peer")
		}
		if _, exists := s.peers[r.Peer]; !exists && len(s.peers) >= 4096 {
			return errors.New("S5 peer limit exceeded")
		}
		s.peers[r.Peer] = r.Epoch
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.j = j
	for p, e := range s.peers {
		b, _ := json.Marshal(record{p, e})
		s.bytes += controlstate.DataFrameBytes(len(b))
	}
	return s, nil
}
func (s *Store) Start() error { return s.j.Start() }
func (s *Store) Close() error { return s.j.Close() }
func (s *Store) Snapshot() map[netip.Addr]Epoch {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[netip.Addr]Epoch, len(s.peers))
	for p, e := range s.peers {
		out[p] = e
	}
	return out
}
func (s *Store) Commit(p netip.Addr, e Epoch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prior, exists := s.peers[p]
	if exists && prior == e {
		return nil
	}
	if exists && !validNext(prior, e) {
		return errors.New("invalid S5 recovery transition")
	}
	if !pfcp.EndpointAddress(p) || !exists && len(s.peers) >= 4096 {
		return fmt.Errorf("invalid or excess S5 peer %s", p)
	}
	b, _ := json.Marshal(record{p, e})
	if s.j.NeedsCompaction(s.bytes, len(b)) {
		keys := make([]netip.Addr, 0, len(s.peers))
		for peer := range s.peers {
			keys = append(keys, peer)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i].Less(keys[j]) })
		var snapshot [][]byte
		for _, k := range keys {
			v, _ := json.Marshal(record{k, s.peers[k]})
			snapshot = append(snapshot, v)
		}
		if err := s.j.Compact(snapshot); err != nil {
			return err
		}
	}
	if err := s.j.Append(b); err != nil {
		return err
	}
	if exists {
		old, _ := json.Marshal(record{p, prior})
		s.bytes -= controlstate.DataFrameBytes(len(old))
	}
	s.peers[p] = e
	s.bytes += controlstate.DataFrameBytes(len(b))
	return nil
}

// CheckDrained uses the same exclusive owner lock as the daemon and never repairs or changes the journal.
func CheckDrained(path string, maxBytes int64, identity []byte) (result error) {
	s, err := open(path, maxBytes, identity, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, s.Close()) }()
	for p, e := range s.Snapshot() {
		if e.Marking {
			return fmt.Errorf("S5 peer %s has an unfinished restart mark", p)
		}
	}
	return nil
}
func Identity(owner []byte) []byte {
	return append(append([]byte(nil), owner...), []byte("\x00pgwc-s5-peer-recovery-v1")...)
}

func validNext(prior, next Epoch) bool {
	if prior.Marking {
		return !next.Marking && next.Counter == prior.Counter
	}
	return next.Marking && next.Counter != prior.Counter
}

func ExportIPv4Peers(from, to string, limit int64, source, target []byte) (result error) {
	s, err := open(from, limit, source, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, s.Close()) }()
	peers := make([]netip.Addr, 0, len(s.peers))
	for p, e := range s.peers {
		if e.Marking {
			return errors.New("complete all S5 restart marking before rollback")
		}
		if p.Is4() {
			peers = append(peers, p)
		}
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Less(peers[j]) })
	rows := make([][]byte, 0, len(peers))
	for _, p := range peers {
		r, err := json.Marshal(record{p, s.peers[p]})
		if err != nil {
			return err
		}
		rows = append(rows, r)
	}
	return s.j.WriteRollbackJournal(to, target, rows)
}
