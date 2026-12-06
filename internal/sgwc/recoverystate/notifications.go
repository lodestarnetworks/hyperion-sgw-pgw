package recoverystate

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Notification records only node addresses and the Recovery counter of each
// negotiated MME incarnation. A live entry fences new PDNs at this PGW.
type Recipient struct {
	Sequence uint32 `json:"sequence"`
	Recovery uint8  `json:"recovery"`
	PDNs     uint64 `json:"pdns"`
}

type Notification struct {
	PGW     netip.Addr               `json:"pgw"`
	Counter uint8                    `json:"counter"`
	Active  bool                     `json:"active"`
	MMEs    map[netip.Addr]Recipient `json:"mmes,omitempty"`
}

func (n Notification) validate() error {
	if !pfcp.EndpointAddress(n.PGW) || len(n.MMEs) > maxPeers || !n.Active && len(n.MMEs) > 0 {
		return errors.New("invalid PGW restart entry")
	}
	for mme, recipient := range n.MMEs {
		if recipient.Sequence == 0 || recipient.Sequence > 0x7fffff || recipient.PDNs == 0 || !pfcp.EndpointAddress(mme) {
			return errors.New("invalid restart notification MME")
		}
	}
	return nil
}
func (n Notification) Clone() Notification { n.MMEs = maps.Clone(n.MMEs); return n }

type Notifications struct {
	mu      sync.Mutex
	journal *controlstate.Journal
	active  map[netip.Addr]Notification
}

func OpenNotifications(path string, maxBytes int64, identity []byte) (*Notifications, error) {
	return openNotifications(path, maxBytes, identity, false)
}

func openNotifications(path string, maxBytes int64, identity []byte, strict bool) (*Notifications, error) {
	s := &Notifications{active: make(map[netip.Addr]Notification)}
	j, err := controlstate.OpenReplay(controlstate.Config{ExistingOnly: strict, StrictTail: strict, Path: path, Magic: "LSNSPRN1", Identity: identity, MaxBytes: maxBytes, MaxRecordBytes: 512 << 10}, func(_ uint64, b []byte) error {
		var n Notification
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		if err := n.validate(); err != nil {
			return err
		}
		if n.Active {
			s.active[n.PGW] = n
		} else {
			delete(s.active, n.PGW)
		}
		if len(s.active) > maxPeers {
			return errors.New("too many pending PGW restart entries")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.journal = j
	return s, nil
}
func (s *Notifications) Start() error {
	if s == nil {
		return nil
	}
	return s.journal.Start()
}
func (s *Notifications) Close() error { return s.journal.Close() }
func (s *Notifications) Snapshot() []Notification {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Notification
	for _, n := range s.active {
		out = append(out, n.Clone())
	}
	return out
}

func (s *Notifications) Commit(n Notification) error {
	if err := n.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, found := s.active[n.PGW]
	if !n.Active && !found || n.Active && found && prev.Counter == n.Counter && maps.Equal(prev.MMEs, n.MMEs) {
		return nil
	}
	if !found && n.Active && len(s.active) >= maxPeers {
		return errors.New("too many pending PGW restart entries")
	}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	// Restart transitions are infrequent. Derive the exact snapshot size from
	// pending owners, so completed historic episodes do not consume capacity.
	var records [][]byte
	var size int64
	for _, ip := range slices.SortedFunc(maps.Keys(s.active), netip.Addr.Compare) {
		raw, err := json.Marshal(s.active[ip])
		if err != nil {
			return err
		}
		records = append(records, raw)
		size += controlstate.DataFrameBytes(len(raw))
	}
	if s.journal.NeedsCompaction(size, len(b)) {
		if err := s.journal.Compact(records); err != nil {
			return fmt.Errorf("compact restart intents: %w", err)
		}
	}
	if err := s.journal.Append(b); err != nil {
		return err
	}
	if n.Active {
		s.active[n.PGW] = n.Clone()
	} else {
		delete(s.active, n.PGW)
	}
	return nil
}

// CheckNotificationRollback opens only an existing journal in strict mode.
// A stopped reader never repairs a short tail or writes a boot record.
func CheckNotificationRollback(path string, maxBytes int64, identity []byte) error {
	s, err := openNotifications(path, maxBytes, identity, true)
	if err != nil {
		return err
	}
	var debt error
	if n := len(s.active); n != 0 {
		debt = fmt.Errorf("%d PGW restart(s) still pending", n)
	}
	return errors.Join(debt, s.Close())
}

func ExportDrainedNotifications(from, to string, limit int64, source, target []byte) (result error) {
	s, err := openNotifications(from, limit, source, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, s.Close()) }()
	if len(s.active) != 0 {
		return errors.New("complete all PGW restart notifications before rollback")
	}
	return s.journal.WriteRollbackJournal(to, target, [][]byte{})
}
