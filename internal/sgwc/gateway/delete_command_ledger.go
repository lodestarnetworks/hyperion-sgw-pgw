package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// Warm starts preserve the peer Recovery counter but lose the GTP-C cache.
// Remember claimed transactions across that boundary. An ambiguous S11 release
// must not time out into permission to reproduce its bearer on the SGW-U.
const commandRetention = 24 * time.Hour
const maxCommandFences = 65536

type commandKey struct {
	Peer netip.AddrPort
	Seq  uint32
}
type commandBinding struct {
	PDN          uint64
	EBI          uint8
	Access, Core uint32
}

func binding(id uint64, b session.Bearer) commandBinding {
	return commandBinding{id, b.EBI, b.SGWUAccess.TEID, b.SGWUCore.TEID}
}

type commandFence struct {
	commandKey
	Until   int64
	Pending *commandBinding `json:",omitempty"`
}
type commandLedger struct {
	mu          sync.Mutex
	journal     *controlstate.Journal
	fences      map[commandKey]commandFence
	pending     map[commandBinding]commandKey
	lastCompact time.Time
}

func openCommandLedger(path string, identity []byte, now time.Time) (*commandLedger, error) {
	return readCommandLedger(path, identity, now, false)
}

// CheckCommandRollback validates the stopped journal without writing a start
// record or repairing its tail. A missing journal means the feature was unused.
func CheckCommandRollback(path string, identity []byte) error {
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	l, err := readCommandLedger(path, identity, time.Now(), true)
	if err != nil {
		return err
	}
	var debt error
	if n := l.pendingCount(); n != 0 {
		debt = fmt.Errorf("%d unresolved dedicated bearer commands; drain the affected PDNs and restart this release before downgrade", n)
	}
	return errors.Join(debt, l.journal.Close())
}

// ExportDrainedCommandLedger retains duplicate suppression on the new control
// identity. Older G6 readers also accept canonical IPv6 receipt keys. A
// pending S11 outcome still owns its bearer even when its time window elapsed.
func ExportDrainedCommandLedger(from, to string, oldID, newID []byte) (result error) {
	l, err := readCommandLedger(from, oldID, time.Now(), true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, l.journal.Close()) }()
	if n := l.pendingCount(); n != 0 {
		return fmt.Errorf("%d unresolved dedicated bearer commands before control transport rollback", n)
	}
	return l.journal.WriteRollbackJournal(to, newID, nil)
}

func readCommandLedger(path string, identity []byte, now time.Time, stopped bool) (*commandLedger, error) {
	if path == "" || len(identity) == 0 {
		return nil, errors.New("sgwc: MME dedicated bearer deletion requires durable command state")
	}
	l := &commandLedger{fences: make(map[commandKey]commandFence), pending: make(map[commandBinding]commandKey), lastCompact: now}
	j, err := controlstate.OpenReplay(controlstate.Config{Path: path, ExistingOnly: stopped, StrictTail: stopped, Magic: "SGWCG6C1", Identity: identity, MaxBytes: 32 << 20, MaxRecordBytes: 512}, func(_ uint64, b []byte) error {
		var f commandFence
		if err := json.Unmarshal(b, &f); err != nil {
			return err
		}
		if !pfcp.EndpointAddress(f.Peer.Addr()) || f.Peer.Port() == 0 || f.Seq < 1<<23 || f.Seq > 0xffffff || f.Until <= 0 {
			return errors.New("invalid dedicated bearer command fence")
		}
		if p := f.Pending; p != nil && (p.PDN == 0 || p.EBI < 5 || p.EBI > 15 || p.Access == 0 || p.Core == 0) {
			return errors.New("invalid pending dedicated bearer")
		}
		l.install(f, now)
		if len(l.fences) > maxCommandFences {
			return controlstate.ErrCapacity
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	l.journal = j
	if stopped {
		return l, nil
	}
	if err := j.Start(); err != nil {
		_ = j.Close()
		return nil, err
	}
	return l, nil
}
func (l *commandLedger) install(f commandFence, now time.Time) {
	if prev := l.fences[f.commandKey].Pending; prev != nil {
		delete(l.pending, *prev)
	}
	if f.Pending != nil {
		l.pending[*f.Pending] = f.commandKey
	}
	if f.Until > now.Unix() || f.Pending != nil {
		l.fences[f.commandKey] = f
	} else {
		delete(l.fences, f.commandKey)
	}
}
func (l *commandLedger) seen(key commandKey, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fences[key]
	return f.Until > now.Unix() || f.Pending != nil
}
func (l *commandLedger) claim(key commandKey, now time.Time) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fences[key]
	if f.Until > now.Unix() || f.Pending != nil {
		return false, nil
	}
	if err := l.compactDue(now); err != nil {
		return false, err
	}
	if len(l.fences) >= maxCommandFences {
		return false, controlstate.ErrCapacity
	}
	err := l.write(commandFence{commandKey: key, Until: now.Add(commandRetention).Unix()}, now)
	return err == nil, err
}
func (l *commandLedger) setPending(key commandKey, p *commandBinding) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.fences[key]
	if !ok {
		return errors.New("missing dedicated bearer command claim")
	}
	if p != nil {
		if owner, held := l.pending[*p]; held && owner != key {
			return errors.New("dedicated bearer already has an unresolved command")
		}
	}
	now := time.Now()
	if err := l.compactDue(now); err != nil {
		return err
	}
	f.Pending = p
	f.Until = now.Add(commandRetention).Unix()
	return l.write(f, now)
}
func (l *commandLedger) write(f commandFence, now time.Time) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	if err := l.journal.Append(b); err != nil {
		return err
	}
	l.install(f, now)
	return nil
}
func (l *commandLedger) compactDue(now time.Time) error {
	if now.Sub(l.lastCompact) < time.Hour && l.journal.Stats().Bytes < 28<<20 {
		return nil
	}
	records := make([][]byte, 0, len(l.fences))
	for key, f := range l.fences {
		if f.Until <= now.Unix() && f.Pending == nil {
			delete(l.fences, key)
			continue
		}
		b, err := json.Marshal(f)
		if err != nil {
			return err
		}
		records = append(records, b)
	}
	if err := l.journal.Compact(records); err != nil {
		return err
	}
	l.lastCompact = now
	return nil
}
func (l *commandLedger) pendingCount() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pending)
}
func (l *commandLedger) withheld(id uint64, b session.Bearer) bool {
	if l == nil || b.Default {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, held := l.pending[binding(id, b)]
	return held
}

// Called during startup, before Serve, while the primary state owner is
// exclusively held. Fresh or relocated bearers never inherit an older fence.
func (l *commandLedger) pruneOrphaned(store *session.Store) error {
	for p, key := range l.pending {
		s, ok := store.Find(p.PDN)
		if b, found := s.Bearers[p.EBI]; ok && found && !b.Default && binding(s.ID, b) == p {
			continue
		}
		if err := l.setPending(key, nil); err != nil {
			return err
		}
	}
	return nil
}
