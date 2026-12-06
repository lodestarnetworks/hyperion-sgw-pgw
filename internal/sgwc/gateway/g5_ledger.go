package gateway

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// TS 29.274 sections 7.2.14–7.2.16: keep the originating and triggered
// transactions correlated across a warm restart, even after a transport cache
// expires. Only a terminal outcome or a retired PDN generation can age out.
const (
	g5Pending     = "pending"
	g5Triggered   = "triggered"
	g5Terminal    = "terminal"
	g5Orphaned    = "orphaned"
	g5Retention   = 24 * time.Hour
	g5MaxReceipts = 4096
	g5WireCap     = 1024
	g5MaxRecord   = 6 << 10
	g5MaxWAL      = 48 << 20
)

var (
	errG5SequenceHeld = errors.New("G5 S5 transaction is reserved")
	errG5PDNBusy      = errors.New("G5 PDN has an unresolved transaction")
	errG5Conflict     = errors.New("G5 transaction does not match its durable receipt")
)

type g5Binding struct {
	PDN               uint64
	CreatedNS         int64
	EBI               uint8
	MME, S11, S5, PGW session.FTEID
}

func g5Owner(p session.Session, ebi uint8) g5Binding {
	return g5Binding{PDN: p.ID, CreatedNS: p.CreatedAt.UnixNano(), EBI: ebi, MME: p.MMEControl, S11: p.S11Control, S5: p.S5Control, PGW: p.PGWControl}
}

type g5Receipt struct {
	StartedAt                      int64
	S11Key, S5Key                  commandKey
	Binding                        g5Binding
	CommandHash, TriggerHash       [32]byte
	UplinkBPS, DownlinkBPS         uint64
	HasPriority                    bool
	Priority                       uint8
	Phase                          string
	Grant, Result, RejectedTrigger []byte `json:",omitempty"`
	Until                          int64  `json:",omitempty"`
}

func (r g5Receipt) clone() g5Receipt {
	r.Grant, r.Result, r.RejectedTrigger = bytes.Clone(r.Grant), bytes.Clone(r.Result), bytes.Clone(r.RejectedTrigger)
	return r
}

func (r g5Receipt) active() bool { return r.Phase == g5Pending || r.Phase == g5Triggered }

func (r g5Receipt) sameClaim(s g5Receipt) bool {
	return r.Binding == s.Binding && r.S11Key == s.S11Key && r.S5Key.Peer == s.S5Key.Peer &&
		r.CommandHash == s.CommandHash && r.HasPriority == s.HasPriority && r.Priority == s.Priority && r.UplinkBPS == s.UplinkBPS && r.DownlinkBPS == s.DownlinkBPS
}

type g5Record struct {
	Kind    string
	At      int64
	Receipt g5Receipt
}

type g5Ledger struct {
	mu              sync.Mutex
	journal         *controlstate.Journal
	store           *session.Store
	records         map[commandKey]g5Receipt
	s5              map[commandKey]commandKey
	pdns            map[uint64]commandKey
	now             func() time.Time
	lastCompact     time.Time
	enabled, closed bool
}

func g5Member(path string) (bool, error) {
	if path == "" {
		return false, nil
	}
	_, err := os.Lstat(path)
	if err == nil {
		if _, err := os.Lstat(path + ".lock"); err != nil {
			return false, fmt.Errorf("G5 ownership lock unavailable: %w", err)
		}
		return true, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, lerr := os.Lstat(path + ".lock"); !errors.Is(lerr, os.ErrNotExist) {
		return false, errors.New("G5 journal missing beside its ownership lock")
	}
	return false, nil
}

func openG5Ledger(path string, identity []byte, enabled bool, store *session.Store) (*g5Ledger, error) {
	exists, err := g5Member(path)
	if err != nil || !enabled && !exists {
		return nil, err
	}
	if enabled && store == nil {
		return nil, errors.New("G5 needs the restored SGW-C session store")
	}
	l, err := readG5Ledger(path, identity, enabled, !enabled)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*g5Ledger, error) { return nil, errors.Join(err, l.journal.Close()) }
	if !enabled {
		if n := len(l.pdns); n != 0 {
			return fail(g5Debt(n))
		}
		return l, nil
	}
	l.store = store
	if err := l.journal.Start(); err != nil {
		return fail(err)
	}
	if err := l.pruneOrphaned(store); err != nil {
		return fail(err)
	}
	return l, nil
}

func g5Identity(identity []byte) []byte {
	return controlstate.RoleIdentity(identity, "sgwc-subscribed-apn-ambr-g5-v1")
}

func readG5Ledger(path string, identity []byte, enabled, stopped bool) (*g5Ledger, error) {
	if path == "" || len(identity) == 0 {
		return nil, errors.New("G5 requires durable identity-bound SGW-C state")
	}
	l := &g5Ledger{records: make(map[commandKey]g5Receipt), s5: make(map[commandKey]commandKey), pdns: make(map[uint64]commandKey), enabled: enabled, now: time.Now, lastCompact: time.Now()}
	pastSnapshots := false
	j, err := controlstate.OpenReplay(controlstate.Config{Path: path, Identity: g5Identity(identity), Magic: "SGWCG5C1", MaxBytes: g5MaxWAL, MaxRecordBytes: g5MaxRecord, ExistingOnly: stopped, StrictTail: stopped}, func(_ uint64, raw []byte) error {
		var rec g5Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			return errors.New("invalid G5 journal record")
		}
		canonical, err := json.Marshal(rec)
		if err != nil || !bytes.Equal(canonical, raw) {
			return errors.New("noncanonical G5 journal record")
		}
		if rec.Kind == "snapshot" && pastSnapshots {
			return errors.New("unexpected G5 snapshot after a transition")
		}
		pastSnapshots = pastSnapshots || rec.Kind != "snapshot"
		if err := l.validate(rec); err != nil {
			return err
		}
		l.install(rec.Receipt)
		return nil
	})
	if err != nil {
		return nil, err
	}
	l.journal = j
	l.expire(l.now().Unix())
	return l, nil
}

func g5Debt(n int) error {
	return fmt.Errorf("%d unresolved subscribed APN-AMBR commands; drain their PDNs and reconcile the feature before disable or downgrade", n)
}

// CheckG5Rollback holds a strict read-only replay lock and never truncates
// a failed write or treats an ambiguous transaction as a negative answer.
func CheckG5Rollback(path string, identity []byte) error {
	exists, err := g5Member(path)
	if err != nil || !exists {
		return err
	}
	l, err := readG5Ledger(path, identity, false, true)
	if err != nil {
		return err
	}
	return l.close()
}

func ExportDrainedG5Ledger(from, to string, oldID, newID []byte) (result error) {
	l, err := readG5Ledger(from, oldID, false, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, l.journal.Close()) }()
	if len(newID) == 0 {
		return errors.New("missing G5 rollback target identity")
	}
	if n := len(l.pdns); n != 0 {
		return g5Debt(n)
	}
	rows, err := l.snapshot(l.now().Unix())
	if err != nil {
		return err
	}
	return l.journal.WriteRollbackJournal(to, g5Identity(newID), rows)
}

func (l *g5Ledger) close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return nil
	}
	l.closed = true
	var debt error
	if n := len(l.pdns); n != 0 {
		debt = g5Debt(n)
	}
	return errors.Join(debt, l.journal.Close())
}

func (l *g5Ledger) pendingCount() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pdns)
}

func (l *g5Ledger) pendingPDN(id uint64) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, held := l.pdns[id]
	return held
}

func (l *g5Ledger) active() []g5Receipt {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]g5Receipt, 0, len(l.pdns))
	for _, key := range l.pdns {
		out = append(out, l.records[key].clone())
	}
	slices.SortFunc(out, func(a, b g5Receipt) int { return cmp.Compare(a.Binding.PDN, b.Binding.PDN) })
	return out
}

func (l *g5Ledger) byS11(k commandKey) (g5Receipt, bool) {
	if l == nil {
		return g5Receipt{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lookup(k)
}
func (l *g5Ledger) byS5(k commandKey) (g5Receipt, bool) {
	if l == nil {
		return g5Receipt{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lookup(l.s5[k])
}
func (l *g5Ledger) lookup(k commandKey) (g5Receipt, bool) {
	r, ok := l.records[k]
	if !ok || !r.active() && r.Until <= l.now().Unix() {
		return g5Receipt{}, false
	}
	return r.clone(), true
}

func (l *g5Ledger) claim(r g5Receipt) (g5Receipt, bool, error) {
	if l == nil {
		return g5Receipt{}, false, errors.New("G5 disabled")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || !l.enabled {
		return g5Receipt{}, false, errors.New("G5 owner unavailable")
	}
	if prior, ok := l.lookup(r.S11Key); ok {
		if !prior.sameClaim(r) {
			return g5Receipt{}, false, errG5Conflict
		}
		return prior, false, nil
	}
	p, ok := l.store.Find(r.Binding.PDN)
	b := p.Bearers[r.Binding.EBI]
	if !ok || !b.Default || g5Owner(p, r.Binding.EBI) != r.Binding {
		return g5Receipt{}, false, errG5Conflict
	}
	r.Phase = g5Pending
	r.StartedAt = l.now().Unix()
	if err := l.write("claim", r); err != nil {
		return g5Receipt{}, false, err
	}
	return r.clone(), true, nil
}

func (l *g5Ledger) trigger(k commandKey, hash [32]byte, grant []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.lookup(k)
	if !ok {
		return errG5Conflict
	}
	if r.Phase == g5Triggered && r.TriggerHash == hash && bytes.Equal(r.Grant, grant) {
		return nil
	}
	if r.Phase != g5Pending || len(grant) > g5WireCap {
		return errG5Conflict
	}
	r.Phase, r.TriggerHash, r.Grant = g5Triggered, hash, bytes.Clone(grant)
	return l.write("trigger", r)
}
func (l *g5Ledger) finish(k commandKey, result []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.lookup(k)
	if !ok {
		return errG5Conflict
	}
	if r.Phase == g5Terminal && bytes.Equal(r.Result, result) {
		return nil
	}
	if !r.active() || len(result) > g5WireCap {
		return errG5Conflict
	}
	r.Phase, r.Result = g5Terminal, bytes.Clone(result)
	return l.write("finish", r)
}

// A received S5 97 can be unsuitable for the command without any S11 grant
// having been exposed. Commit both negative replies together before either
// is emitted, so a crash cannot change the result on the other hop.
func (l *g5Ledger) rejectTrigger(k commandKey, hash [32]byte, wire65, wire98 []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	r, ok := l.lookup(k)
	if !ok || len(wire65) > g5WireCap || len(wire98) > g5WireCap {
		return errG5Conflict
	}
	if r.Phase == g5Terminal && r.TriggerHash == hash && bytes.Equal(r.Result, wire65) && bytes.Equal(r.RejectedTrigger, wire98) && len(r.RejectedTrigger) != 0 {
		return nil
	}
	if r.Phase != g5Pending {
		return errG5Conflict
	}
	r.Phase, r.TriggerHash, r.Result, r.RejectedTrigger = g5Terminal, hash, bytes.Clone(wire65), bytes.Clone(wire98)
	return l.write("reject-trigger", r)
}

// Called only while the main session owner is held. A still-live PDN that
// moved to a different MME retains its original debt. Its successor must
// never receive an older grant or inherit the previous MME's S11 sequence.
func (l *g5Ledger) pruneOrphaned(store *session.Store) error {
	if l == nil {
		return nil
	}
	for _, r := range l.active() {
		s, ok := store.Find(r.Binding.PDN)
		if ok && s.CreatedAt.UnixNano() == r.Binding.CreatedNS {
			continue
		}
		l.mu.Lock()
		current, exists := l.records[r.S11Key]
		var err error
		if exists && current.active() && current.Binding == r.Binding && current.CommandHash == r.CommandHash {
			current.Phase = g5Orphaned
			err = l.write("orphan", current)
		}
		l.mu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *g5Ledger) install(r g5Receipt) {
	if old, exists := l.records[r.S11Key]; exists && old.active() {
		delete(l.pdns, old.Binding.PDN)
	}
	l.records[r.S11Key] = r
	l.s5[r.S5Key] = r.S11Key
	if r.active() {
		l.pdns[r.Binding.PDN] = r.S11Key
	}
}

func (l *g5Ledger) forget(r g5Receipt) {
	delete(l.records, r.S11Key)
	delete(l.s5, r.S5Key)
}
func (l *g5Ledger) expire(at int64) {
	for _, r := range l.records {
		if !r.active() && r.Until <= at {
			l.forget(r)
		}
	}
}
func (l *g5Ledger) snapshot(at int64) ([][]byte, error) {
	l.expire(at)
	rows := make([][]byte, 0, len(l.records))
	for _, r := range l.records {
		written := at
		if !r.active() {
			written = max(at, r.Until-int64(g5Retention/time.Second))
		}
		b, err := json.Marshal(g5Record{"snapshot", written, r})
		if err != nil {
			return nil, err
		}
		rows = append(rows, b)
	}
	slices.SortFunc(rows, bytes.Compare)
	return rows, nil
}
func (l *g5Ledger) write(kind string, r g5Receipt) error {
	if !l.enabled || l.closed {
		return errors.New("G5 owner unavailable")
	}
	now := l.now()
	if !r.active() {
		r.Until = now.Add(g5Retention).Unix()
	}
	rec := g5Record{kind, now.Unix(), r}
	if err := l.validate(rec); err != nil {
		return err
	}
	if now.Sub(l.lastCompact) >= time.Hour || l.journal.Stats().Bytes >= g5MaxWAL-(1<<20) {
		rows, err := l.snapshot(rec.At)
		if err != nil {
			return err
		}
		if err = l.journal.Compact(rows); err != nil {
			return err
		}
		l.lastCompact = now
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err = l.journal.Append(b); err != nil {
		return err
	}
	l.install(r)
	return nil
}

func (l *g5Ledger) validate(rec g5Record) error {
	r := rec.Receipt
	if rec.At <= 0 || r.StartedAt <= 0 || !g5ValidKey(r.S11Key, r.Binding.MME.IP) || !g5ValidKey(r.S5Key, r.S5Key.Peer.Addr()) || !pfcp.SameEndpointFamily(r.S5Key.Peer.Addr(), r.Binding.PGW.IP) ||
		r.Binding.PDN == 0 || r.Binding.CreatedNS <= 0 || r.Binding.EBI < 5 || r.Binding.EBI > 15 || r.CommandHash == ([32]byte{}) ||
		r.Priority > 15 || !r.HasPriority && r.Priority != 0 || !g5Rate(r.UplinkBPS) || !g5Rate(r.DownlinkBPS) {
		return errors.New("invalid G5 command identity or requested APN-AMBR")
	}
	for _, ep := range []session.FTEID{r.Binding.MME, r.Binding.S11, r.Binding.S5, r.Binding.PGW} {
		if ep.TEID == 0 || !pfcp.EndpointAddress(ep.IP) {
			return errors.New("invalid G5 control owner")
		}
	}
	if !pfcp.SameEndpointFamily(r.Binding.MME.IP, r.Binding.S11.IP) || !pfcp.SameEndpointFamily(r.Binding.PGW.IP, r.Binding.S5.IP) {
		return errors.New("invalid G5 control hop family")
	}
	if r.active() && r.Until != 0 || !r.active() && (r.Until <= rec.At || r.Until > rec.At+int64(g5Retention/time.Second)) {
		return errors.New("invalid G5 receipt lifetime")
	}
	if err := r.validateWire(); err != nil {
		return err
	}
	if rec.Kind == "claim" || rec.Kind == "snapshot" {
		for _, key := range []commandKey{r.S11Key, l.s5[r.S5Key]} {
			if old, ok := l.records[key]; ok && !old.active() && old.Until <= rec.At {
				l.forget(old)
			}
		}
		if _, ok := l.records[r.S11Key]; ok {
			return errG5Conflict
		}
		if _, ok := l.s5[r.S5Key]; ok {
			return errG5SequenceHeld
		}
		if _, ok := l.pdns[r.Binding.PDN]; ok && r.active() {
			return errG5PDNBusy
		}
		if len(l.records) >= g5MaxReceipts {
			l.expire(rec.At)
			if len(l.records) >= g5MaxReceipts {
				return controlstate.ErrCapacity
			}
		}
		if rec.Kind == "claim" && r.Phase != g5Pending {
			return errG5Conflict
		}
		return nil
	}
	prev, exists := l.records[r.S11Key]
	if !exists || !r.sameClaim(prev) || r.S5Key != prev.S5Key || r.StartedAt != prev.StartedAt {
		return errG5Conflict
	}
	switch rec.Kind {
	case "trigger":
		if prev.Phase == g5Pending && r.Phase == g5Triggered {
			return nil
		}
	case "reject-trigger":
		if prev.Phase == g5Pending && r.Phase == g5Terminal && len(r.RejectedTrigger) != 0 {
			return nil
		}
	case "finish", "orphan":
		if prev.active() && len(r.RejectedTrigger) == 0 && r.TriggerHash == prev.TriggerHash && bytes.Equal(r.Grant, prev.Grant) &&
			(rec.Kind == "finish" && r.Phase == g5Terminal || rec.Kind == "orphan" && r.Phase == g5Orphaned) {
			return nil
		}
	}
	return errG5Conflict
}
func g5ValidKey(k commandKey, want netip.Addr) bool {
	return k.Peer.Addr() == want && pfcp.EndpointAddress(want) && k.Peer.Port() != 0 && k.Seq >= 1<<23 && k.Seq <= 0xffffff
}
func g5Rate(bps uint64) bool { return bps > 0 && bps%1000 == 0 && bps/1000 <= 1<<32-1 }
