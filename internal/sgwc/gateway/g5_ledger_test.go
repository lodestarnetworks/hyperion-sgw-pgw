package gateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func g5Fixture(t *testing.T) (string, []byte, *session.Store, g5Receipt) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	st := session.NewStore()
	createDeleteTestSession(t, st, netip.MustParseAddr("127.86.0.8"), "test", 0)
	p := st.Snapshot()[0]
	r := g5Receipt{S11Key: commandKey{netip.AddrPortFrom(p.MMEControl.IP, 41600), 0x800123}, S5Key: commandKey{netip.AddrPortFrom(p.PGWControl.IP, 2123), 0x912345}, Binding: g5Owner(p, 5), CommandHash: sha256.Sum256([]byte("synthetic command")), UplinkBPS: 32000000, DownlinkBPS: 64000000, Priority: 5, HasPriority: true}
	return filepath.Join(dir, "sgw.g5"), []byte("synthetic protected owner"), st, r
}

func g5TestMessage(t *testing.T, r g5Receipt, typ uint8) gtpv2.Message {
	t.Helper()
	e, _ := gtpv2.NewEBIIE(r.Binding.EBI, 0)
	head := gtpv2.Header{Version: gtpv2.Version, HasTEID: true, TEID: r.Binding.MME.TEID, SequenceNumber: r.S11Key.Seq, MessageType: typ}
	switch typ {
	case 65:
		return gtpv2.Message{Header: head, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseSystemFailure, 0)}}
	case 97:
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, e)
		a, _ := gtpv2.NewAMBRIE(0, r.UplinkBPS, r.DownlinkBPS)
		return gtpv2.Message{Header: head, IEs: []gtpv2.IE{a, group}}
	case 98:
		head.TEID, head.SequenceNumber = r.Binding.PGW.TEID, r.S5Key.Seq
		c := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, e, c)
		return gtpv2.Message{Header: head, IEs: []gtpv2.IE{c, group}}
	}
	t.Fatalf("unknown test message %d", typ)
	return gtpv2.Message{}
}

func g5Bytes(t *testing.T, m gtpv2.Message) []byte {
	t.Helper()
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func g5MustOpen(t *testing.T, path string, identity []byte, store *session.Store) *g5Ledger {
	t.Helper()
	l, err := openG5Ledger(path, identity, true, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.close() })
	return l
}

func TestG5PersistedTwoHopReceiptAndDowngrade(t *testing.T) {
	path, owner, st, r := g5Fixture(t)
	l := g5MustOpen(t, path, owner, st)
	var winners atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			got, fresh, err := l.claim(r)
			if err != nil || got.Binding != r.Binding {
				t.Errorf("claim error %v", err)
			}
			if fresh {
				winners.Add(1)
			}
		})
	}
	wg.Wait()
	if winners.Load() != 1 || !l.pendingPDN(r.Binding.PDN) {
		t.Fatal("G5 failed exclusive admission")
	}
	rep := r
	rep.S5Key.Seq++
	if current, fresh, err := l.claim(rep); err != nil || fresh || current.S5Key != r.S5Key {
		t.Fatal("duplicate changed S5 reservation")
	}
	conflict := r
	conflict.CommandHash = sha256.Sum256([]byte("other command"))
	if _, _, err := l.claim(conflict); !errors.Is(err, errG5Conflict) {
		t.Fatal("same sequence changed original command")
	}
	conflict = r
	conflict.S11Key.Seq++
	conflict.S5Key.Seq++
	if _, _, err := l.claim(conflict); !errors.Is(err, errG5PDNBusy) {
		t.Fatalf("second command passed PDN fence: %v", err)
	}
	if err := l.close(); err == nil {
		t.Fatal("clean shutdown hid pending receipt")
	}
	if err := CheckG5Rollback(path, owner); err == nil {
		t.Fatal("rollback admitted pending receipt")
	}
	if err := ExportDrainedG5Ledger(path, path+".out", owner, []byte("new")); err == nil {
		t.Fatal("converter published pending receipt")
	}
	if _, err := os.Lstat(path + ".out"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published output on failed conversion")
	}
	if _, err := openG5Ledger(path, owner, false, st); err == nil {
		t.Fatal("feature disabled with pending transaction")
	}
	l = g5MustOpen(t, path, owner, st)
	if got, ok := l.byS5(r.S5Key); !ok || got.S11Key != r.S11Key || got.Phase != g5Pending || got.Priority != 5 || got.StartedAt <= 0 {
		t.Fatal("warm restart lost original binding")
	}
	future := time.Now().Add(48 * time.Hour)
	l.now = func() time.Time { return future }
	if !l.pendingPDN(r.Binding.PDN) {
		t.Fatal("pending command expired")
	}
	grant := g5Bytes(t, g5TestMessage(t, r, 97))
	fingerprint := sha256.Sum256(grant)
	if err := l.trigger(r.S11Key, fingerprint, grant); err != nil {
		t.Fatal(err)
	}
	if err := l.trigger(r.S11Key, fingerprint, grant); err != nil {
		t.Fatal(err)
	}
	if err := l.finish(r.S11Key, g5Bytes(t, g5TestMessage(t, r, 65))); err == nil {
		t.Fatal("S11 failure after the triggered request")
	}
	if err := l.close(); err == nil {
		t.Fatal("triggered shutdown hid work")
	}
	l = g5MustOpen(t, path, owner, st)
	if got, ok := l.byS11(r.S11Key); !ok || got.Phase != g5Triggered || !bytes.Equal(got.Grant, grant) {
		t.Fatal("lost exact grant on restart")
	} else {
		got.Grant[0] ^= 1
	}
	if got, _ := l.byS11(r.S11Key); !bytes.Equal(got.Grant, grant) {
		t.Fatal("lookup changed durable wire")
	}
	result := g5Bytes(t, g5TestMessage(t, r, 98))
	if err := l.finish(r.S11Key, result); err != nil {
		t.Fatal(err)
	}
	if err := l.finish(r.S11Key, result); err != nil {
		t.Fatal(err)
	}
	if l.pendingPDN(r.Binding.PDN) || len(l.active()) != 0 {
		t.Fatal("completed command retained active PDN fence")
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckG5Rollback(path, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := openG5Ledger(path, []byte("wrong identity"), false, st); err == nil {
		t.Fatal("unbound owner opened ledger")
	}
	converted := filepath.Join(filepath.Dir(path), "rollback.g5")
	newOwner := []byte("drained replacement control owner")
	if err := ExportDrainedG5Ledger(path, converted, owner, newOwner); err != nil {
		t.Fatal(err)
	}
	if err := CheckG5Rollback(converted, owner); err == nil {
		t.Fatal("original identity opened export")
	}
	disabled, err := openG5Ledger(converted, newOwner, false, st)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := disabled.byS5(r.S5Key); !ok || !bytes.Equal(got.Result, result) {
		t.Fatal("export lost completed response")
	}
	if _, _, err := disabled.claim(conflict); err == nil {
		t.Fatal("disabled receipt admitted new work")
	}
	if err := disabled.close(); err != nil {
		t.Fatal(err)
	}
	l = g5MustOpen(t, path, owner, st)
	other := r
	other.S11Key.Seq++
	if _, _, err := l.claim(other); !errors.Is(err, errG5SequenceHeld) {
		t.Fatalf("terminal failed to reserve S5 sequence: %v", err)
	}
	l.now = func() time.Time { return time.Now().Add(g5Retention + time.Second) }
	if _, ok := l.byS5(r.S5Key); ok {
		t.Fatal("terminal reservation did not expire")
	}
	if _, fresh, err := l.claim(other); err != nil || !fresh {
		t.Fatalf("expired S5 reservation %v", err)
	}
}

func TestG5OrphanOnlyOnPDNGenerationRetirement(t *testing.T) {
	path, owner, st, r := g5Fixture(t)
	l := g5MustOpen(t, path, owner, st)
	if _, _, err := l.claim(r); err != nil {
		t.Fatal(err)
	}
	// A still-live PDN changing MME ownership must retain the debt. A new
	// generation recycling even all four TEIDs must never inherit it.
	previous := st.Snapshot()[0]
	moved := previous
	moved.MMEControl.IP = netip.MustParseAddr("127.86.0.9")
	restored := session.NewStore()
	if err := restored.Restore([]session.Session{moved}); err != nil {
		t.Fatal(err)
	}
	if err := l.pruneOrphaned(restored); err != nil || !l.pendingPDN(previous.ID) {
		t.Fatal("MME change prematurely retired active debt", err)
	}
	newer := previous
	newer.CreatedAt = previous.CreatedAt.Add(time.Second)
	newer.UpdatedAt = newer.CreatedAt
	replacement := session.NewStore()
	if err := replacement.Restore([]session.Session{newer}); err != nil {
		t.Fatal(err)
	}
	if err := l.pruneOrphaned(replacement); err != nil || l.pendingPDN(previous.ID) {
		t.Fatal("replaced PDN retained active debt", err)
	}
	got, ok := l.byS5(r.S5Key)
	if !ok || got.Phase != g5Orphaned || len(got.Result) != 0 {
		t.Fatal("orphan lost suppression or manufactured an answer")
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	l = g5MustOpen(t, path, owner, replacement)
	if _, fresh, err := l.claim(r); err != nil || fresh {
		t.Fatal("orphaned original was reissued")
	}
	reused := r
	reused.Binding = g5Owner(newer, r.Binding.EBI)
	if _, _, err := l.claim(reused); !errors.Is(err, errG5Conflict) {
		t.Fatal("new PDN inherited previous origin")
	}
	reused.S11Key.Seq++
	reused.S5Key.Seq++
	if _, fresh, err := l.claim(reused); err != nil || !fresh {
		t.Fatal("new generation could not originate a fresh command", err)
	}
}

func TestG5StoredWireChecksAndReplay(t *testing.T) {
	path, owner, st, r := g5Fixture(t)
	l := g5MustOpen(t, path, owner, st)
	if _, _, err := l.claim(r); err != nil {
		t.Fatal(err)
	}
	grant := g5TestMessage(t, r, 97)
	h := sha256.Sum256([]byte("pgw trigger"))
	bad := grant.Clone()
	bad.Header.TEID = r.Binding.S11.TEID
	if err := l.trigger(r.S11Key, h, g5Bytes(t, bad)); err == nil {
		t.Fatal("wrong outgoing grant owner")
	}
	bad = grant.Clone()
	bad.Header.SequenceNumber = r.S5Key.Seq
	if err := l.trigger(r.S11Key, h, g5Bytes(t, bad)); err == nil {
		t.Fatal("wrong grant transaction")
	}
	bad = grant.Clone()
	bad.IEs = append(bad.IEs, gtpv2.IE{Type: gtpv2.IEPrivateExtension, Value: []byte("opaque")})
	if err := l.trigger(r.S11Key, h, g5Bytes(t, bad)); err == nil {
		t.Fatal("stored nonscoped IE")
	}
	if err := l.trigger(r.S11Key, h, make([]byte, g5WireCap+1)); err == nil {
		t.Fatal("admitted oversized wire")
	}
	if err := l.trigger(r.S11Key, h, g5Bytes(t, grant)); err != nil {
		t.Fatal(err)
	}
	reply := g5TestMessage(t, r, 98)
	reply.IEs = reply.IEs[:1]
	if err := l.finish(r.S11Key, g5Bytes(t, reply)); err == nil {
		t.Fatal("accepted a success without default bearer confirmation")
	}
	// Even checksum-valid frames must go through the same typed admission
	// on recovery. The test writes a synthetic invalid transition directly.
	saved, _ := l.byS11(r.S11Key)
	saved.Phase = g5Terminal
	saved.Result = g5Bytes(t, reply)
	now := time.Now()
	saved.Until = now.Add(g5Retention).Unix()
	raw, err := json.Marshal(g5Record{"finish", now.Unix(), saved})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.journal.Append(raw); err != nil {
		t.Fatal(err)
	}
	_ = l.close()
	if _, err := openG5Ledger(path, owner, true, st); err == nil {
		t.Fatal("replayed an invalid stored result")
	}
	if err := CheckG5Rollback(path, owner); err == nil {
		t.Fatal("export accepted invalid stored result")
	}
}

func TestG5FailureBeforeTriggerAndMissingSidecar(t *testing.T) {
	path, owner, st, r := g5Fixture(t)
	if got, err := openG5Ledger(path, owner, false, st); err != nil || got != nil {
		t.Fatalf("unused opt-out %v", err)
	}
	l := g5MustOpen(t, path, owner, st)
	if _, _, err := l.claim(r); err != nil {
		t.Fatal(err)
	}
	if err := l.finish(r.S11Key, g5Bytes(t, g5TestMessage(t, r, 98))); err == nil {
		t.Fatal("S5 terminal bypassed grant")
	}
	if err := l.finish(r.S11Key, g5Bytes(t, g5TestMessage(t, r, 65))); err != nil {
		t.Fatal(err)
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := openG5Ledger(path, owner, false, st); err == nil {
		t.Fatal("disabled admission ignored missing journal beside lock")
	}
	if err := CheckG5Rollback(path, owner); err == nil {
		t.Fatal("rollback ignored missing journal")
	}
}

func TestG5CapacityCannotEvictAmbiguousTransactions(t *testing.T) {
	_, _, _, r := g5Fixture(t)
	l := &g5Ledger{records: make(map[commandKey]g5Receipt), s5: make(map[commandKey]commandKey), pdns: make(map[uint64]commandKey)}
	r.Phase = g5Pending
	r.StartedAt = time.Now().Unix()
	for i := range g5MaxReceipts {
		c := r
		c.S11Key.Seq += uint32(i)
		c.S5Key.Seq += uint32(i)
		c.Binding.PDN += uint64(i)
		l.install(c)
	}
	r.S11Key.Seq += g5MaxReceipts
	r.S5Key.Seq += g5MaxReceipts
	r.Binding.PDN += g5MaxReceipts
	if err := l.validate(g5Record{"claim", time.Now().Add(90 * 24 * time.Hour).Unix(), r}); !errors.Is(err, controlstate.ErrCapacity) {
		t.Fatalf("capacity admitted unresolved eviction: %v", err)
	}
}

func TestG5CompactionRetainsOriginalPendingAndTerminalKeys(t *testing.T) {
	path, owner, st, first := g5Fixture(t)
	createDeleteTestSession(t, st, first.Binding.MME.IP, "second", 1)
	b := st.Snapshot()[1]
	second := first
	second.Binding = g5Owner(b, 6)
	second.S11Key.Seq++
	second.S5Key.Seq++
	l := g5MustOpen(t, path, owner, st)
	one, fresh, err := l.claim(first)
	if err != nil || !fresh || one.StartedAt <= 0 {
		t.Fatalf("claim %v", err)
	}
	failure := g5Bytes(t, g5TestMessage(t, first, 65))
	if err := l.finish(first.S11Key, failure); err != nil {
		t.Fatal(err)
	}
	l.lastCompact = time.Now().Add(-2 * time.Hour)
	if _, _, err := l.claim(second); err != nil {
		t.Fatal(err)
	}
	if l.journal.Stats().Compactions != 1 {
		t.Fatal("fixture did not compact")
	}
	if err := l.close(); err == nil {
		t.Fatal("open command disappeared on close")
	}
	l = g5MustOpen(t, path, owner, st)
	if old, ok := l.byS11(first.S11Key); !ok || old.StartedAt != one.StartedAt || !bytes.Equal(old.Result, failure) {
		t.Fatal("compaction lost completed reply")
	}
	if !l.pendingPDN(b.ID) || !l.active()[0].sameClaim(second) {
		t.Fatal("compaction lost active PDN owner")
	}
	borrowed := second
	borrowed.S11Key.Seq++
	borrowed.S5Key = first.S5Key
	if _, _, err := l.claim(borrowed); !errors.Is(err, errG5SequenceHeld) {
		t.Fatal("compacted terminal key was re-admitted", err)
	}
	// Correlated data cannot be acknowledged when the durable owner fails.
	if err := l.journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.finish(second.S11Key, g5Bytes(t, g5TestMessage(t, second, 65))); err == nil {
		t.Fatal("terminal result acknowledged without WAL")
	}
	if got, _ := l.byS11(second.S11Key); got.Phase != g5Pending || !l.pendingPDN(b.ID) {
		t.Fatal("WAL failure released an outstanding command")
	}
}

func TestG5InvalidTriggerCommitsBothRepliesOrNeither(t *testing.T) {
	path, owner, st, r := g5Fixture(t)
	l := g5MustOpen(t, path, owner, st)
	if _, _, err := l.claim(r); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("first unusable grant"))
	wire65 := g5Bytes(t, g5TestMessage(t, r, 65))
	response := g5TestMessage(t, r, 98)
	if err := l.rejectTrigger(r.S11Key, hash, wire65, g5Bytes(t, response)); err == nil {
		t.Fatal("successful 98 in a negative pair")
	}
	response.IEs = []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestRejected, 0)}
	wire98 := g5Bytes(t, response)
	other := response.Clone()
	other.Header.SequenceNumber = r.S11Key.Seq
	if err := l.rejectTrigger(r.S11Key, hash, wire65, g5Bytes(t, other)); err == nil {
		t.Fatal("wrong S5 transaction in a negative pair")
	}
	if got, _ := l.byS11(r.S11Key); got.Phase != g5Pending || len(got.Result) != 0 || len(got.RejectedTrigger) != 0 {
		t.Fatal("incomplete failure published")
	}
	if err := l.rejectTrigger(r.S11Key, hash, wire65, wire98); err != nil {
		t.Fatal(err)
	}
	if err := l.close(); err != nil {
		t.Fatal(err)
	}
	l = g5MustOpen(t, path, owner, st)
	if err := l.rejectTrigger(r.S11Key, hash, wire65, wire98); err != nil {
		t.Fatal("exact duplicate failed", err)
	}
	changed := sha256.Sum256([]byte("second unusable grant"))
	if err := l.rejectTrigger(r.S11Key, changed, wire65, wire98); !errors.Is(err, errG5Conflict) {
		t.Fatal("changed trigger reused recorded failure", err)
	}
	got, ok := l.byS5(r.S5Key)
	if !ok || got.Phase != g5Terminal || got.TriggerHash != hash || !bytes.Equal(got.RejectedTrigger, wire98) || len(got.Grant) != 0 {
		t.Fatal("retained S5 failure no longer corresponds to original trigger")
	}
	got.RejectedTrigger[0] ^= 1
	got, ok = l.byS11(r.S11Key)
	if !ok || !bytes.Equal(got.Result, wire65) || !bytes.Equal(got.RejectedTrigger, wire98) || l.pendingPDN(r.Binding.PDN) {
		t.Fatal("missing, aliased, or nonterminal failure")
	}
}
