package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/controlstate"
)

var (
	relocationOldMME = FTEID{TEID: 0xaabbccdd, IP: netip.MustParseAddr("10.0.0.1")}
	relocationNewMME = FTEID{TEID: 0x0900, IP: netip.MustParseAddr("10.0.0.9")}
)

const relocationS11TEID uint32 = 4000

// relocationContext creates two PDN connections of one UE (internet on EBI 5,
// ims on EBI 6) on one S11 context, and a PDN of another UE elsewhere.
func relocationContext(t *testing.T, store *Store) (internet, ims, other Session) {
	t.Helper()
	internetCandidate := validSession(relocationS11TEID)
	imsCandidate := validSession(relocationS11TEID)
	imsCandidate.APN = "ims"
	imsCandidate.S5Control.TEID++
	imsCandidate.PFCPControlSEID++
	imsCandidate.PFCPUserSEID++
	imsCandidate.Bearers = map[uint8]Bearer{6: {EBI: 6, QCI: 5, Default: true, State: BearerPending}}
	otherCandidate := validSession(relocationS11TEID + 100)
	otherCandidate.SubscriberKey = "subscriber-hash-b"
	var err error
	if internet, err = store.Create(internetCandidate); err != nil {
		t.Fatal(err)
	}
	if ims, err = store.Create(imsCandidate); err != nil {
		t.Fatal(err)
	}
	if other, err = store.Create(otherCandidate); err != nil {
		t.Fatal(err)
	}
	return internet, ims, other
}

var relocationENodeB = FTEID{TEID: 0x2000_0005, IP: netip.MustParseAddr("10.0.0.20")}

// s1uPath is the S1-U tunnel a handover with MME change gives EBI 5.
func s1uPath() map[uint8]FTEID { return map[uint8]FTEID{5: relocationENodeB} }

// A Modify Bearer from a new MME moves the whole S11 context in one step and
// may carry the S1-U switch of the same handover in that step.
func TestRelocateMMEMovesEveryPDNAtomically(t *testing.T) {
	store := NewStore()
	internet, ims, other := relocationContext(t, store)
	if err := store.RelocateMME(store.FindAllByS11TEID(relocationS11TEID), relocationNewMME, s1uPath()); err != nil {
		t.Fatal(err)
	}
	for _, current := range store.FindAllByS11TEID(relocationS11TEID) {
		if current.MMEControl != relocationNewMME || current.Revision != 2 || current.S11Control != internet.S11Control {
			t.Fatalf("%s after relocation: MME %+v revision %d S11 %+v", current.APN, current.MMEControl, current.Revision, current.S11Control)
		}
	}
	if got, _ := store.Find(internet.ID); got.Bearers[5].State != BearerActive || got.Bearers[5].ENBUser != relocationENodeB || got.State != StateActive {
		t.Fatalf("S1-U switch was not applied with the relocation: %+v", got)
	}
	if got, _ := store.Find(other.ID); got.MMEControl != relocationOldMME || got.Revision != 1 {
		t.Fatalf("another UE's S11 context moved: %+v", got)
	}
	// The moved context behaves like any other: ordinary updates keep the new
	// MME, and an additional PDN must come from the new MME.
	if _, err := store.Update(ims.ID, 2, func(candidate *Session) error {
		candidate.State = StateIdle
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	extra := validSession(relocationS11TEID)
	extra.APN = "mms"
	extra.S5Control.TEID += 2
	extra.PFCPControlSEID += 2
	extra.PFCPUserSEID += 2
	extra.Bearers = map[uint8]Bearer{7: {EBI: 7, QCI: 9, Default: true, State: BearerPending}}
	if _, err := store.Create(extra); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("additional PDN from the old MME error = %v, want ErrDuplicate", err)
	}
	extra.MMEControl = relocationNewMME
	if _, err := store.Create(extra); err != nil {
		t.Fatalf("additional PDN from the new MME: %v", err)
	}
}

func TestRelocateMMERefusesPartialOrStaleRequests(t *testing.T) {
	both := func(i, m, _ Session) []Session { return []Session{i, m} }
	for _, tc := range []struct {
		name     string
		expected func(internet, ims, other Session) []Session
		mme      FTEID
		paths    map[uint8]FTEID
		want     error
	}{
		{name: "unknown S11 context", expected: func(i, _, _ Session) []Session { i.S11Control.TEID = 77; return []Session{i} }, mme: relocationNewMME, want: ErrConflict},
		{name: "a PDN is missing", expected: func(i, _, _ Session) []Session { return []Session{i} }, mme: relocationNewMME, want: ErrConflict},
		{name: "a PDN of another context is named", expected: func(i, _, o Session) []Session { return []Session{i, o} }, mme: relocationNewMME, want: ErrConflict},
		{name: "stale revision", expected: func(i, m, _ Session) []Session { m.Revision = 7; return []Session{i, m} }, mme: relocationNewMME, want: ErrConflict},
		{name: "MME unchanged", expected: both, mme: relocationOldMME, want: ErrInvalidSession},
		{name: "zero MME TEID", expected: both, mme: FTEID{IP: relocationNewMME.IP}, want: ErrInvalidSession},
		{name: "IPv6 MME", expected: both, mme: FTEID{TEID: 9, IP: netip.MustParseAddr("2001:db8::9")}, want: ErrInvalidSession},
		{name: "S1-U path for a bearer outside the context", expected: both, mme: relocationNewMME, paths: map[uint8]FTEID{9: relocationENodeB}, want: ErrNotFound},
		{name: "invalid S1-U path", expected: both, mme: relocationNewMME, paths: map[uint8]FTEID{5: {IP: relocationENodeB.IP}}, want: ErrInvalidSession},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore()
			internet, ims, other := relocationContext(t, store)
			if err := store.RelocateMME(tc.expected(internet, ims, other), tc.mme, tc.paths); !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
			for _, current := range store.Snapshot() {
				if current.MMEControl != relocationOldMME || current.Revision != 1 {
					t.Fatalf("refused relocation changed %s: %+v revision %d", current.APN, current.MMEControl, current.Revision)
				}
			}
			if _, err := store.Update(ims.ID, 1, func(*Session) error { return nil }); err != nil {
				t.Fatalf("store unusable after a refused relocation: %v", err)
			}
		})
	}
}

type failingRelocationPersister struct{}

func (failingRelocationPersister) Commit(_, _ *Session) error { return nil }
func (failingRelocationPersister) CommitRelocation(_, _ []Session) error {
	return errors.New("disk full")
}

func TestRelocateMMEPoisonsOnDurableFailure(t *testing.T) {
	store := NewStoreWithPersister(10, failingRelocationPersister{})
	_, ims, _ := relocationContext(t, store)
	if err := store.RelocateMME(store.FindAllByS11TEID(relocationS11TEID), relocationNewMME, nil); !errors.Is(err, ErrPersistence) {
		t.Fatalf("failed durable relocation error = %v, want ErrPersistence", err)
	}
	for _, current := range store.Snapshot() {
		if current.MMEControl != relocationOldMME {
			t.Fatalf("failed durable relocation moved %s", current.APN)
		}
	}
	if _, err := store.Update(ims.ID, 1, func(*Session) error { return nil }); !errors.Is(err, ErrPoisoned) {
		t.Fatalf("store after a failed durable relocation error = %v, want ErrPoisoned", err)
	}
}

const relocationWALBytes = 1 << 20

var relocationIdentity = []byte("sgwc=relocation-test;s11=10.0.0.2")

// relocatedWAL leaves a journal at path whose last records are an MME
// relocation of the S11 context and one ordinary update after it. The journal
// is released without the clean-stop rewrite, as after SIGKILL.
func relocatedWAL(t *testing.T, path string) (internet, ims, other Session) {
	t.Helper()
	log, _, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	store := NewStoreWithPersister(10, log)
	internet, ims, other = relocationContext(t, store)
	if err := store.RelocateMME(store.FindAllByS11TEID(relocationS11TEID), relocationNewMME, s1uPath()); err != nil {
		t.Fatal(err)
	}
	internet, _ = store.Find(internet.ID)
	ims, _ = store.Find(ims.ID)
	if ims, err = store.Update(ims.ID, ims.Revision, func(candidate *Session) error {
		candidate.State = StateIdle
		return nil
	}); err != nil {
		t.Fatalf("update after relocation: %v", err)
	}
	if stats := log.Stats(); stats.ExtendedRecords != 1 {
		t.Fatalf("journal stats after relocation = %+v, want one format 2 record", stats)
	}
	if err := log.journal.Close(); err != nil {
		t.Fatal(err)
	}
	return internet, ims, other
}

func TestSGWCWALReplaysRelocationAfterRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc.wal")
	internet, ims, other := relocatedWAL(t, path)
	reopened, recovered, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	if stats := reopened.Stats(); stats.ExtendedRecords != 1 {
		t.Fatalf("replayed journal stats = %+v, want one format 2 record", stats)
	}
	want := map[uint64]Session{internet.ID: internet, ims.ID: ims, other.ID: other}
	if len(recovered) != len(want) {
		t.Fatalf("recovered %d sessions, want %d", len(recovered), len(want))
	}
	for _, got := range recovered {
		if !reflect.DeepEqual(got, want[got.ID]) {
			t.Fatalf("recovered session %d = %+v, want %+v", got.ID, got, want[got.ID])
		}
	}
	if err := reopened.Start(); err != nil {
		t.Fatal(err)
	}
	restored := NewStoreWithPersister(10, reopened)
	if err := restored.Restore(recovered); err != nil {
		t.Fatal(err)
	}
	// The recovered context can move again, and back.
	if err := restored.RelocateMME(restored.FindAllByS11TEID(relocationS11TEID), relocationOldMME, nil); err != nil {
		t.Fatalf("relocation after restart: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	final, recovered, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	defer final.Close()
	if stats := final.Stats(); stats.ExtendedRecords != 0 {
		t.Fatalf("clean stop left format 2 records: %+v", stats)
	}
	for _, got := range recovered {
		if got.MMEControl != relocationOldMME {
			t.Fatalf("session %d after moving back has MME %+v", got.ID, got.MMEControl)
		}
	}
}

// replayWithFormat1Reader replays a journal with the rules of the deployed
// batch-2 SGW-C (source-spec-fixes, internal/sgwc/session OpenWAL): format 1
// framing only, and upserts that keep the MME control F-TEID. The journal is
// released without committing a start, as batch 2 does when replay fails.
func replayWithFormat1Reader(path string) ([]Session, error) {
	byID := make(map[uint64]Session)
	snapshotPhase := true
	journal, err := controlstate.OpenReplay(controlstate.Config{
		Path: path, Magic: sgwcWALMagic, Identity: relocationIdentity,
		MaxBytes: relocationWALBytes, MaxRecordBytes: controlstate.DefaultMaxRecord, RecoverySeed: 3,
	}, func(index uint64, raw []byte) error {
		record, err := decodeWALRecord(raw)
		if err != nil {
			return err
		}
		current, exists := byID[record.Session.ID]
		switch record.Operation {
		case walOperationSnapshot:
			if !snapshotPhase || exists {
				return errors.New("misplaced snapshot")
			}
		case walOperationUpsert:
			snapshotPhase = false
			if !exists && record.Session.Revision != 1 || exists && !validWALUpdate(current, record.Session) {
				return errors.New("non-monotonic or identity-changing update")
			}
		case walOperationDelete:
			snapshotPhase = false
			if !exists || !reflect.DeepEqual(current, record.Session) {
				return errors.New("delete does not match")
			}
			delete(byID, record.Session.ID)
			return nil
		default:
			return errors.New("unknown operation")
		}
		byID[record.Session.ID] = record.Session
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer journal.Close()
	recovered := make([]Session, 0, len(byID))
	for _, candidate := range byID {
		recovered = append(recovered, candidate)
	}
	sort.Slice(recovered, func(i, j int) bool { return recovered[i].ID < recovered[j].ID })
	return recovered, validateRecoveredIndexes(recovered)
}

// The rollback contract. A release without format 2 support refuses a
// journal that holds a relocation record before changing a byte, and accepts
// it once a clean stop has rewritten it.
func TestSGWCWALOlderReleasesRefuseRelocationUntilCleanStop(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc.wal")
	internet, ims, other := relocatedWAL(t, path)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = replayWithFormat1Reader(path)
	if !errors.Is(err, controlstate.ErrCorrupt) || !strings.Contains(err.Error(), "unsupported record version") {
		t.Fatalf("format 1 reader error = %v, want an unsupported record version", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the refusing reader changed the journal (err=%v)", err)
	}

	log, recovered, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	if err := NewStoreWithPersister(10, log).Restore(recovered); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	older, err := replayWithFormat1Reader(path)
	if err != nil {
		t.Fatalf("format 1 reader after a clean stop: %v", err)
	}
	want := map[uint64]Session{internet.ID: internet, ims.ID: ims, other.ID: other}
	for _, got := range older {
		if !reflect.DeepEqual(got, want[got.ID]) {
			t.Fatalf("format 1 reader session %d = %+v, want %+v", got.ID, got, want[got.ID])
		}
	}
	if len(older) != len(want) {
		t.Fatalf("format 1 reader recovered %d sessions, want %d", len(older), len(want))
	}
}

// Close rewrites the journal only when it holds relocation records.
func TestSGWCWALCloseWithoutRelocationsKeepsJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc.wal")
	log, _, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Start(); err != nil {
		t.Fatal(err)
	}
	relocationContext(t, NewStoreWithPersister(10, log))
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("Close rewrote a journal without relocation records (err=%v)", err)
	}
}

func TestRewriteWALFoldsRelocationsForOlderReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sgwc.wal")
	internet, _, _ := relocatedWAL(t, path)

	holder, _, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if _, _, err := RewriteWAL(path, relocationWALBytes, relocationIdentity, 3, 10); !errors.Is(err, controlstate.ErrLocked) {
		t.Fatalf("rewrite of a running SGW-C's journal error = %v, want ErrLocked", err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a refused rewrite changed the journal")
	}
	if err := holder.journal.Close(); err != nil {
		t.Fatal(err)
	}

	sessions, folded, err := RewriteWAL(path, relocationWALBytes, relocationIdentity, 3, 10)
	if err != nil || sessions != 3 || folded != 1 {
		t.Fatalf("rewrite = %d sessions, %d relocation records, %v; want 3, 1, nil", sessions, folded, err)
	}
	older, err := replayWithFormat1Reader(path)
	if err != nil {
		t.Fatalf("format 1 reader after rewrite: %v", err)
	}
	for _, got := range older {
		if got.ID == internet.ID && got.MMEControl != relocationNewMME {
			t.Fatalf("rewrite lost the relocation: %+v", got)
		}
	}
	before, _ = os.ReadFile(path)
	if sessions, folded, err := RewriteWAL(path, relocationWALBytes, relocationIdentity, 3, 10); err != nil || sessions != 3 || folded != 0 {
		t.Fatalf("second rewrite = %d, %d, %v; want 3, 0, nil", sessions, folded, err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Fatal("a rewrite with nothing to fold changed the journal")
	}
}

// Replay applies the same rules as the writer: a relocation record that does
// not cover its whole S11 context, or changes more than the MME, is corrupt.
func TestSGWCWALRejectsMalformedRelocationRecords(t *testing.T) {
	later := func(s Session) Session {
		next := clone(s)
		next.Revision++
		next.MMEControl = relocationNewMME
		next.UpdatedAt = next.UpdatedAt.Add(time.Second)
		return next
	}
	encode := func(t *testing.T, record walRelocationRecord) []byte {
		t.Helper()
		raw, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, tc := range []struct {
		name   string
		record func(t *testing.T, internet, ims, other Session) []byte
	}{
		{name: "valid control case", record: func(t *testing.T, internet, ims, _ Session) []byte {
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), later(ims)}})
		}},
		{name: "one PDN of the context left behind", record: func(t *testing.T, internet, _, _ Session) []byte {
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet)}})
		}},
		{name: "a PDN of another context", record: func(t *testing.T, internet, _, other Session) []byte {
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), later(other)}})
		}},
		{name: "revision skipped", record: func(t *testing.T, internet, ims, _ Session) []byte {
			skipped := later(ims)
			skipped.Revision++
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), skipped}})
		}},
		{name: "S5 tunnel changed", record: func(t *testing.T, internet, ims, _ Session) []byte {
			moved := later(ims)
			moved.S5Control.TEID = 99
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), moved}})
		}},
		{name: "MME unchanged", record: func(t *testing.T, internet, ims, _ Session) []byte {
			same := func(s Session) Session { n := later(s); n.MMEControl = relocationOldMME; return n }
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationOldMME, Sessions: []Session{same(internet), same(ims)}})
		}},
		{name: "session disagrees with record MME", record: func(t *testing.T, internet, ims, _ Session) []byte {
			odd := later(ims)
			odd.MMEControl.TEID++
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), odd}})
		}},
		{name: "descending IDs", record: func(t *testing.T, internet, ims, _ Session) []byte {
			return encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(ims), later(internet)}})
		}},
		{name: "wrong operation", record: func(t *testing.T, internet, ims, _ Session) []byte {
			return encode(t, walRelocationRecord{Operation: walOperationUpsert, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), later(ims)}})
		}},
		{name: "unknown field", record: func(t *testing.T, internet, ims, _ Session) []byte {
			raw := encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), later(ims)}})
			return append(raw[:len(raw)-1], []byte(`,"forced":true}`)...)
		}},
		{name: "trailing value", record: func(t *testing.T, internet, ims, _ Session) []byte {
			raw := encode(t, walRelocationRecord{Operation: walOperationRelocate, S11TEID: relocationS11TEID, MMEControl: relocationNewMME, Sessions: []Session{later(internet), later(ims)}})
			return append(raw, []byte(" {}")...)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sgwc.wal")
			log, _, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
			if err != nil {
				t.Fatal(err)
			}
			if err := log.Start(); err != nil {
				t.Fatal(err)
			}
			internet, ims, other := relocationContext(t, NewStoreWithPersister(10, log))
			if err := log.journal.AppendVersion(walFormatRelocation, tc.record(t, internet, ims, other)); err != nil {
				t.Fatal(err)
			}
			if err := log.journal.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, recovered, err := OpenWAL(path, relocationWALBytes, relocationIdentity, 3)
			if tc.name == "valid control case" {
				if err != nil {
					t.Fatalf("valid relocation record refused: %v", err)
				}
				defer reopened.Close()
				for _, got := range recovered {
					if got.ID != other.ID && got.MMEControl != relocationNewMME {
						t.Fatalf("valid relocation not applied to %s", got.APN)
					}
				}
				return
			}
			if !errors.Is(err, controlstate.ErrCorrupt) {
				t.Fatalf("malformed relocation record error = %v, want ErrCorrupt", err)
			}
		})
	}
}
