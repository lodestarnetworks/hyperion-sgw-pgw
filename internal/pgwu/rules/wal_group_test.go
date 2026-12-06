package rules

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func slowCountedSyncs(t *testing.T, delay time.Duration, fail error) *atomic.Int32 {
	t.Helper()
	var syncs atomic.Int32
	original := syncWALFile
	syncWALFile = func(file *os.File) error {
		syncs.Add(1)
		time.Sleep(delay)
		if fail != nil {
			return fail
		}
		return file.Sync()
	}
	t.Cleanup(func() { syncWALFile = original })
	return &syncs
}

// Every PGW-U commit ran its own fsync under the WAL lock, so concurrent
// sessions acknowledged one fsync at a time. A commit now waits for any fsync
// that started after its write, so concurrent commits share fsyncs.
func TestConcurrentWALCommitsShareFsyncs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pgwu.wal")
	log, _, err := OpenWAL(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	syncs := slowCountedSyncs(t, 20*time.Millisecond, nil)
	const sessions = 16
	errs := make([]error, sessions)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for index := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			session := testSession(uint32(index + 1))
			session.Revision = 1
			<-start
			errs[index] = log.Commit(nil, &session)
		}()
	}
	close(start)
	wg.Wait()
	for index, err := range errs {
		if err != nil {
			t.Fatalf("commit %d: %v", index, err)
		}
	}
	if got := syncs.Load(); got >= sessions/2 {
		t.Fatalf("%d concurrent commits ran %d fsyncs; they should share them", sessions, got)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, recovered, err := OpenWAL(path, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if len(recovered) != sessions {
		t.Fatalf("recovered %d sessions, want %d", len(recovered), sessions)
	}
}

func TestFailedSharedFsyncFailsEveryWaitingCommit(t *testing.T) {
	log, _, err := OpenWAL(filepath.Join(t.TempDir(), "pgwu.wal"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	failure := errors.New("I/O error")
	slowCountedSyncs(t, 10*time.Millisecond, failure)
	const sessions = 8
	errs := make([]error, sessions)
	var wg sync.WaitGroup
	for index := range sessions {
		wg.Add(1)
		go func() {
			defer wg.Done()
			session := testSession(uint32(index + 1))
			session.Revision = 1
			errs[index] = log.Commit(nil, &session)
		}()
	}
	wg.Wait()
	for index, err := range errs {
		if !errors.Is(err, failure) {
			t.Fatalf("commit %d acknowledged without a durable fsync: %v", index, err)
		}
	}
	session := testSession(99)
	session.Revision = 1
	if err := log.Commit(nil, &session); !errors.Is(err, failure) {
		t.Fatalf("commit after a failed fsync returned %v", err)
	}
}

// Reclaims replace the file while other commits wait for an fsync of the old
// one. Their records are in the durable replacement, and the recovered state
// is exactly the committed one.
func TestConcurrentCommitsAcrossReclaims(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pgwu.wal")
	limit := int64(walHeaderBytes + 24*(walRecordHeaderBytes+walPayloadBytesV2))
	log, _, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	slowCountedSyncs(t, time.Millisecond, nil)
	const workers, rounds = 8, 40
	live := make([]*Session, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range rounds {
				session := testSession(uint32(worker + 1))
				session.Revision = 1
				session.Remote.TEID = uint32(10_000 + round)
				if err := log.Commit(nil, &session); err != nil {
					errs <- fmt.Errorf("worker %d round %d create: %w", worker, round, err)
					return
				}
				if round == rounds-1 && worker%2 == 0 {
					live[worker] = &session
					return
				}
				if err := log.Commit(&session, nil); err != nil {
					errs <- fmt.Errorf("worker %d round %d delete: %w", worker, round, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, recovered, err := OpenWAL(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	var want []uint64
	for _, session := range live {
		if session != nil {
			want = append(want, session.UPSEID)
		}
	}
	var got []uint64
	for _, session := range recovered {
		got = append(got, session.UPSEID)
		if session.Remote.TEID != 10_000+rounds-1 {
			t.Fatalf("recovered a stale lifetime: %+v", session)
		}
	}
	sort.Slice(got, func(i, j int) bool { return got[i] < got[j] })
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("recovered sessions %v, want %v", got, want)
	}
}
