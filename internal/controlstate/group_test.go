package controlstate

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

func countJournalSyncs(t *testing.T, delay time.Duration, fail error) *atomic.Int32 {
	t.Helper()
	var syncs atomic.Int32
	original := syncJournalFile
	syncJournalFile = func(file *os.File) error {
		syncs.Add(1)
		time.Sleep(delay)
		if fail != nil {
			return fail
		}
		return file.Sync()
	}
	t.Cleanup(func() { syncJournalFile = original })
	return &syncs
}

func startedJournal(t *testing.T, config Config) *Journal {
	t.Helper()
	journal, _, err := Open(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	return journal
}

// Every Append ran its own fsync under the journal lock, and the session WALs
// held their own lock across it, so durable transitions acknowledged one fsync
// at a time. Records written concurrently now share an fsync.
func TestConcurrentRecordsShareFsyncs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.wal")
	journal := startedJournal(t, testConfig(path))
	syncs := countJournalSyncs(t, 20*time.Millisecond, nil)
	const writers = 16
	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for index := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[index] = journal.Append([]byte(fmt.Sprintf("transition %02d", index)))
		}()
	}
	close(start)
	wg.Wait()
	for index, err := range errs {
		if err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if got := syncs.Load(); got >= writers/2 {
		t.Fatalf("%d concurrent appends ran %d fsyncs; they should share them", writers, got)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, records, err := Open(testConfig(path))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if len(records) != writers {
		t.Fatalf("recovered %d records, want %d", len(records), writers)
	}
}

func TestWrittenRecordIsDurableOnlyAfterSync(t *testing.T) {
	journal := startedJournal(t, testConfig(filepath.Join(t.TempDir(), "control.wal")))
	defer journal.Close()
	syncs := countJournalSyncs(t, 0, nil)
	first, err := journal.Write([]byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := journal.Write([]byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if syncs.Load() != 0 {
		t.Fatal("Write waited for an fsync")
	}
	if err := journal.Sync(second); err != nil {
		t.Fatal(err)
	}
	if err := journal.Sync(first); err != nil {
		t.Fatal(err)
	}
	if got := syncs.Load(); got != 1 {
		t.Fatalf("one fsync covers both records; ran %d", got)
	}
}

func TestFailedSharedFsyncFailsEveryWaitingRecord(t *testing.T) {
	journal := startedJournal(t, testConfig(filepath.Join(t.TempDir(), "control.wal")))
	defer journal.Close()
	failure := errors.New("I/O error")
	countJournalSyncs(t, 10*time.Millisecond, failure)
	const writers = 8
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for index := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[index] = journal.Append([]byte(fmt.Sprintf("transition %d", index)))
		}()
	}
	wg.Wait()
	for index, err := range errs {
		if !errors.Is(err, failure) {
			t.Fatalf("append %d acknowledged without a durable fsync: %v", index, err)
		}
	}
	if journal.Writable() {
		t.Fatal("journal stayed writable after a failed fsync")
	}
}

// A compaction installs a durable file holding every transition written so
// far, which completes records still waiting for an fsync of the old file.
func TestCompactionCompletesWaitingRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.wal")
	journal := startedJournal(t, testConfig(path))
	syncs := countJournalSyncs(t, 0, nil)
	written, err := journal.Write([]byte("pending"))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Compact([][]byte{[]byte("pending")}); err != nil {
		t.Fatal(err)
	}
	if err := journal.Sync(written); err != nil {
		t.Fatal(err)
	}
	if syncs.Load() != 0 {
		t.Fatal("a record already in the durable replacement waited for another fsync")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, records, err := Open(testConfig(path))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if len(records) != 1 || string(records[0]) != "pending" {
		t.Fatalf("recovered %q", records)
	}
}

// Writers that compact from their own snapshot while others wait in Sync keep
// exactly the committed state across many replacements.
func TestConcurrentWritersAcrossCompactions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "control.wal")
	journal := startedJournal(t, testConfig(path))
	countJournalSyncs(t, time.Millisecond, nil)
	var mu sync.Mutex
	state := map[int]string{}
	snapshot := func() [][]byte {
		keys := make([]int, 0, len(state))
		for key := range state {
			keys = append(keys, key)
		}
		sort.Ints(keys)
		records := make([][]byte, 0, len(keys))
		for _, key := range keys {
			records = append(records, []byte(state[key]))
		}
		return records
	}
	const writers, rounds = 8, 50
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	for writer := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range rounds {
				value := fmt.Sprintf("writer %d round %02d", writer, round)
				mu.Lock()
				if round%10 == 9 {
					if err := journal.Compact(snapshot()); err != nil {
						mu.Unlock()
						errs <- err
						return
					}
				}
				written, err := journal.Write([]byte(value))
				if err == nil {
					state[writer] = value
				}
				mu.Unlock()
				if err == nil {
					err = journal.Sync(written)
				}
				if err != nil {
					errs <- err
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
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, records, err := Open(testConfig(path))
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	latest := map[string]bool{}
	for _, record := range records {
		latest[string(record)] = true
	}
	for writer := range writers {
		if want := fmt.Sprintf("writer %d round %02d", writer, rounds-1); !latest[want] {
			t.Fatalf("recovered records lost %q", want)
		}
	}
}
