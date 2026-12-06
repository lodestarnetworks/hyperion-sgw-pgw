package controlstate

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func versionedConfig(path string) Config {
	config := testConfig(path)
	config.MaxDataVersion = 2
	return config
}

type replayedRecord struct {
	version uint8
	data    string
}

func replayVersions(t *testing.T, config Config) (*Journal, []replayedRecord) {
	t.Helper()
	var records []replayedRecord
	journal, err := OpenReplayVersions(config, func(_ uint64, version uint8, record []byte) error {
		records = append(records, replayedRecord{version: version, data: string(record)})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return journal, records
}

// A newer data record format lives only between AppendVersion and the next
// compaction, and ExtendedRecords counts it on every path.
func TestJournalDataRecordFormats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "versions.wal")
	journal, _, err := Open(testConfig(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendVersion(2, []byte("too new")); err == nil {
		t.Fatal("a format 1 journal appended a format 2 record")
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}

	journal, _ = replayVersions(t, versionedConfig(path))
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Append([]byte("base")); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendVersion(2, []byte("relocation")); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint8{0, 3} {
		if err := journal.AppendVersion(version, []byte("unknown")); err == nil {
			t.Fatalf("format %d record appended", version)
		}
	}
	if !journal.Writable() {
		t.Fatal("a refused format failed the journal")
	}
	if stats := journal.Stats(); stats.ExtendedRecords != 1 || stats.DataRecords != 2 {
		t.Fatalf("stats after appends = %+v", stats)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	if journal.Writable() {
		t.Fatal("a closed journal reports itself writable")
	}

	journal, records := replayVersions(t, versionedConfig(path))
	if got, want := fmt.Sprint(records), fmt.Sprint([]replayedRecord{{1, "base"}, {2, "relocation"}}); got != want {
		t.Fatalf("replayed %s, want %s", got, want)
	}
	if stats := journal.Stats(); stats.ExtendedRecords != 1 {
		t.Fatalf("replayed stats = %+v, want one format 2 record", stats)
	}
	if journal.Writable() {
		t.Fatal("journal writable before Start")
	}
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Compact([][]byte{[]byte("snapshot")}); err != nil {
		t.Fatal(err)
	}
	if stats := journal.Stats(); stats.ExtendedRecords != 0 {
		t.Fatalf("stats after compaction = %+v, want no format 2 records", stats)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	journal, records = replayVersions(t, versionedConfig(path))
	defer journal.Close()
	if got, want := fmt.Sprint(records), fmt.Sprint([]replayedRecord{{1, "snapshot"}}); got != want {
		t.Fatalf("replayed after compaction %s, want %s", got, want)
	}
}

// A reader without the newer format, such as an older release, refuses the
// whole journal before it changes anything: no truncation, no startup record.
func TestJournalFormat1ReaderRefusesNewerRecordsUntouched(t *testing.T) {
	path := filepath.Join(t.TempDir(), "newer.wal")
	journal, _ := replayVersions(t, versionedConfig(path))
	if err := journal.Start(); err != nil {
		t.Fatal(err)
	}
	if err := journal.Append([]byte("base")); err != nil {
		t.Fatal(err)
	}
	if err := journal.AppendVersion(2, []byte("relocation")); err != nil {
		t.Fatal(err)
	}
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	refusals := map[string]func() error{
		"Open": func() error {
			_, _, err := Open(testConfig(path))
			return err
		},
		"OpenReplay": func() error {
			_, err := OpenReplay(testConfig(path), func(uint64, []byte) error { return nil })
			return err
		},
		"OpenReplay with a newer format but an unversioned callback": func() error {
			_, err := OpenReplay(versionedConfig(path), func(uint64, []byte) error { return nil })
			return err
		},
	}
	for name, open := range refusals {
		err := open()
		if !errors.Is(err, ErrCorrupt) {
			t.Fatalf("%s error = %v, want ErrCorrupt", name, err)
		}
		if name != "OpenReplay with a newer format but an unversioned callback" && !strings.Contains(err.Error(), "unsupported record version") {
			t.Fatalf("%s error = %v, want an unsupported record version", name, err)
		}
	}
	if _, _, err := Open(versionedConfig(path)); err == nil || errors.Is(err, ErrCorrupt) {
		t.Fatalf("Open with a newer format error = %v, want a usage error", err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("a refusing reader changed the journal (err=%v)", err)
	}
	journal, records := replayVersions(t, versionedConfig(path))
	defer journal.Close()
	if len(records) != 2 || journal.Stats().Starts != 1 {
		t.Fatalf("after refusals records=%v stats=%+v, want the original two records and one start", records, journal.Stats())
	}
}

// Startup records stay format 1 whatever the data format.
func TestJournalStartupRecordsStayFormat1(t *testing.T) {
	path := filepath.Join(t.TempDir(), "boot.wal")
	config := versionedConfig(path)
	frame := makeFrame([]byte{recordTypeBoot, 2, 0})
	if err := os.WriteFile(path, append(makeHeader(config.Magic, config.Identity), frame...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenReplayVersions(config, func(uint64, uint8, []byte) error { return nil }); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("format 2 startup record error = %v, want ErrCorrupt", err)
	}
}
