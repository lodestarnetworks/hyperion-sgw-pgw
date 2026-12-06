package rules

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReleaseAWALPreservesHistoryRatesAndDrainedSharedBearer(t *testing.T) {
	dir := t.TempDir()
	source, destination := filepath.Join(dir, "worker.wal"), filepath.Join(dir, "release-a.wal")
	log, _, err := OpenWAL(source, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(3)
	s.Revision = 1
	s.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:1::/64")
	s.QERID = 77
	s.APNAMBR = AggregateRate{QERID: 88, UplinkBPS: 5000, DownlinkBPS: 15000}
	s.MaxUplinkBitsPerSecond = 0
	s.MaxDownlinkBitsPerSecond = 10000
	qci1 := testDedicatedBearer(1, 100)
	qci1.QCI = 1
	qci1.MaxUplinkBitsPerSecond = 7000
	qci1.MaxDownlinkBitsPerSecond = 19000
	nonGBR := testDedicatedBearer(2, 200)
	nonGBR.APNAMBRMember = true
	s.DedicatedBearers = []Bearer{qci1, nonGBR}
	if err := log.Commit(nil, &s); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	if before[walHeaderBytes+walRecordHeaderBytes+1] <= walFormatVersionV4 {
		t.Fatal("input did not exercise the aggregate journal format")
	}
	if _, err := WriteReleaseAWAL(source, destination, DefaultWALMaxBytes); err == nil {
		t.Fatal("published despite an active shared dedicated bearer")
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("output appeared after refused downgrade")
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("source changed")
	}
	log, _, err = OpenWAL(source, 0)
	if err != nil {
		t.Fatal(err)
	}
	next := s
	next.Revision++
	next.DedicatedBearers = []Bearer{qci1}
	if err := log.Commit(&s, &next); err != nil {
		t.Fatal(err)
	}
	removed := testSession(4)
	removed.Revision = 1
	if err := log.Commit(nil, &removed); err != nil {
		t.Fatal(err)
	}
	if err := log.Commit(&removed, nil); err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	before, err = os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	n, err := WriteReleaseAWAL(source, destination, DefaultWALMaxBytes)
	if err != nil || n != 1 {
		t.Fatalf("converted %d: %v", n, err)
	}
	after, err = os.ReadFile(source)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("successful conversion changed the source")
	}
	old, state, err := OpenWAL(destination, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	want := next
	want.APNAMBR = AggregateRate{}
	want.MaxUplinkBitsPerSecond = 5000
	canonicalize(&want)
	if old.stats.Records != 4 || len(state) != 1 || !reflect.DeepEqual(state[0], want) {
		t.Fatal("incorrect revision history, active rule set, addresses, GBR treatment or directional rates")
	}
}

func TestReleaseAWALProtectsInputAndExistingDestination(t *testing.T) {
	dir := t.TempDir()
	source, destination := filepath.Join(dir, "stopped.wal"), filepath.Join(dir, "other.wal")
	log, _, err := OpenWAL(source, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WriteReleaseAWAL(source, destination, DefaultWALMaxBytes); !errors.Is(err, ErrWALLocked) {
		t.Fatalf("running worker: %v", err)
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(destination, []byte("owned by another operation"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteReleaseAWAL(source, destination, DefaultWALMaxBytes); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing destination: %v", err)
	}
	b, err := os.ReadFile(destination)
	if err != nil || string(b) != "owned by another operation" {
		t.Fatal("destination changed")
	}
	if err := os.Remove(destination); err != nil {
		t.Fatal(err)
	}
	incomplete := append([]byte(walMagic), 0, 0, 0)
	if err := os.WriteFile(source, incomplete, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteReleaseAWAL(source, destination, DefaultWALMaxBytes); err == nil {
		t.Fatal("accepted incomplete source")
	}
	b, err = os.ReadFile(source)
	if err != nil || !bytes.Equal(b, incomplete) {
		t.Fatal("converter truncated original")
	}
	if _, err := os.Stat(destination); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("published partial output")
	}
}

func TestCompactedAggregateWorkerWALStillDowngrades(t *testing.T) {
	dir := t.TempDir()
	source, destination := filepath.Join(dir, "current"), filepath.Join(dir, "previous")
	const limit = 8192
	w, _, err := OpenWAL(source, limit)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(3)
	s.Revision = 1
	s.QERID = 34
	s.APNAMBR = AggregateRate{QERID: 45, UplinkBPS: 100000, DownlinkBPS: 200000}
	s.UEIPv6Prefix = netip.MustParsePrefix("2001:db8:123::/64")
	qci1 := testDedicatedBearer(1, 100)
	qci1.QCI = 1
	s.DedicatedBearers = []Bearer{qci1}
	if err := w.Commit(nil, &s); err != nil {
		t.Fatal(err)
	}
	latest := s
	latest.Revision++
	latest.Remote.TEID++
	if err := w.Commit(&s, &latest); err != nil {
		t.Fatal(err)
	}
	transient := testSession(2)
	transient.Revision = 1
	rotations := 0
	for i := 0; i < 150; i++ {
		before := w.Stats().Bytes
		if err := w.Commit(nil, &transient); err != nil {
			t.Fatal(err)
		}
		if err := w.Commit(&transient, nil); err != nil {
			t.Fatal(err)
		}
		if w.Stats().Bytes < before {
			rotations++
		}
	}
	if rotations < 2 {
		t.Fatal("did not exercise repeated journal replacement")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	w, state, err := OpenWAL(source, limit)
	if err != nil {
		t.Fatal(err)
	}
	canonicalize(&latest)
	if len(state) != 1 || !reflect.DeepEqual(state[0], latest) {
		t.Fatal("reclaim lost live v5 forwarding state")
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	count, err := WriteReleaseAWAL(source, destination, limit)
	if err != nil || count != 1 {
		t.Fatalf("downgrade produced %d sessions: %v", count, err)
	}
}

func TestTransportMarkedJournalRestartAndDrainedRollback(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "worker.wal"), filepath.Join(dir, "old.wal")
	w, _, err := OpenWAL(src, 0)
	if err != nil {
		t.Fatal(err)
	}
	s := testSession(2)
	s.Revision = 1
	s.DownlinkMark = 1 // Explicit CS0 is a policy too.
	b := testDedicatedBearer(1, 100)
	b.DownlinkMark = 47
	s.DedicatedBearers = []Bearer{b}
	if err = w.Commit(nil, &s); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = WriteReleaseAWAL(src, dst, DefaultWALMaxBytes); err == nil {
		t.Fatal("downgraded active marked PDN")
	}
	w, states, err := OpenWAL(src, 0)
	if err != nil || len(states) != 1 || states[0].DownlinkMark != 1 || states[0].DedicatedBearers[0].DownlinkMark != 47 {
		t.Fatal("lost marking on restart", err, states)
	}
	if err = w.Commit(&states[0], nil); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := WriteReleaseAWAL(src, dst, DefaultWALMaxBytes); err != nil || n != 0 {
		t.Fatal("drained conversion", n, err)
	}
	legacy, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	for i := walHeaderBytes; i < len(legacy); {
		n := int(binary.BigEndian.Uint32(legacy[i : i+4]))
		if legacy[i+walRecordHeaderBytes+1] > walFormatVersionV4 {
			t.Fatal("not representable by Release A")
		}
		i += walRecordHeaderBytes + n
	}
}
