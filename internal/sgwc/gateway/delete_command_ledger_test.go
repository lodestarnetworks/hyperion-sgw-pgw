package gateway

import (
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCommandFenceSurvivesRestartAndSequenceReuseWindow(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sgwc.g6")
	now := time.Unix(10_000_000, 0)
	identity := []byte("synthetic SGW control identity")
	ledger, err := openCommandLedger(path, identity, now)
	if err != nil {
		t.Fatal(err)
	}
	key := commandKey{Peer: netip.MustParseAddrPort("192.0.2.1:32123"), Seq: 0x810001}
	var claims atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Go(func() {
			won, err := ledger.claim(key, now)
			if err != nil {
				t.Error(err)
			}
			if won {
				claims.Add(1)
			}
		})
	}
	wg.Wait()
	if claims.Load() != 1 {
		t.Fatalf("%d duplicate durable claims", claims.Load())
	}
	if err := ledger.journal.Close(); err != nil {
		t.Fatal(err)
	}
	ledger, err = openCommandLedger(path, identity, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.journal.Close()
	if !ledger.seen(key, now) {
		t.Fatal("restart forgot the command")
	}
	if won, err := ledger.claim(key, now.Add(time.Minute)); err != nil || won {
		t.Fatal("unresolved command became a new release")
	}
	other := key
	other.Peer = netip.MustParseAddrPort("192.0.2.2:32123")
	if won, err := ledger.claim(other, now); err != nil || !won {
		t.Fatal("independent MME sequence was fenced")
	}
	if won, err := ledger.claim(key, now.Add(commandRetention+time.Second)); err != nil || !won {
		t.Fatal("expired transaction number could not be reused")
	}
}

func TestDrainedCommandLedgerRebind(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	src, dst := filepath.Join(dir, "source.g6"), filepath.Join(dir, "target.g6")
	oldID, newID := []byte("mixed control binding"), []byte("IPv4 prior binding")
	now := time.Now()
	l, err := openCommandLedger(src, oldID, now)
	if err != nil {
		t.Fatal(err)
	}
	keys := []commandKey{{Peer: netip.MustParseAddrPort("[fd76:1::2]:32123"), Seq: 0x810123}, {Peer: netip.MustParseAddrPort("192.0.2.2:32123"), Seq: 0x810123}}
	for _, key := range keys {
		if ok, err := l.claim(key, now); err != nil || !ok {
			t.Fatalf("claim=%v, err=%v", ok, err)
		}
	}
	p := commandBinding{PDN: 17, EBI: 7, Access: 301, Core: 302}
	if err := l.setPending(keys[0], &p); err != nil {
		t.Fatal(err)
	}
	if err := l.journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ExportDrainedCommandLedger(src, dst, oldID, newID); err == nil {
		t.Fatal("unresolved command admitted")
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("published unresolved ledger")
	}
	l, err = openCommandLedger(src, oldID, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = l.setPending(keys[0], nil); err != nil {
		t.Fatal(err)
	}
	if err = l.journal.Close(); err != nil {
		t.Fatal(err)
	}
	if err = ExportDrainedCommandLedger(src, dst, oldID, newID); err != nil {
		t.Fatal(err)
	}
	if _, err = readCommandLedger(dst, oldID, now, true); err == nil {
		t.Fatal("source identity reopened rebound ledger")
	}
	l, err = readCommandLedger(dst, newID, now, true)
	if err != nil {
		t.Fatal(err)
	}
	defer l.journal.Close()
	if l.pendingCount() != 0 || !l.seen(keys[0], now) || !l.seen(keys[1], now) {
		t.Fatal("lost duplicate suppression or retained old obligation")
	}
}
