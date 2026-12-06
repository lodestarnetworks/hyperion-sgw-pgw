package session

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func testRateDigest(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	d := sha256.Sum256(data)
	return hex.EncodeToString(d[:])
}

func TestReleaseADefaultRateExportGuardAndHistory(t *testing.T) {
	for _, mode := range []string{"normal", "already-equal", "unproven-peer", "compacted", "identical-later-qos", "changed-at-bind", "wrong-digest", "existing-destination", "torn"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "new")
			id := []byte("release-a-export-test")
			w, _, err := OpenWAL(src, 1<<20, id, 8)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.Start(); err != nil {
				t.Fatal(err)
			}
			st := NewStoreWithPersister(5, w)
			initial := validSession(10)
			b := initial.Bearers[5]
			b.UplinkMBR, b.DownlinkMBR = 100000, 200000
			initial.Bearers[5] = b
			row, err := st.Create(initial)
			if err != nil {
				t.Fatal(err)
			}
			active, err := st.Update(row.ID, row.Revision, func(s *Session) error {
				b := s.Bearers[5]
				b.State = BearerActive
				b.ENBUser = FTEID{TEID: 5, IP: netip.MustParseAddr("127.31.2.1")}
				if mode == "changed-at-bind" {
					b.ARP++
				}
				s.Bearers[5] = b
				s.State = StateActive
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if mode == "compacted" {
				if err := w.Compact(); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "identical-later-qos" {
				if _, err := st.Update(active.ID, active.Revision, func(*Session) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			choose := func(Session, Bearer) (bool, bool) { return mode != "already-equal", mode != "unproven-peer" }
			digest := testRateDigest(t, src)
			if _, err := ExportReleaseADefaultRates(src, dst, 1<<20, id, digest, choose); err == nil {
				t.Fatal("exported while writer was active")
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "wrong-digest" {
				digest = string(make([]byte, 64))
			}
			if mode == "existing-destination" {
				if err := os.WriteFile(dst, []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "torn" {
				f, err := os.OpenFile(src, os.O_WRONLY|os.O_APPEND, 0600)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.Write([]byte{1}); err != nil {
					t.Fatal(err)
				}
				f.Close()
				digest = testRateDigest(t, src)
			}
			before := testRateDigest(t, src)
			c, err := ExportReleaseADefaultRates(src, dst, 1<<20, id, digest, choose)
			if testRateDigest(t, src) != before {
				t.Fatal("source changed")
			}
			if mode != "normal" && mode != "already-equal" {
				if err == nil {
					t.Fatal("unproven input exported", mode)
				}
				if mode == "existing-destination" {
					b, _ := os.ReadFile(dst)
					if string(b) != "retain" {
						t.Fatal("overwrote destination")
					}
				}
				if mode != "existing-destination" {
					if _, e := os.Stat(dst); !errors.Is(e, os.ErrNotExist) {
						t.Fatal("published partial output", e)
					}
				}
				return
			}
			dest, rows, err := openWAL(dst, 1<<20, id, 0, true)
			if err != nil {
				t.Fatal(err)
			}
			defer dest.Close()
			if len(rows) != 1 || dest.Stats().Records != 3 || dest.RecoveryCounter() != 9 {
				t.Fatal("lost original history, epoch or PDN")
			}
			expected := clone(active)
			if mode == "normal" {
				b := expected.Bearers[5]
				b.UplinkMBR, b.DownlinkMBR = 0, 0
				expected.Bearers[5] = b
				if c.Corrected != 1 || c.Unchanged != 0 {
					t.Fatal(c)
				}
			} else if c.Unchanged != 1 || c.Corrected != 0 || testRateDigest(t, dst) != before {
				t.Fatal("unchanged witness changed", c)
			}
			if !reflect.DeepEqual(expected, rows[0]) {
				t.Fatal("changed non-rate field")
			}
		})
	}
}
