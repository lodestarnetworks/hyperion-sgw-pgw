package rules

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
)

var lookupBenchmarkSizes = [...]int{1, 1_000, 100_000, 1_000_000}

func BenchmarkLookup(b *testing.B) {
	for _, size := range lookupBenchmarkSizes {
		b.Run(fmt.Sprintf("sessions=%d", size), func(b *testing.B) {
			store, teid := benchmarkStore(b, size)
			b.ReportAllocs()
			b.ResetTimer()
			for index := 0; index < b.N; index++ {
				if _, ok := store.LookupUplink(teid); !ok {
					b.Fatal("lookup failed")
				}
			}
		})
	}
}

func BenchmarkLookupParallel(b *testing.B) {
	for _, size := range lookupBenchmarkSizes {
		b.Run(fmt.Sprintf("sessions=%d", size), func(b *testing.B) {
			store, teid := benchmarkStore(b, size)
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, ok := store.LookupUplink(teid); !ok {
						b.Fatal("lookup failed")
					}
				}
			})
		})
	}
}

func benchmarkStore(b *testing.B, size int) (*Store, uint32) {
	b.Helper()
	store := NewStoreWithLimit(size)
	local := netip.MustParseAddr("10.200.0.20")
	remote := netip.MustParseAddr("10.200.0.10")
	for index := 0; index < size; index++ {
		value := uint32(index + 1)
		ue := netip.AddrFrom4([4]byte{10, byte(value >> 16), byte(value >> 8), byte(value)})
		if _, err := store.Create(Session{
			CPSEID: uint64(value), UPSEID: uint64(value), UEIPv4: ue,
			Local: Tunnel{TEID: value, IP: local}, Remote: Tunnel{TEID: value + uint32(size), IP: remote},
			UplinkGateOpen: true, DownlinkGateOpen: true,
		}); err != nil {
			b.Fatalf("create session %d: %v", index, err)
		}
	}
	return store, uint32(size/2 + 1)
}

// BenchmarkDurableStoreParallel measures PFCP-style session churn through a
// rule store with a real fsync-before-acknowledgement WAL in the test's
// temporary directory, from as many concurrent sessions as GOMAXPROCS × 16.
func BenchmarkDurableStoreParallel(b *testing.B) {
	log, _, err := OpenWAL(filepath.Join(b.TempDir(), "pgwu.wal"), 1<<30)
	if err != nil {
		b.Fatal(err)
	}
	defer log.Close()
	store := NewStoreWithParticipants(1<<20, nil, log)
	local := netip.MustParseAddr("10.200.0.20")
	remote := netip.MustParseAddr("10.200.0.10")
	var next atomic.Uint32
	b.SetParallelism(16)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			value := next.Add(1)
			ue := netip.AddrFrom4([4]byte{10, byte(value >> 16), byte(value >> 8), byte(value)})
			created, err := store.Create(Session{
				CPSEID: uint64(value), UPSEID: uint64(value), UEIPv4: ue,
				Local: Tunnel{TEID: value, IP: local}, Remote: Tunnel{TEID: value, IP: remote},
				UplinkGateOpen: true, DownlinkGateOpen: true,
			})
			if err != nil {
				b.Fatal(err)
			}
			if err := store.Delete(created.UPSEID, created.Revision); err != nil {
				b.Fatal(err)
			}
		}
	})
}
