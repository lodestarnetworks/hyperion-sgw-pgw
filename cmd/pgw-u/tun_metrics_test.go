package main

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
)

type testTUNDrops struct {
	dataplane.Backend
	read func() (uint64, uint64, error)
}

func (t testTUNDrops) TUNDrops() (uint64, uint64, error) { return t.read() }

func TestTUNDropsOnPortableManagementReads(t *testing.T) {
	if tunDropCollector(&dataplane.KernelForwarder{}) != nil {
		t.Fatal("kernel GTP got portable TUN metrics")
	}
	reads := 0
	collect := tunDropCollector(testTUNDrops{read: func() (uint64, uint64, error) {
		reads++
		switch reads {
		case 1:
			return 2, 9, nil
		case 2:
			return 0, 0, errors.New("link unavailable")
		default:
			return 3, 13, nil
		}
	}})
	handler := pgwapi.NewHandler(func() pgwapi.Snapshot { return pgwapi.Snapshot{Healthy: true, CollectUserPlane: collect} })
	do := func(path string) string {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Body.String()
	}
	do("/healthz")
	if reads != 0 {
		t.Fatal("read TUN on /healthz")
	}
	first := do("/metrics")
	const success = "lodestar_pgwu_tun_stats_read_success{node=\"pgw-u\"} "
	const rx = "lodestar_pgwu_tun_dropped_packets_total{direction=\"rx\",node=\"pgw-u\"} "
	const tx = "lodestar_pgwu_tun_dropped_packets_total{direction=\"tx\",node=\"pgw-u\"} "
	if !strings.Contains(first, success+"1\n") || !strings.Contains(first, rx+"2\n") || !strings.Contains(first, tx+"9\n") {
		t.Fatal(first)
	}
	missing := do("/metrics")
	if !strings.Contains(missing, success+"0\n") || strings.Contains(missing, "tun_dropped_packets_total") {
		t.Fatal(missing)
	}
	next := do("/metrics")
	if !strings.Contains(next, success+"1\n") || !strings.Contains(next, rx+"3\n") || !strings.Contains(next, tx+"13\n") {
		t.Fatal(next)
	}
	if dashboard := do("/api/v1/dashboard"); !strings.Contains(dashboard, `"sgiTun":{"readSuccess":true,"droppedPackets":{"rx":3,"tx":13}}`) {
		t.Fatal(dashboard)
	}
	reads = 1
	if unavailable := do("/api/v1/dashboard"); !strings.Contains(unavailable, `"sgiTun":{"readSuccess":false}`) || strings.Contains(unavailable, "droppedPackets") {
		t.Fatal(unavailable)
	}

}
