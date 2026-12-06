package main

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwapi"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func tunDropCollector(backend dataplane.Backend) func(*pgwapi.Snapshot) {
	source, ok := backend.(interface {
		TUNDrops() (uint64, uint64, error)
	})
	if !ok {
		return nil
	}
	return func(s *pgwapi.Snapshot) {
		rx, tx, err := source.TUNDrops()
		if s.UserPlane == nil {
			s.UserPlane = &telemetry.PGWU{}
		}
		s.UserPlane.SGITUN = &telemetry.SGITUN{ReadSuccess: err == nil}
		success := pgwapi.Metric{Name: "lodestar_pgwu_tun_stats_read_success", Help: "The current scrape read both 64-bit counters from the attached portable SGi TUN.", Type: "gauge", Labels: map[string]string{"node": "pgw-u"}}
		if err == nil {
			success.Value = 1
		}
		s.Metrics = append(s.Metrics, success)
		if err != nil {
			return
		}
		s.UserPlane.SGITUN.DroppedPackets = &telemetry.TUNDroppedPackets{RX: rx, TX: tx}
		for _, d := range []struct {
			direction string
			drops     uint64
		}{{"rx", rx}, {"tx", tx}} {
			s.Metrics = append(s.Metrics, pgwapi.Metric{Name: "lodestar_pgwu_tun_dropped_packets_total", Help: "Linux SGi TUN interface drops across all queues. RX is uplink into Linux and TX is downlink towards PGW-U.", Type: "counter", Labels: map[string]string{"node": "pgw-u", "direction": d.direction}, Value: float64(d.drops)})
		}
	}
}
