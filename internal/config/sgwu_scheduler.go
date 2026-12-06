package config

import (
	"fmt"
	"net/netip"
)

type SGWUQueueLimits struct {
	Packets int `json:"packets" yaml:"packets"`
	Bytes   int `json:"bytes" yaml:"bytes"`
}

func (l SGWUQueueLimits) Valid() bool {
	return l.Packets >= 1 && l.Packets <= 32768 && l.Bytes >= 2048 && l.Bytes <= 32<<20
}

type SGWUSchedulerDirection struct {
	BulkQueue      *SGWUQueueLimits `json:"bulk_queue,omitempty" yaml:"bulk_queue,omitempty"`
	CapacityBPS    uint64           `json:"capacity_bps" yaml:"capacity_bps"`
	VoiceBudgetBPS uint64           `json:"voice_budget_bps" yaml:"voice_budget_bps"`
	SignallingBPS  uint64           `json:"signalling_bps" yaml:"signalling_bps"`
}

type SGWUScheduler struct {
	IMSCorePeers         []string               `yaml:"ims_core_peers" json:"imsCorePeers"`
	Uplink               SGWUSchedulerDirection `json:"uplink" yaml:"uplink"`
	Downlink             SGWUSchedulerDirection `json:"downlink" yaml:"downlink"`
	QueuePacketsPerClass int                    `json:"queue_packets_per_class" yaml:"queue_packets_per_class"`
	QueueBytesPerClass   int                    `json:"queue_bytes_per_class" yaml:"queue_bytes_per_class"`
}

func (s SGWUScheduler) Validate() error {
	for _, p := range s.IMSCorePeers {
		a, err := netip.ParseAddr(p)
		if err != nil || !a.Is4() {
			return fmt.Errorf("scheduler: IMS core peer must be an IPv4 address")
		}
	}
	for _, direction := range []SGWUSchedulerDirection{s.Uplink, s.Downlink} {
		if direction.BulkQueue != nil && !direction.BulkQueue.Valid() {
			return fmt.Errorf("scheduler: bulk queue must bound both packets (1..32768) and bytes (2048..33554432)")
		}
		if direction.CapacityBPS < 1000 || direction.CapacityBPS > 100_000_000_000 ||
			direction.VoiceBudgetBPS < 1000 || direction.VoiceBudgetBPS >= direction.CapacityBPS ||
			direction.SignallingBPS < 1000 || direction.SignallingBPS >= direction.CapacityBPS-direction.VoiceBudgetBPS {
			return fmt.Errorf("scheduler: voice and signalling budgets must leave a positive bulk floor in each direction")
		}
	}
	if !(SGWUQueueLimits{Packets: s.QueuePacketsPerClass, Bytes: s.QueueBytesPerClass}).Valid() {
		return fmt.Errorf("scheduler: per-class queue must bound both packets (1..32768) and bytes (2048..33554432)")
	}
	return nil
}
