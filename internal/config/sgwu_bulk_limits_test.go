package config

import "testing"

func TestSGWUSchedulerRejectsIncompleteOrUnboundedBulkOverride(t *testing.T) {
	d := SGWUSchedulerDirection{CapacityBPS: 1_000_000, VoiceBudgetBPS: 100_000, SignallingBPS: 100_000}
	for _, limits := range []SGWUQueueLimits{{Packets: 0, Bytes: 4096}, {Packets: 8, Bytes: 0}, {Packets: 32769, Bytes: 4096}, {Packets: 8, Bytes: 32<<20 + 1}} {
		bad := d
		bad.BulkQueue = &limits
		for _, pair := range [][2]SGWUSchedulerDirection{{bad, d}, {d, bad}} {
			s := SGWUScheduler{Uplink: pair[0], Downlink: pair[1], QueuePacketsPerClass: 16, QueueBytesPerClass: 4096}
			if s.Validate() == nil {
				t.Fatalf("accepted invalid bulk limits %+v", limits)
			}
		}
	}
}
