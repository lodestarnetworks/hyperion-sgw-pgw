package usagereport

import (
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestReportRoundTrip(t *testing.T) {
	start := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	want := Report{
		CPSEID: 55, URRID: 7, Sequence: 9, Trigger: pfcp.UsageReportTriggerVolumeThreshold,
		UplinkPackets: 10, DownlinkPackets: 20, UplinkBytes: 1000, DownlinkBytes: 2000,
		StartTime: start, EndTime: start.Add(10 * time.Second),
		FirstPacket: start.Add(time.Second), LastPacket: start.Add(9 * time.Second),
	}
	encoded, err := Encode(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(want.CPSEID, encoded)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("report = %#v, want %#v", got, want)
	}
}

func TestReportRejectsInconsistentVolume(t *testing.T) {
	start := time.Date(2026, 8, 31, 10, 0, 0, 0, time.UTC)
	urr, _ := pfcp.NewUint32IE(pfcp.IEURRID, 1)
	trigger, _ := pfcp.NewUsageReportTriggerIE(pfcp.UsageReportTriggerVolumeThreshold)
	startIE, _ := pfcp.NewUsageTimeIE(pfcp.IEStartTime, start)
	endIE, _ := pfcp.NewUsageTimeIE(pfcp.IEEndTime, start.Add(time.Second))
	volume, _ := pfcp.NewVolumeMeasurementIE(pfcp.VolumeMeasurement{
		HasTotalBytes: true, HasUplinkBytes: true, HasDownlinkBytes: true,
		HasTotalPackets: true, HasUplinkPackets: true, HasDownlinkPackets: true,
		TotalBytes: 999, UplinkBytes: 100, DownlinkBytes: 200,
		TotalPackets: 3, UplinkPackets: 1, DownlinkPackets: 2,
	})
	grouped, _ := pfcp.NewGroupedIE(pfcp.IEUsageReportSessionReport,
		urr, pfcp.NewURSEQNIE(0), trigger, startIE, endIE, volume,
	)
	if _, err := Decode(1, grouped); err == nil {
		t.Fatal("accepted inconsistent volume totals")
	}
}

func TestChargingDurationSurvivesIdleIntervalAndSubsecondReports(t *testing.T) {
	start := time.Unix(1700000000, 0).UTC()
	base := Measurement{URRID: 12, QuotaGeneration: 1, QuotaDuration: 900 * time.Millisecond}
	m := base
	m.QuotaDuration += 4500 * time.Millisecond
	m.LastPacket = start.Add(3 * time.Second)
	now := start.Add(time.Hour)
	r := makeIntervalReport(1, 2, start, base, m, now)
	r.Trigger = pfcp.UsageReportTriggerTimeQuota
	encoded, err := Encode(r)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(1, encoded)
	if err != nil || got.Duration() != 5*time.Second || !got.EndTime.Equal(now) {
		t.Fatalf("round trip: %+v, %v", got, err)
	}
	m.QuotaGeneration++
	next := makeIntervalReport(1, 3, now, m, m, now.Add(time.Hour))
	next.Trigger = pfcp.UsageReportTriggerImmediate
	encoded, err = Encode(next)
	if err != nil {
		t.Fatal(err)
	}
	got, err = Decode(1, encoded)
	if err != nil || got.Duration() != 0 {
		t.Fatalf("idle report charged elapsed wall time: %+v, %v", got, err)
	}
}
