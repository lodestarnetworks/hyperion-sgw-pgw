package pfcp

import (
	"bytes"
	"testing"
)

// TS 29.244 clauses 8.2.50, 8.2.51, 8.2.14, 8.2.19 and 8.2.41.
func TestQuotaIEsRoundTrip(t *testing.T) {
	quota, err := NewVolumeQuotaIE(VolumeQuota{HasTotal: true, Total: 10 << 20, HasDownlink: true, Downlink: 7})
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{0x05, 0, 0, 0, 0, 0, 0xa0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7}
	if quota.Type != IEVolumeQuota || !bytes.Equal(quota.Value, want) {
		t.Fatalf("volume quota = %d %x", quota.Type, quota.Value)
	}
	decoded, err := quota.VolumeQuota()
	if err != nil || !decoded.HasTotal || decoded.Total != 10<<20 || decoded.HasUplink || !decoded.HasDownlink || decoded.Downlink != 7 {
		t.Fatalf("decoded %+v %v", decoded, err)
	}
	// A zero grant is a valid quota: forward nothing.
	zero, err := NewVolumeQuotaIE(VolumeQuota{HasTotal: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := zero.VolumeQuota(); err != nil || !got.HasTotal || got.Total != 0 {
		t.Fatalf("zero quota %+v %v", got, err)
	}
	if _, err := NewVolumeQuotaIE(VolumeQuota{}); err == nil {
		t.Fatal("accepted a Volume Quota without fields")
	}
	if _, err := (IE{Type: IEVolumeQuota, Value: []byte{1, 0, 0}}).VolumeQuota(); err == nil {
		t.Fatal("accepted a truncated Volume Quota")
	}

	timeQuota := NewTimeQuotaIE(3600)
	if seconds, err := timeQuota.TimeQuota(); err != nil || seconds != 3600 || !bytes.Equal(timeQuota.Value, []byte{0, 0, 0x0e, 0x10}) {
		t.Fatalf("time quota %d %v %x", seconds, err, timeQuota.Value)
	}
	threshold, err := NewTimeThresholdIE(60)
	if err != nil {
		t.Fatal(err)
	}
	if seconds, err := threshold.TimeThreshold(); err != nil || seconds != 60 {
		t.Fatalf("time threshold %d %v", seconds, err)
	}
	if _, err := NewTimeThresholdIE(0); err == nil {
		t.Fatal("accepted a zero time threshold")
	}

	triggers, err := NewReportingTriggersIE(ReportingTriggerVolumeThreshold | ReportingTriggerVolumeQuota | ReportingTriggerTimeQuota)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(triggers.Value, []byte{0x02, 0x03, 0}) {
		t.Fatalf("reporting triggers %x", triggers.Value)
	}
	usage, err := NewUsageReportTriggerIE(UsageReportTriggerVolumeQuota)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := usage.UsageReportTrigger(); err != nil || got != UsageReportTriggerVolumeQuota || !bytes.Equal(usage.Value, []byte{0, 1}) {
		t.Fatalf("usage trigger %x %v %x", got, err, usage.Value)
	}
}

func TestQueryURRAndUsageReportContainers(t *testing.T) {
	query, err := NewQueryURRIE(9)
	if err != nil {
		t.Fatal(err)
	}
	children, err := query.Children()
	if err != nil || len(children) != 1 || children[0].Type != IEURRID {
		t.Fatalf("query children %+v %v", children, err)
	}
	if id, err := children[0].Uint32(); err != nil || id != 9 {
		t.Fatalf("query URR id %d %v", id, err)
	}
	if _, err := NewQueryURRIE(0); err == nil {
		t.Fatal("accepted a zero URR ID")
	}
	for _, typ := range []uint16{IEUsageReportSessionReport, IEUsageReportSessionModification, IEUsageReportSessionDeletion} {
		if !UsageReportContainer(typ) || !IsGroupedType(typ) {
			t.Fatalf("type %d is not a grouped usage report", typ)
		}
	}
	if UsageReportContainer(IEURRID) {
		t.Fatal("URR ID is not a usage report")
	}
}
