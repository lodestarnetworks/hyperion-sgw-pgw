package pfcpclient

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gy"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestGyGrantProvisioning(t *testing.T) {
	for _, tc := range []struct {
		name     string
		grant    gy.Quota
		triggers uint32
		volume   *pfcp.VolumeQuota
	}{
		{"directional", gy.Quota{HasVolume: true, HasUplink: true, Uplink: 1024}, pfcp.ReportingTriggerVolumeQuota, &pfcp.VolumeQuota{HasUplink: true, Uplink: 1024}},
		{"blocked", gy.Quota{HasVolume: true}, pfcp.ReportingTriggerVolumeQuota, &pfcp.VolumeQuota{HasTotal: true}},
		{"unlimited", gy.Quota{Unlimited: true}, 0, nil},
		{"combined", gy.Quota{HasVolume: true, HasTotal: true, VolumeTotal: 9000, HasUplink: true, Uplink: 8000, HasDownlink: true, Downlink: 3000, HasTime: true, TimeSeconds: 45, VolumeThreshold: 7000, TimeThreshold: 35}, pfcp.ReportingTriggerVolumeQuota | pfcp.ReportingTriggerTimeQuota | pfcp.ReportingTriggerVolumeThreshold | pfcp.ReportingTriggerTimeThreshold, &pfcp.VolumeQuota{HasTotal: true, Total: 9000, HasUplink: true, Uplink: 8000, HasDownlink: true, Downlink: 3000}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.grant.URRID = gy.QuotaURRBase
			for _, group := range []uint16{pfcp.IECreateURR, pfcp.IEUpdateURR} {
				ie, err := quotaURR(group, tc.grant)
				if err != nil || ie.Type != group {
					t.Fatalf("group %d: %v", group, err)
				}
				children, err := ie.Children()
				if err != nil {
					t.Fatal(err)
				}
				trigger, _ := pfcp.FindIE(children, pfcp.IEReportingTriggers)
				flags, err := trigger.ReportingTriggers()
				if err != nil || flags != tc.triggers {
					t.Fatalf("triggers %x, want %x: %v", flags, tc.triggers, err)
				}
				id, _ := pfcp.FindIE(children, pfcp.IEURRID)
				if got, err := id.Uint32(); err != nil || got != gy.QuotaURRBase {
					t.Fatalf("quota ID %d: %v", got, err)
				}
				volume, present := pfcp.FindIE(children, pfcp.IEVolumeQuota)
				if present != (tc.volume != nil) {
					t.Fatalf("volume quota present = %t", present)
				}
				if present {
					got, err := volume.VolumeQuota()
					if err != nil || got != *tc.volume {
						t.Fatalf("volume %+v: %v", got, err)
					}
				}
				timeQuota, present := pfcp.FindIE(children, pfcp.IETimeQuota)
				if present != tc.grant.HasTime {
					t.Fatalf("time quota present = %t", present)
				}
				if present {
					got, err := timeQuota.TimeQuota()
					if err != nil || got != tc.grant.TimeSeconds {
						t.Fatalf("time quota %d: %v", got, err)
					}
				}
			}
		})
	}
}

func TestAttachReferencesDistinctTelemetryAndChargingURRs(t *testing.T) {
	plan := Establishment{CPSEID: 42, UEIPv4: netip.MustParseAddr("192.0.2.100"), Local: Tunnel{TEID: 1, IP: netip.MustParseAddr("192.0.2.1")}, Remote: Tunnel{TEID: 2, IP: netip.MustParseAddr("192.0.2.2")}}
	client := Client{config: Config{Advertise: netip.MustParseAddr("127.0.0.1"), UsageReportingThreshold: 1000}}
	check := func(want []uint32) {
		t.Helper()
		if err := validateEstablishment(plan); err != nil {
			t.Fatal(err)
		}
		ies, err := client.establishmentIEs(plan)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(pfcp.FindAllIEs(ies, pfcp.IECreateURR)); got != len(want) {
			t.Fatalf("Create URRs = %d, want %d", got, len(want))
		}
		pdrs := pfcp.FindAllIEs(ies, pfcp.IECreatePDR)
		if len(pdrs) != 2 {
			t.Fatalf("PDRs = %d", len(pdrs))
		}
		for _, pdr := range pdrs {
			children, err := pdr.Children()
			if err != nil {
				t.Fatal(err)
			}
			var ids []uint32
			for _, item := range pfcp.FindAllIEs(children, pfcp.IEURRID) {
				id, err := item.Uint32()
				if err != nil {
					t.Fatal(err)
				}
				ids = append(ids, id)
			}
			if !slices.Equal(ids, want) {
				t.Fatalf("PDR URRs = %v, want %v", ids, want)
			}
		}
	}
	check([]uint32{1})
	plan.QuotaURR = gy.QuotaURRBase
	plan.Quotas = []gy.Quota{{URRID: plan.QuotaURR, HasVolume: true, HasTotal: true, VolumeTotal: 10}}
	check([]uint32{1, gy.QuotaURRBase})
	for _, id := range []uint32{0, 1, gy.QuotaURRBase + 1} {
		plan.QuotaURR = id
		if err := validateEstablishment(plan); err == nil {
			t.Fatalf("accepted unbound or conflicting PDR reference %d", id)
		}
	}
	plan.QuotaURR = gy.QuotaURRBase
	plan.Quotas = append(plan.Quotas, plan.Quotas[0])
	if err := validateEstablishment(plan); err == nil {
		t.Fatal("accepted duplicate quota declaration")
	}
	if err := client.UpdateQuotas(context.Background(), &Session{CPSEID: 1, UPSEID: 1}, plan.Quotas); err == nil || err == ErrNotAssociated {
		t.Fatalf("duplicate update reached transport: %v", err)
	}
}
