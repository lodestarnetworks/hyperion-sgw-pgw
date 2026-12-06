package pfcpserver

import (
	"context"
	"net/netip"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gy"
	pgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func chargingEndpoints(t *testing.T) (context.Context, *rules.Store, *pgwclient.Client) {
	t.Helper()
	control := netip.MustParseAddr("127.0.0.1")
	user := netip.MustParseAddr("192.0.2.20")
	bind := netip.AddrPortFrom(control, 0)
	transport := pfcptransport.DefaultConfig()
	store := rules.NewStoreWithLimit(2)
	server, err := New(Config{
		Listen: bind, Advertise: control, AllowedCP: []netip.Addr{control},
		UserIP: user, StartedAt: time.Now(), Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	client, err := pgwclient.New(pgwclient.Config{
		Listen: bind, Advertise: control, Remote: server.LocalAddr(), StartedAt: time.Now(), Transport: transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	if err := client.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	return ctx, store, client
}

// The PGW-C uses the Gy client's grant unchanged over Sxb. TS 29.244,
// clauses 7.5.2 and 7.5.4, provide the establishment and modification of URRs.
func TestGyGrantCreateAndRenewOnSxb(t *testing.T) {
	ctx, store, client := chargingEndpoints(t)
	user := netip.MustParseAddr("192.0.2.20")
	grant := gy.Quota{URRID: gy.QuotaURRBase, RatingGroup: 100, HasVolume: true, HasUplink: true, Uplink: 2000}
	session, err := client.Establish(ctx, pgwclient.Establishment{
		CPSEID: 77, UEIPv4: netip.MustParseAddr("198.51.100.1"),
		Local: pgwclient.Tunnel{TEID: 11, IP: user}, Remote: pgwclient.Tunnel{TEID: 12, IP: netip.MustParseAddr("192.0.2.21")},
		Quotas: []gy.Quota{grant}, QuotaURR: grant.URRID,
	})
	if err != nil {
		t.Fatal(err)
	}
	read := func() rules.QuotaURR {
		t.Helper()
		rule, ok := store.FindByCPSEID(session.CPSEID)
		if !ok || rule.QuotaURRID != grant.URRID || rule.URRID == rule.QuotaURRID || len(rule.QuotaURRs) != 1 {
			t.Fatalf("quota lost in worker rules: %+v", rule)
		}
		return rule.QuotaURRs[0]
	}
	if got := read(); got.Generation != 1 || !got.HasUplinkQuota || got.UplinkQuota != 2000 || got.HasVolumeQuota {
		t.Fatalf("directional grant: %+v", got)
	}
	for i, replacement := range []gy.Quota{
		{URRID: grant.URRID, HasVolume: true, HasTotal: true},
		{URRID: grant.URRID, HasTime: true, TimeSeconds: 30, TimeThreshold: 20},
		{URRID: grant.URRID, Unlimited: true},
	} {
		if err := client.UpdateQuotas(ctx, &session, []gy.Quota{replacement}); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
		got := read()
		if got.Generation != uint64(i+2) || got.HasUplinkQuota || got.HasDownlinkQuota || got.HasVolumeQuota != replacement.HasTotal || got.VolumeQuota != replacement.VolumeTotal || got.HasTimeQuota != replacement.HasTime || got.TimeQuota != replacement.TimeSeconds || got.TimeThreshold != replacement.TimeThreshold {
			t.Fatalf("update %d: %+v", i, got)
		}
	}
	if err := client.Delete(ctx, session); err != nil || store.Count() != 0 {
		t.Fatalf("delete: %v, count %d", err, store.Count())
	}
}

func TestChargedDedicatedBearerCanLeaveAndRejoinPDN(t *testing.T) {
	ctx, store, client := chargingEndpoints(t)
	user := netip.MustParseAddr("192.0.2.20")
	peer := netip.MustParseAddr("192.0.2.21")
	ue := netip.MustParseAddr("198.51.100.1")
	grant := gy.Quota{URRID: gy.QuotaURRBase, RatingGroup: 200, HasVolume: true, HasTotal: true, VolumeTotal: 100}
	plan := pgwclient.Establishment{
		CPSEID: 87, UEIPv4: ue,
		Local: pgwclient.Tunnel{TEID: 11, IP: user}, Remote: pgwclient.Tunnel{TEID: 12, IP: peer},
		Quotas: []gy.Quota{grant},
	}
	if _, err := client.Establish(ctx, plan); err == nil || store.Count() != 0 {
		t.Fatalf("created initial PDN with unreferenced quota: %v", err)
	}
	bearer := pgwclient.BearerPlan{
		QuotaURR: grant.URRID, QCI: 1, ARP: 2,
		Rules: pgwclient.RuleIDs{UplinkPDRs: []uint16{21}, DownlinkPDRs: []uint16{22}, UplinkFAR: 11, DownlinkFAR: 12, QER: 2, URR: 2},
		Local: pgwclient.Tunnel{TEID: 21, IP: user}, Remote: pgwclient.Tunnel{TEID: 22, IP: peer},
		TFT: gtpv2.TrafficFlowTemplate{Operation: gtpv2.TFTOperationCreate, Filters: []gtpv2.PacketFilter{{
			ID: 1, Direction: gtpv2.TFTDirectionBidirectional, Precedence: 10,
			Components: []gtpv2.PacketFilterComponent{{Type: gtpv2.TFTComponentProtocol, Value: []byte{17}}},
		}}},
	}
	plan.AdditionalBearers = []pgwclient.BearerPlan{bearer}
	session, err := client.Establish(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	check := func(attached bool) {
		t.Helper()
		s, ok := store.FindByCPSEID(plan.CPSEID)
		if !ok || len(s.QuotaURRs) != 1 || s.QuotaURRs[0].Generation != 1 || s.UsesQuota(grant.URRID) != attached {
			t.Fatalf("lost grant or changed generation: %+v", s)
		}
		r, ok := store.LookupDownlinkPacket(ue, testTransportPacket(ue, false, 5060, 5061))
		if !ok || r.Default == attached || (r.QuotaURRID == grant.URRID) != attached {
			t.Fatalf("wrong bearer or quota: %+v", r)
		}
	}
	check(true)
	if err := client.RemoveBearer(ctx, &session, bearer.Rules); err != nil {
		t.Fatal(err)
	}
	check(false)
	if err := client.AddBearer(ctx, &session, bearer); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := client.Delete(ctx, session); err != nil {
		t.Fatal(err)
	}
}
