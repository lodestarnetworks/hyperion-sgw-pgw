package pfcpclient_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// Release Access Bearers buffers every bearer of a PDN in one
// Session Modification (TS 29.244 clause 7.5.4) instead of one per bearer.
func TestDeactivateBearersBuffersEveryBearerInOneRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := rules.NewStore()
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		AccessUserIP: netip.MustParseAddr("127.10.0.1"), CoreUserIP: netip.MustParseAddr("127.20.0.1"),
		AllowedCP: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, StartedAt: time.Unix(1_700_000_000, 0),
		EnterpriseID: 65000, Transport: testTransportConfig(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serve(t, ctx, server.Serve)
	client, err := pfcpclient.New(pfcpclient.Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		Remote: server.LocalAddr(), StartedAt: time.Unix(1_700_000_100, 0),
		EnterpriseID: 65000, Transport: testTransportConfig(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	serve(t, ctx, client.Serve)
	opCtx, opCancel := context.WithTimeout(ctx, 3*time.Second)
	defer opCancel()
	if err := client.Associate(opCtx); err != nil {
		t.Fatal(err)
	}
	pfcpSession, err := client.Establish(opCtx, pfcpclient.Establishment{
		CPSEID:        0x1001,
		AccessLocal:   pfcpclient.Tunnel{TEID: 0x1101, IP: netip.MustParseAddr("127.10.0.1")},
		CoreLocal:     pfcpclient.Tunnel{TEID: 0x1201, IP: netip.MustParseAddr("127.20.0.1")},
		CoreRemote:    pfcpclient.Tunnel{TEID: 0x2201, IP: netip.MustParseAddr("127.20.0.2")},
		UplinkBitrate: 10_000_000, DownlinkBitrate: 20_000_000, QCI: 9, ARP: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defaultRules := pfcpclient.RuleIDs{UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1}
	dedicatedRules := pfcpclient.RuleIDs{UplinkPDR: 3, DownlinkPDR: 4, UplinkFAR: 3, DownlinkFAR: 4, QER: 2, URR: 2}
	if err := client.AddBearer(opCtx, &pfcpSession, pfcpclient.BearerPlan{
		Rules:         dedicatedRules,
		AccessLocal:   pfcpclient.Tunnel{TEID: 0x1102, IP: netip.MustParseAddr("127.10.0.1")},
		CoreLocal:     pfcpclient.Tunnel{TEID: 0x1202, IP: netip.MustParseAddr("127.20.0.1")},
		CoreRemote:    pfcpclient.Tunnel{TEID: 0x2202, IP: netip.MustParseAddr("127.20.0.2")},
		UplinkBitrate: 2_000_000, DownlinkBitrate: 3_000_000, QCI: 1, ARP: 2,
	}); err != nil {
		t.Fatal(err)
	}
	for _, bearer := range []struct {
		rules  pfcpclient.RuleIDs
		enodeb uint32
	}{{defaultRules, 0x3301}, {dedicatedRules, 0x3302}} {
		if err := client.ActivateBearer(opCtx, &pfcpSession, bearer.rules, pfcpclient.Tunnel{TEID: bearer.enodeb, IP: netip.MustParseAddr("127.10.0.2")}); err != nil {
			t.Fatal(err)
		}
	}

	before := client.TransportCounters().Sent
	if err := client.DeactivateBearers(opCtx, &pfcpSession, []pfcpclient.RuleIDs{defaultRules, dedicatedRules}); err != nil {
		t.Fatalf("deactivate bearers: %v", err)
	}
	if sent := client.TransportCounters().Sent - before; sent != 1 {
		t.Fatalf("deactivating two bearers sent %d PFCP requests, want 1", sent)
	}
	for _, core := range []uint32{0x1201, 0x1202} {
		_, far, ok := store.Lookup(rules.SourceCore, core)
		if !ok || far.ApplyAction != rules.ActionBuffer|rules.ActionNotifyControlPlane {
			t.Fatalf("downlink FAR for core TEID %#x not buffering: %#v found=%v", core, far, ok)
		}
	}
}
