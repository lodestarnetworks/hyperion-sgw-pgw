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

// The SGW-U accepts indirect forwarding tunnels as access-to-access rules
// without QER or URR, leaves the bearer's own rules alone, and removes them
// again (TS 23.401 clause 5.5.1.2.2, TS 29.244 clause 5.2.1).
func TestIndirectForwardingTunnelsInstallAndRemove(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	control := netip.MustParseAddr("127.0.0.1")
	access := netip.MustParseAddr("127.10.0.1")
	store := rules.NewStore()
	server, err := pfcpserver.New(pfcpserver.Config{
		Listen: netip.AddrPortFrom(control, 0), Advertise: control,
		AccessUserIP: access, CoreUserIP: netip.MustParseAddr("127.20.0.1"),
		AllowedCP: []netip.Addr{control}, StartedAt: time.Unix(1_700_000_000, 0), Transport: testTransportConfig(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serve(t, ctx, server.Serve)
	client, err := pfcpclient.New(pfcpclient.Config{
		Listen: netip.AddrPortFrom(control, 0), Advertise: control, Remote: server.LocalAddr(),
		StartedAt: time.Unix(1_700_000_100, 0), Transport: testTransportConfig(),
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
	session, err := client.Establish(opCtx, pfcpclient.Establishment{
		CPSEID:      0x2001,
		AccessLocal: pfcpclient.Tunnel{TEID: 0x1101, IP: access},
		CoreLocal:   pfcpclient.Tunnel{TEID: 0x1201, IP: netip.MustParseAddr("127.20.0.1")},
		CoreRemote:  pfcpclient.Tunnel{TEID: 0x2201, IP: netip.MustParseAddr("127.20.0.2")},
		QCI:         9, ARP: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.ActivateDownlink(opCtx, &session, pfcpclient.Tunnel{TEID: 0x3301, IP: netip.MustParseAddr("127.10.0.2")}); err != nil {
		t.Fatal(err)
	}
	target := netip.MustParseAddr("127.10.0.3")
	tunnels := []pfcpclient.Forwarding{
		{PDR: 0xf00a, FAR: 0xf000a, QCI: 9, Local: pfcpclient.Tunnel{TEID: 0x4401, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x5501, IP: target}},
		{PDR: 0xf00b, FAR: 0xf000b, QCI: 9, Local: pfcpclient.Tunnel{TEID: 0x4402, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x5502, IP: target}},
	}
	if err := client.AddForwarding(opCtx, &session, tunnels); err != nil {
		t.Fatalf("add forwarding: %v", err)
	}
	for _, tunnel := range tunnels {
		pdr, far, ok := store.Lookup(rules.SourceAccess, tunnel.Local.TEID)
		if !ok || far.ApplyAction != rules.ActionForward || far.DestinationInterface != rules.DestinationAccess ||
			far.OuterHeader == nil || far.OuterHeader.TEID != tunnel.Remote.TEID || far.OuterHeader.IP != target ||
			len(pdr.QERIDs) != 0 || len(pdr.URRIDs) != 0 {
			t.Fatalf("forwarding tunnel %#x: pdr=%+v far=%+v found=%v", tunnel.Local.TEID, pdr, far, ok)
		}
	}
	if _, far, ok := store.Lookup(rules.SourceAccess, 0x1101); !ok || far.DestinationInterface != rules.DestinationCore {
		t.Fatalf("bearer uplink changed: %+v found=%v", far, ok)
	}
	if err := client.RemoveForwarding(opCtx, &session, tunnels); err != nil {
		t.Fatalf("remove forwarding: %v", err)
	}
	for _, tunnel := range tunnels {
		if _, _, ok := store.Lookup(rules.SourceAccess, tunnel.Local.TEID); ok {
			t.Fatalf("forwarding tunnel %#x survived removal", tunnel.Local.TEID)
		}
	}
	if _, _, ok := store.Lookup(rules.SourceCore, 0x1201); !ok {
		t.Fatal("removal took the bearer downlink with it")
	}
	mixed := []pfcpclient.Forwarding{{PDR: 0xf00c, FAR: 0xf000c, Local: pfcpclient.Tunnel{TEID: 0x4403, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x5503, IP: netip.MustParseAddr("::1")}}}
	if err := client.AddForwarding(opCtx, &session, mixed); err == nil {
		t.Fatal("accepted a forwarding tunnel across address families")
	}
}
