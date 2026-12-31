package dataplane

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// An eNodeB subnet admits a radio whose address was never configured. With the
// bearer access-peer guard on, a bearer still accepts packets only from the
// eNodeB it was set up with.
func TestAccessSubnetAdmitsUnlistedENodeB(t *testing.T) {
	accessIP := netip.MustParseAddr("127.79.0.2")
	coreIP := netip.MustParseAddr("127.79.0.3")
	pgwIP := netip.MustParseAddr("127.79.0.5")
	enb := listenTestUDP(t, netip.MustParseAddr("127.79.1.20"))
	defer enb.Close()
	neighbour := listenTestUDP(t, netip.MustParseAddr("127.79.1.21"))
	defer neighbour.Close()
	outsider := listenTestUDP(t, netip.MustParseAddr("127.79.2.20"))
	defer outsider.Close()
	pgw := listenTestUDP(t, pgwIP)
	defer pgw.Close()

	store := rules.NewStore()
	toPGW := rules.FTEID{TEID: 200, IP: pgwIP}
	toENB := rules.FTEID{TEID: 400, IP: netip.MustParseAddr("127.79.1.20")}
	if _, err := store.Create(rules.Session{
		CPSEID: 1, UPSEID: 2,
		PDRs: map[uint16]rules.PDR{
			1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: accessIP}, FARID: 1, URRIDs: []uint32{1}},
			2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: coreIP}, FARID: 2, URRIDs: []uint32{1}},
		},
		FARs: map[uint32]rules.FAR{
			1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &toPGW},
			2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &toENB},
		},
		QERs: map[uint32]rules.QER{},
		URRs: map[uint32]rules.URR{1: {ID: 1, MeasureVolume: true}},
	}); err != nil {
		t.Fatal(err)
	}
	forwarder, err := Listen(Config{
		Access: netip.AddrPortFrom(accessIP, GTPUPort), Core: netip.AddrPortFrom(coreIP, GTPUPort),
		AllowedAccessSubnets: []netip.Prefix{netip.MustParsePrefix("127.79.1.0/24")}, AllowedCorePeers: []netip.Addr{pgwIP},
		RequireBearerAccessPeer: true,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveDone := make(chan error, 1)
	go func() { serveDone <- forwarder.Serve(ctx) }()
	defer func() { cancel(); <-serveDone }()

	uplink := mustGPDU(t, 100, []byte{0x45, 0, 0, 20, 7, 7, 7, 7})
	for name, sender := range map[string]*net.UDPConn{"another host in the subnet": neighbour, "a host outside the subnet": outsider} {
		before := forwarder.Counters().UnauthorizedPeers
		if _, err := sender.WriteToUDPAddrPort(uplink, forwarder.AccessAddr()); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(time.Second)
		for forwarder.Counters().UnauthorizedPeers == before {
			if time.Now().After(deadline) {
				t.Fatalf("uplink from %s was not refused", name)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if _, err := enb.WriteToUDPAddrPort(uplink, forwarder.AccessAddr()); err != nil {
		t.Fatal(err)
	}
	assertForwarded(t, pgw, 200, uplinkPayload(t, uplink))
}
