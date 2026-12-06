package dataplane

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// An S1-U to S1-U indirect forwarding tunnel of an S1-based handover (TS
// 23.401 clause 5.5.1.2.2) carries the source eNodeB's packets and its End
// Marker to the target eNodeB, also when the bearer access-peer guard is on.
// The guard still applies to the bearer's ordinary uplink.
func TestIndirectForwardingTunnelReachesTargetENodeB(t *testing.T) {
	accessIP := netip.MustParseAddr("127.78.0.2")
	coreIP := netip.MustParseAddr("127.78.0.3")
	sourceIP := netip.MustParseAddr("127.78.0.4")
	pgwIP := netip.MustParseAddr("127.78.0.5")
	targetIP := netip.MustParseAddr("127.78.0.6")
	source := listenTestUDP(t, sourceIP)
	defer source.Close()
	target := listenTestUDP(t, targetIP)
	defer target.Close()
	pgw := listenTestUDP(t, pgwIP)
	defer pgw.Close()

	store := rules.NewStore()
	toPGW := rules.FTEID{TEID: 200, IP: pgwIP}
	toSource := rules.FTEID{TEID: 400, IP: sourceIP}
	toTarget := rules.FTEID{TEID: 600, IP: targetIP}
	if _, err := store.Create(rules.Session{
		CPSEID: 1, UPSEID: 2,
		PDRs: map[uint16]rules.PDR{
			1:      {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: accessIP}, FARID: 1, URRIDs: []uint32{1}},
			2:      {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: coreIP}, FARID: 2, URRIDs: []uint32{1}},
			0xf00a: {ID: 0xf00a, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 500, IP: accessIP}, FARID: 0xf000a},
		},
		FARs: map[uint32]rules.FAR{
			1:       {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &toPGW},
			2:       {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &toSource},
			0xf000a: {ID: 0xf000a, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &toTarget},
		},
		QERs: map[uint32]rules.QER{},
		URRs: map[uint32]rules.URR{1: {ID: 1, MeasureVolume: true}},
	}); err != nil {
		t.Fatal(err)
	}
	forwarder, err := Listen(Config{
		Access: netip.AddrPortFrom(accessIP, GTPUPort), Core: netip.AddrPortFrom(coreIP, GTPUPort),
		AllowedAccessPeers: []netip.Addr{sourceIP, targetIP}, AllowedCorePeers: []netip.Addr{pgwIP},
		RequireBearerAccessPeer: true,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- forwarder.Serve(ctx) }()
	defer func() { cancel(); <-serveDone }()

	forwarded := mustGPDU(t, 500, []byte{0x45, 0, 0, 20, 9, 9, 9, 9})
	if _, err := source.WriteToUDPAddrPort(forwarded, forwarder.AccessAddr()); err != nil {
		t.Fatal(err)
	}
	assertForwarded(t, target, 600, uplinkPayload(t, forwarded))

	marker, err := gtpu.Marshal(gtpu.Header{Version: gtpu.Version, ProtocolType: true, MessageType: gtpu.MessageEndMarker, TEID: 500}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.WriteToUDPAddrPort(marker, forwarder.AccessAddr()); err != nil {
		t.Fatal(err)
	}
	_ = target.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 2048)
	n, _, err := target.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatalf("End Marker not relayed: %v", err)
	}
	if header, _, err := gtpu.Parse(buffer[:n]); err != nil || header.MessageType != gtpu.MessageEndMarker || header.TEID != 600 {
		t.Fatalf("relayed %+v %v, want End Marker on TEID 600", header, err)
	}

	// The bearer's uplink still only accepts its own eNodeB.
	before := forwarder.Counters().UnauthorizedPeers
	if _, err := target.WriteToUDPAddrPort(mustGPDU(t, 100, []byte{0x45, 0, 0, 20, 1, 1, 1, 1}), forwarder.AccessAddr()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for forwarder.Counters().UnauthorizedPeers == before {
		if time.Now().After(deadline) {
			t.Fatal("uplink from a foreign eNodeB was not refused")
		}
		time.Sleep(time.Millisecond)
	}
}
