package epc

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	pgwcgateway "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	pgwcpfcp "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	pgwcsession "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pgwupfcp "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	pgwurules "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// wlanPeer is a synthetic SGW or ePDG: it sends the access's Create
// Session and answers the PGW's Delete Bearer Request.
type wlanPeer struct {
	mu       sync.Mutex
	pgwTEID  uint32
	released []uint8 // causes of Delete Bearer Requests received
}

func (p *wlanPeer) handle(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch request.Header.MessageType {
	case gtpv2.MessageEchoRequest:
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(1)}}, nil
	case gtpv2.MessageDeleteBearerRequest:
		cause, _ := request.Find(gtpv2.IECause, 0)
		linked, _ := request.Find(gtpv2.IEEBI, 0)
		if len(cause.Value) > 0 {
			p.released = append(p.released, cause.Value[0])
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: p.pgwTEID},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), linked}}, nil
	}
	return nil, nil
}

func (p *wlanPeer) causes() []uint8 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]uint8(nil), p.released...)
}

// TestWLANAccessThroughRealPFCP runs the PGW-C with a real PGW-U over PFCP:
// an S2b attach installs the ePDG's S2b-U tunnel on the PGW-U (TS 23.402
// clause 7.2.4), a handover to LTE moves the PGW-U session to the SGW-U
// with the UE address kept (clause 8.2.1), a handover back moves it to the
// ePDG again (clause 8.6.2.1), and the ePDG's release removes it.
func TestWLANAccessThroughRealPFCP(t *testing.T) {
	const enterpriseID uint16 = 65000
	sgwAddr, epdgAddr, pgwcAddr := netip.MustParseAddr("127.118.0.1"), netip.MustParseAddr("127.118.0.2"), netip.MustParseAddr("127.118.0.3")
	pgwcPFCPAddr, pgwuPFCPAddr, pgwuUser := netip.MustParseAddr("127.119.0.1"), netip.MustParseAddr("127.119.0.2"), netip.MustParseAddr("127.120.0.1")
	sgwUser, epdgUser := netip.MustParseAddr("127.121.0.1"), netip.MustParseAddr("127.121.0.2")
	gtpConfig := gtptransport.DefaultConfig()
	gtpConfig.RetransmitTimeout = 50 * time.Millisecond
	gtpConfig.MaxRetransmits = 2
	pfcpConfig := pfcptransport.DefaultConfig()
	pfcpConfig.RetransmitTimeout = 50 * time.Millisecond
	pfcpConfig.MaxRetransmits = 2
	ctx, cancel := context.WithCancel(context.Background())
	var closers []func()
	t.Cleanup(func() {
		cancel()
		for index := len(closers) - 1; index >= 0; index-- {
			closers[index]()
		}
	})
	start := func(serve func(context.Context) error) { go func() { _ = serve(ctx) }() }

	pgwuStore := pgwurules.NewStore()
	pgwuServer, err := pgwupfcp.New(pgwupfcp.Config{
		Listen: netip.AddrPortFrom(pgwuPFCPAddr, 0), Advertise: pgwuPFCPAddr,
		UserIP: pgwuUser, AllowedCP: []netip.Addr{pgwcPFCPAddr}, EnterpriseID: enterpriseID, Transport: pfcpConfig,
	}, pgwuStore)
	if err != nil {
		t.Fatal(err)
	}
	closers = append(closers, func() { _ = pgwuServer.Close() })
	start(pgwuServer.Serve)
	pgwcPFCP, err := pgwcpfcp.New(pgwcpfcp.Config{
		Listen: netip.AddrPortFrom(pgwcPFCPAddr, 0), Advertise: pgwcPFCPAddr,
		Remote: pgwuServer.LocalAddr(), EnterpriseID: enterpriseID, Transport: pfcpConfig,
	})
	if err != nil {
		t.Fatal(err)
	}
	closers = append(closers, func() { _ = pgwcPFCP.Close() })
	start(pgwcPFCP.Serve)
	operation, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	if err := pgwcPFCP.Associate(operation); err != nil {
		t.Fatalf("associate PGW-U: %v", err)
	}
	pool, err := ipam.New(netip.MustParsePrefix("10.93.0.0/24"), netip.MustParseAddr("10.93.0.1"), 100)
	if err != nil {
		t.Fatal(err)
	}
	pgwc, err := pgwcgateway.New(pgwcgateway.Config{
		S5Listen: netip.AddrPortFrom(pgwcAddr, 2123), S5Advertise: pgwcAddr, PGWUUserIP: pgwuUser,
		AllowedSGW: []netip.Addr{sgwAddr}, AllowedEPDG: []netip.Addr{epdgAddr}, APN: "ims",
		APNAMBRUplinkBPS: 100_000_000, APNAMBRDownlinkBPS: 100_000_000,
		ProcedureTimeout: time.Second, SubscriberSalt: []byte("wlan-cups-test"), Transport: gtpConfig,
	}, pgwcsession.NewStore(), pool, pgwcPFCP)
	if err != nil {
		t.Fatal(err)
	}
	closers = append(closers, func() { _ = pgwc.Close() })
	start(pgwc.Serve)

	peers := map[string]*wlanPeer{"sgw": {}, "epdg": {}}
	endpoints := map[string]*gtptransport.Endpoint{}
	for name, address := range map[string]netip.Addr{"sgw": sgwAddr, "epdg": epdgAddr} {
		endpoint, err := gtptransport.Listen(netip.AddrPortFrom(address, 2123), peers[name].handle, gtpConfig)
		if err != nil {
			t.Fatal(err)
		}
		closers = append(closers, func() { _ = endpoint.Close() })
		start(endpoint.Serve)
		endpoints[name] = endpoint
	}
	create := func(name string, control, user gtpv2.FTEID, ebi uint8, ue netip.Addr) gtpv2.Message {
		t.Helper()
		imsi, _ := gtpv2.NewIMSIIE("001010123456789")
		apn, _ := gtpv2.NewAPNIE("ims")
		pdn, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
		paa, _ := gtpv2.NewPAAIPv4IE(0, ue)
		ambr, _ := gtpv2.NewAMBRIE(0, 50_000_000, 50_000_000)
		sender, _ := gtpv2.NewFTEIDIE(0, control)
		ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
		qos, _ := gtpv2.NewBearerQoSIE(0, 5, 8)
		instance, rat := uint8(2), gtpv2.RATTypeEUTRAN
		if name == "epdg" {
			instance, rat = 5, gtpv2.RATTypeWLAN
		}
		userIE, _ := gtpv2.NewFTEIDIE(instance, user)
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, qos, userIE)
		ies := []gtpv2.IE{imsi, apn, {Type: gtpv2.IERATType, Value: []byte{rat}}, pdn, paa, ambr, sender, bearer}
		if ue != netip.IPv4Unspecified() {
			ies = append(ies, gtpv2.NewHandoverIndicationIE())
		}
		response, err := do(ctx, 3*time.Second, endpoints[name], pgwc.S5Addr(), gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}, IEs: ies})
		if err != nil {
			t.Fatal(err)
		}
		if err := accepted(response); err != nil {
			t.Fatalf("%s Create Session: %v", name, err)
		}
		pgwControl, err := findFTEID(response.IEs, 1)
		if err != nil {
			t.Fatal(err)
		}
		peers[name].mu.Lock()
		peers[name].pgwTEID = pgwControl.TEID
		peers[name].mu.Unlock()
		return response
	}
	remote := func() pgwurules.Tunnel {
		t.Helper()
		sessions := pgwuStore.Snapshot()
		if len(sessions) != 1 {
			t.Fatalf("PGW-U holds %d sessions", len(sessions))
		}
		return sessions[0].Remote
	}
	waitCauses := func(name string, want ...uint8) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(peers[name].causes()) < len(want) {
			if time.Now().After(deadline) {
				t.Fatalf("%s got Delete Bearer causes %v, want %v", name, peers[name].causes(), want)
			}
			time.Sleep(10 * time.Millisecond)
		}
		for i, cause := range peers[name].causes() {
			if cause != want[i] {
				t.Fatalf("%s got Delete Bearer causes %v, want %v", name, peers[name].causes(), want)
			}
		}
	}

	// Wi-Fi attach: the PGW-U tunnels downlink to the ePDG.
	epdgControl := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bePDGGTPC, TEID: 0x5001, IPv4: epdgAddr}
	attach := create("epdg", epdgControl, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bUePDGGTPU, TEID: 0x5101, IPv4: epdgUser}, 5, netip.IPv4Unspecified())
	paa, _ := attach.Find(gtpv2.IEPAA, 0)
	ue, err := paa.PAAIPv4()
	if err != nil {
		t.Fatal(err)
	}
	if got := remote(); got.IP != epdgUser || got.TEID != 0x5101 {
		t.Fatalf("PGW-U downlink after Wi-Fi attach: %+v", got)
	}
	local := pgwuStore.Snapshot()[0].Local

	// Handover to LTE through the SGW, keeping the address.
	toLTE := create("sgw", gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: 0x2001, IPv4: sgwAddr},
		gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 0x2101, IPv4: sgwUser}, 6, ue)
	paa, _ = toLTE.Find(gtpv2.IEPAA, 0)
	if kept, _ := paa.PAAIPv4(); kept != ue {
		t.Fatalf("UE address %s after handover to LTE, want %s", kept, ue)
	}
	if got := remote(); got.IP != sgwUser || got.TEID != 0x2101 || pgwuStore.Snapshot()[0].Local != local {
		t.Fatalf("PGW-U after handover to LTE: remote %+v local %+v", got, pgwuStore.Snapshot()[0].Local)
	}
	waitCauses("epdg", gtpv2.CauseAccessChangedTo3GPP)

	// And back to Wi-Fi.
	create("epdg", gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bePDGGTPC, TEID: 0x5002, IPv4: epdgAddr},
		gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bUePDGGTPU, TEID: 0x5102, IPv4: epdgUser}, 5, ue)
	if got := remote(); got.IP != epdgUser || got.TEID != 0x5102 {
		t.Fatalf("PGW-U after handover to Wi-Fi: %+v", got)
	}
	waitCauses("sgw", gtpv2.CauseRATChangedToNon3GPP)
	if pool.Used() != 1 || len(pgwc.Sessions()) != 1 {
		t.Fatalf("%d leases, %d sessions after two handovers", pool.Used(), len(pgwc.Sessions()))
	}

	// The ePDG releases the PDN connection.
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	response, err := do(ctx, 3*time.Second, endpoints["epdg"], pgwc.S5Addr(), gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: pgwc.Sessions()[0].PGWControl.TEID},
		IEs:    []gtpv2.IE{ebi}})
	if err != nil || accepted(response) != nil {
		t.Fatalf("Delete Session: %v, %v", err, accepted(response))
	}
	if len(pgwuStore.Snapshot()) != 0 || pool.Used() != 0 {
		t.Fatalf("after release: %d PGW-U sessions, %d leases", len(pgwuStore.Snapshot()), pool.Used())
	}
}
