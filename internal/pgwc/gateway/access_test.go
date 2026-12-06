package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Loopback addresses of the access peers. Bearer procedures and Echo go to
// port 2123, so every peer needs its own address.
var (
	testSGWAddr  = netip.MustParseAddr("127.67.0.1")
	testEPDGAddr = netip.MustParseAddr("127.67.0.2")
	testPGWAddr  = netip.MustParseAddr("127.67.0.3")
	testTWANAddr = netip.MustParseAddr("127.67.0.4")
)

// fakeAccessPeer is an SGW, ePDG or TWAN as the PGW sees it: it answers
// Echo and the PGW-initiated bearer procedures with the instances of its
// access, and records what it was asked.
type fakeAccessPeer struct {
	profile  accessProfile
	userIP   netip.Addr
	mu       sync.Mutex
	recovery uint8
	nextEBI  uint8
	requests []gtpv2.Message
	refuse   map[uint8]uint8 // message type -> cause
	// pgwTEID maps the peer's control TEID of a PDN connection to the PGW's,
	// which every answer to a PGW-initiated request carries.
	pgwTEID map[uint32]uint32
}

func (p *fakeAccessPeer) learnLocked(peerTEID, pgwTEID uint32) {
	if p.pgwTEID == nil {
		p.pgwTEID = make(map[uint32]uint32)
	}
	p.pgwTEID[peerTEID] = pgwTEID
}

func (p *fakeAccessPeer) handle(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, request.Clone())
	reply := func(messageType uint8, ies ...gtpv2.IE) *gtpv2.Message {
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: p.pgwTEID[request.Header.TEID]}, IEs: ies}
	}
	if cause, refused := p.refuse[request.Header.MessageType]; refused {
		responseType, _ := gtptransport.ExpectedResponseType(request.Header.MessageType)
		return reply(responseType, gtpv2.NewCauseIE(cause, 0)), nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageEchoRequest:
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(p.recovery)}}, nil
	case gtpv2.MessageCreateBearerRequest:
		contextIE, ok := request.Find(gtpv2.IEBearerContext, 0)
		if !ok {
			return nil, fmt.Errorf("fake %s: no bearer context", p.profile.access)
		}
		children, _ := contextIE.Children()
		localIE, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, p.profile.bearerLocalUser)
		if !ok {
			return nil, fmt.Errorf("fake %s: no PGW user F-TEID at instance %d", p.profile.access, p.profile.bearerLocalUser)
		}
		local, err := localIE.FTEID()
		if err != nil || local.InterfaceType != p.profile.localUser {
			return nil, fmt.Errorf("fake %s: PGW user F-TEID type %d", p.profile.access, local.InterfaceType)
		}
		p.nextEBI++
		ebi := 5 + p.nextEBI
		ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
		remote, _ := gtpv2.NewFTEIDIE(p.profile.bearerPeerUser, gtpv2.FTEID{InterfaceType: p.profile.peerUser, TEID: 0x4400 + uint32(ebi), IPv4: p.userIP})
		echoed, _ := gtpv2.NewFTEIDIE(p.profile.bearerEchoPGW, local)
		grouped, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), remote, echoed)
		return reply(gtpv2.MessageCreateBearerResponse, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), grouped), nil
	case gtpv2.MessageUpdateBearerRequest:
		contextIE, _ := request.Find(gtpv2.IEBearerContext, 0)
		children, _ := contextIE.Children()
		ebiIE, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		grouped, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
		return reply(gtpv2.MessageUpdateBearerResponse, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), grouped), nil
	case gtpv2.MessageDeleteBearerRequest:
		if linked, ok := request.Find(gtpv2.IEEBI, 0); ok {
			return reply(gtpv2.MessageDeleteBearerResponse, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), linked), nil
		}
		ebiIE, _ := request.Find(gtpv2.IEEBI, 1)
		ebiIE.Instance = 0
		grouped, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
		return reply(gtpv2.MessageDeleteBearerResponse, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), grouped), nil
	}
	return nil, fmt.Errorf("fake %s: unexpected message %d", p.profile.access, request.Header.MessageType)
}

func (p *fakeAccessPeer) received(messageType uint8) []gtpv2.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []gtpv2.Message
	for _, request := range p.requests {
		if request.Header.MessageType == messageType {
			out = append(out, request)
		}
	}
	return out
}

type accessHarness struct {
	t       *testing.T
	ctx     context.Context
	gateway *Gateway
	plane   *fakeUserPlane
	pools   map[string]*ipam.Pool
	clients map[session.Access]*gtptransport.Endpoint
	peers   map[session.Access]*fakeAccessPeer
}

func newAccessHarness(t *testing.T, mutate func(*Config)) *accessHarness {
	t.Helper()
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 100 * time.Millisecond
	transport.MaxRetransmits = 1
	internet, err := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 100)
	if err != nil {
		t.Fatal(err)
	}
	ims, err := ipam.New(netip.MustParsePrefix("10.91.0.0/24"), netip.MustParseAddr("10.91.0.1"), 100)
	if err != nil {
		t.Fatal(err)
	}
	dns := []netip.Addr{netip.MustParseAddr("10.250.70.1"), netip.MustParseAddr("10.250.70.2")}
	config := Config{
		S5Listen: netip.AddrPortFrom(testPGWAddr, 0), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{testSGWAddr}, AllowedEPDG: []netip.Addr{testEPDGAddr},
		APNProfiles: []APNProfile{
			{APN: "internet", Pool: internet, DNSIPv4: dns, IPv4LinkMTU: 1400},
			{APN: "ims", Pool: ims, DNSIPv4: dns, PCSCFIPv4: []netip.Addr{netip.MustParseAddr("10.250.80.1")}, IPv4LinkMTU: 1400},
		},
		RecoveryCounter: 3, ProcedureTimeout: time.Second, BearerProcedureTimeout: time.Second,
		SubscriberSalt: []byte("access-test"), Transport: transport, EchoInterval: -1,
		OnEvent: func(e Event) { t.Logf("%s %s %s: %s", e.Severity, e.Procedure, e.Peer, e.Message) },
	}
	if mutate != nil {
		mutate(&config)
	}
	plane := &fakeUserPlane{}
	gateway, err := New(config, session.NewStoreWithLimit(100), nil, plane)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &accessHarness{t: t, ctx: ctx, gateway: gateway, plane: plane, pools: map[string]*ipam.Pool{"internet": internet, "ims": ims},
		clients: map[session.Access]*gtptransport.Endpoint{}, peers: map[session.Access]*fakeAccessPeer{}}
	listen := map[session.Access]netip.Addr{session.AccessS5: testSGWAddr, session.AccessS2b: testEPDGAddr}
	if len(config.AllowedTWAN) > 0 {
		listen[session.AccessS2a] = testTWANAddr
	}
	for access, address := range listen {
		peer := &fakeAccessPeer{profile: profileOf(access), userIP: netip.AddrFrom4([4]byte{10, 210, 0, 11 + byte(len(h.peers))}), recovery: 1}
		client, err := gtptransport.Listen(netip.AddrPortFrom(address, 2123), peer.handle, transport)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		h.clients[access], h.peers[access] = client, peer
		go func() { _ = client.Serve(ctx) }()
	}
	go func() { _ = gateway.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = gateway.Close()
		for _, client := range h.clients {
			_ = client.Close()
		}
	})
	return h
}

// do sends a request from the access peer of one access to the PGW.
func (h *accessHarness) do(access session.Access, request gtpv2.Message) gtpv2.Message {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(h.ctx, 3*time.Second)
	defer cancel()
	// Process a Create Session response before answering a subsequent bearer
	// request for the new peer TEID. The transport dispatches transactions
	// and incoming requests on independent goroutines.
	peer := h.peers[access]
	if request.Header.MessageType == gtpv2.MessageCreateSessionRequest {
		peer.mu.Lock()
		defer peer.mu.Unlock()
	}
	response, err := h.clients[access].Do(ctx, h.gateway.S5Addr(), request)
	if err != nil {
		h.t.Fatal(err)
	}
	if request.Header.MessageType == gtpv2.MessageCreateSessionRequest {
		sender, senderOK := request.Find(gtpv2.IEFTEID, 0)
		pgw, pgwOK := response.Find(gtpv2.IEFTEID, 1)
		if senderOK && pgwOK {
			s, _ := sender.FTEID()
			p, _ := pgw.FTEID()
			peer.learnLocked(s.TEID, p.TEID)
		}
	}
	return response
}

// createRequest builds a Create Session Request as the access peer of one
// access sends it: S5 from an SGW, S2b from an ePDG with RAT type WLAN and
// APCO, S2a from a TWAN.
func (h *accessHarness) createRequest(access session.Access, apn string, ebi uint8, controlTEID uint32) gtpv2.Message {
	h.t.Helper()
	profile := profileOf(access)
	peerIP := map[session.Access]netip.Addr{session.AccessS5: testSGWAddr, session.AccessS2b: testEPDGAddr, session.AccessS2a: testTWANAddr}[access]
	imsi, _ := gtpv2.NewIMSIIE("001010123456789")
	apnIE, _ := gtpv2.NewAPNIE(apn)
	pdnType, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
	paa, _ := gtpv2.NewPAAIPv4IE(0, netip.IPv4Unspecified())
	control, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: profile.peerControl, TEID: controlTEID, IPv4: peerIP})
	ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 5, 8, 0, 0, 0, 0)
	user, _ := gtpv2.NewFTEIDIE(profile.createPeerUser, gtpv2.FTEID{InterfaceType: profile.peerUser, TEID: controlTEID + 0x100, IPv4: h.peers[access].userIP})
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, qos, user)
	rat := gtpv2.RATTypeEUTRAN
	if access.NonThreeGPP() {
		rat = gtpv2.RATTypeWLAN
	}
	ambr, _ := gtpv2.NewAMBRIE(0, 50_000_000, 100_000_000)
	ies := []gtpv2.IE{imsi, apnIE, {Type: gtpv2.IERATType, Value: []byte{rat}}, pdnType, paa, ambr, control, bearer, gtpv2.NewRecoveryIE(h.peers[access].recovery)}
	request := gtpv2.PCO{Extension: true, Containers: []gtpv2.PCOContainer{{ID: gtpv2.PCOContainerPCSCFIPv4}, {ID: gtpv2.PCOContainerDNSServerIPv4}}}
	if access == session.AccessS2b {
		apco, _ := gtpv2.NewAPCOIE(0, request)
		ies = append(ies, apco)
	} else {
		pco, _ := gtpv2.NewPCOIE(0, request)
		ies = append(ies, pco)
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}, IEs: ies}
}

func (h *accessHarness) sessionFor(apn string) session.Session {
	h.t.Helper()
	for _, s := range h.gateway.Sessions() {
		if s.APN == apn {
			return s
		}
	}
	h.t.Fatalf("no %s PDN connection", apn)
	return session.Session{}
}

func responseFTEID(t *testing.T, ies []gtpv2.IE, instance uint8) gtpv2.FTEID {
	t.Helper()
	ie, ok := gtpv2.FindIE(ies, gtpv2.IEFTEID, instance)
	if !ok {
		t.Fatalf("F-TEID instance %d missing", instance)
	}
	f, err := ie.FTEID()
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func bearerChildren(t *testing.T, m gtpv2.Message) []gtpv2.IE {
	t.Helper()
	ie, ok := m.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		t.Fatal("bearer context missing")
	}
	children, err := ie.Children()
	if err != nil {
		t.Fatal(err)
	}
	return children
}
