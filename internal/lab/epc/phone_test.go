package epc

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// phoneGateway answers the simulated phone in place of all four gateway roles.
type phoneGateway struct {
	address  netip.Addr
	refuse   bool // reject Create Session
	silent   bool // drop user traffic
	rcode    dnsmessage.RCode
	enodeb   atomic.Uint32 // TEID from Modify Bearer
	sessions atomic.Int32
}

var phoneAddress = netip.MustParseAddr("10.78.0.2")

func (g *phoneGateway) control(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	reply := func(kind uint8, more ...gtpv2.IE) (*gtpv2.Message, error) {
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: kind, TEID: phoneMMETEID},
			IEs:    append([]gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}, more...),
		}, nil
	}
	switch request.Header.MessageType {
	case gtpv2.MessageCreateSessionRequest:
		if g.refuse {
			response, _ := reply(gtpv2.MessageCreateSessionResponse)
			response.IEs[0] = gtpv2.NewCauseIE(gtpv2.CauseNoResourcesAvailable, 0)
			return response, nil
		}
		g.sessions.Add(1)
		control, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS11SGWGTPC, 0x100, g.address))
		user, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, 0x200, g.address))
		ebi, _ := gtpv2.NewEBIIE(phoneEBI, 0)
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, user)
		paa, _ := gtpv2.NewPAAIPv4IE(0, phoneAddress)
		return reply(gtpv2.MessageCreateSessionResponse, control, paa, bearer)
	case gtpv2.MessageModifyBearerRequest:
		bearer, err := bearerChildren(request)
		if err != nil {
			return nil, err
		}
		tunnel, err := findFTEID(bearer, 0)
		if err != nil {
			return nil, err
		}
		g.enodeb.Store(tunnel.TEID)
		return reply(gtpv2.MessageModifyBearerResponse)
	default:
		g.sessions.Add(-1)
		return reply(gtpv2.MessageDeleteSessionResponse)
	}
}

func (g *phoneGateway) traffic(conn *net.UDPConn) {
	buffer := make([]byte, 2048)
	for {
		n, peer, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		header, packet, err := gtpu.Parse(buffer[:n])
		if err != nil || header.TEID != 0x200 || g.silent {
			continue
		}
		target := netip.AddrFrom4([4]byte(packet[16:20]))
		if source, protocol, body := ipv4Body(packet); protocol == 1 && source == phoneAddress {
			body = append([]byte(nil), body...)
			body[0], body[2], body[3] = 0, 0, 0
			sum := ipv4HeaderChecksum(body)
			body[2], body[3] = byte(sum>>8), byte(sum)
			_ = sendGPDU(conn, peer, g.enodeb.Load(), ipv4Packet(target, phoneAddress, 1, body))
			continue
		}
		_, _, from, to, query, err := parseIPv4UDP(packet)
		var message dnsmessage.Message
		if err != nil || to != 53 || message.Unpack(query) != nil {
			continue
		}
		message.Header.Response, message.Header.RCode = true, g.rcode
		answer, _ := message.Pack()
		reply, _ := buildIPv4UDP(target, phoneAddress, 53, from, answer)
		_ = sendGPDU(conn, peer, g.enodeb.Load(), reply)
	}
}

func startPhoneGateway(t *testing.T, g *phoneGateway) PhoneConfig {
	t.Helper()
	g.address = netip.MustParseAddr("127.118.0.1")
	control, err := gtptransport.Listen(netip.AddrPortFrom(g.address, 2123), g.control, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	user, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(g.address, 2152)))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = control.Serve(ctx) }()
	go g.traffic(user)
	t.Cleanup(func() { cancel(); control.Close(); user.Close() })
	return PhoneConfig{
		MME: netip.MustParseAddr("127.118.0.2"), ENodeB: netip.MustParseAddr("127.118.0.3"), SGW: g.address,
		APN: "internet", IMSI: "001019999999999", Timeout: time.Second,
	}
}

func TestPhoneUsesItsDataConnection(t *testing.T) {
	g := &phoneGateway{}
	phone, err := AttachPhone(context.Background(), startPhoneGateway(t, g))
	if err != nil {
		t.Fatal(err)
	}
	if phone.Address != phoneAddress {
		t.Errorf("phone address %s", phone.Address)
	}
	if _, err := phone.Ping(context.Background(), netip.MustParseAddr("10.78.0.1"), time.Second); err != nil {
		t.Errorf("ping: %v", err)
	}
	resolver := netip.MustParseAddr("1.1.1.1")
	if _, err := phone.Lookup(context.Background(), resolver, "example.com.", time.Second); err != nil {
		t.Errorf("lookup: %v", err)
	}
	if err := phone.Detach(); err != nil || g.sessions.Load() != 0 {
		t.Errorf("detach: %v, %d sessions left", err, g.sessions.Load())
	}
}

func TestAnInterruptedPhoneStillReleasesItsSession(t *testing.T) {
	g := &phoneGateway{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	phone, err := AttachPhone(ctx, startPhoneGateway(t, g))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := phone.Ping(ctx, netip.MustParseAddr("10.78.0.1"), time.Second); err == nil {
		t.Error("went on after the interruption")
	}
	if err := phone.Detach(); err != nil || g.sessions.Load() != 0 {
		t.Errorf("detach: %v, %d sessions left", err, g.sessions.Load())
	}
}

func TestPhoneReportsWhatFailed(t *testing.T) {
	t.Run("attach", func(t *testing.T) {
		g := &phoneGateway{refuse: true}
		if _, err := AttachPhone(context.Background(), startPhoneGateway(t, g)); err == nil || !strings.Contains(err.Error(), "Create Session") {
			t.Fatalf("error %v", err)
		}
	})
	t.Run("traffic", func(t *testing.T) {
		g := &phoneGateway{silent: true}
		phone, err := AttachPhone(context.Background(), startPhoneGateway(t, g))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := phone.Ping(context.Background(), netip.MustParseAddr("10.78.0.1"), 50*time.Millisecond); err == nil {
			t.Error("ping succeeded without an answer")
		}
		if err := phone.Detach(); err != nil || g.sessions.Load() != 0 {
			t.Errorf("detach: %v, %d sessions left", err, g.sessions.Load())
		}
	})
	t.Run("name server", func(t *testing.T) {
		g := &phoneGateway{rcode: dnsmessage.RCodeRefused}
		phone, err := AttachPhone(context.Background(), startPhoneGateway(t, g))
		if err != nil {
			t.Fatal(err)
		}
		defer phone.Detach()
		if _, err := phone.Lookup(context.Background(), netip.MustParseAddr("1.1.1.1"), "example.com.", time.Second); err == nil || !strings.Contains(err.Error(), "Refused") {
			t.Errorf("error %v", err)
		}
	})
}
