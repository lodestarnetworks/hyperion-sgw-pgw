package gateway_test

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type arpQoSPlane struct{ gateway.UserPlane }

func (arpQoSPlane) Establish(_ context.Context, p pfcpclient.Establishment) (pfcpclient.Session, error) {
	return pfcpclient.Session{CPSEID: p.CPSEID, UPSEID: p.CPSEID}, nil
}
func (arpQoSPlane) UpdateBearerQoS(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, uint8, uint8, bool, bool, uint64, uint64, ...pfcpclient.Bitrate) error {
	return nil
}

// Check the first octet as literal wire data, without consulting the gateway codec.
func assertWireARP(t *testing.T, m gtpv2.Message, wanted byte) {
	t.Helper()
	standalone, ok := m.Find(gtpv2.IEARP, 0)
	children := mustBearerChildren(t, m)
	qos, hasQoS := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
	if !ok || !hasQoS || len(qos.Value) < 22 || len(standalone.Value) != 1 || standalone.Value[0] != wanted || qos.Value[0] != wanted {
		t.Fatalf("wrong ARP in %d, want %#x, standalone=%x QoS=%x", m.Header.MessageType, wanted, standalone.Value, qos.Value)
	}
}
func readPeerWire(t *testing.T, conn *net.UDPConn) (gtpv2.Message, []byte) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 65535)
	n, _, err := conn.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	m, err := gtpv2.ParseMessage(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	return m, buf[:n]
}
func writePeerWire(t *testing.T, conn *net.UDPConn, addr netip.AddrPort, m gtpv2.Message) {
	t.Helper()
	buf, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conn.WriteToUDPAddrPort(buf, addr); err != nil {
		t.Fatal(err)
	}
}
func copyARPFields(m *gtpv2.Message, source gtpv2.Message) error {
	arp, ok := source.Find(gtpv2.IEARP, 0)
	if !ok {
		return fmt.Errorf("missing test ARP")
	}
	from, err := mustBearerChildrenNoTest(source)
	if err != nil {
		return err
	}
	qos, ok := gtpv2.FindIE(from, gtpv2.IEBearerQoS, 0)
	if !ok {
		return fmt.Errorf("missing test Bearer QoS")
	}
	to, err := mustBearerChildrenNoTest(*m)
	if err != nil {
		return err
	}
	ctx, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, gtpv2.UpsertIE(to, qos)...)
	if err == nil {
		m.Upsert(ctx)
		m.Upsert(arp)
	}
	return err
}
func TestTwoMMEPeerARPRelay(t *testing.T) {
	ip := netip.MustParseAddr
	mmeIPs := []netip.Addr{ip("127.92.0.1"), ip("127.92.0.2")}
	pgwIP := ip("127.92.0.3")
	rawS5 := make(chan gtpv2.Message, 16)
	scriptedPGW := &fakePGW{controlIP: pgwIP, userIP: ip("127.92.0.4"), controlTEID: 0x10000, userTEID: 0x20000}
	pgw, err := gtptransport.Listen(netip.AddrPortFrom(pgwIP, 0), func(ctx context.Context, peer netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		reply, err := scriptedPGW.handle(ctx, peer, m)
		if err != nil {
			return nil, err
		}
		if m.Header.MessageType == gtpv2.MessageCreateSessionRequest {
			if err := copyARPFields(reply, m); err != nil {
				return nil, err
			}
			rawS5 <- m
		}
		return reply, nil
	}, testGTPTransport())
	if err != nil {
		t.Fatal(err)
	}
	store := session.NewStore()
	sg, err := gateway.New(gateway.Config{
		S11Listen: netip.MustParseAddrPort("127.92.0.5:0"), S11Advertise: ip("127.92.0.5"),
		S5Listen: netip.MustParseAddrPort("127.92.0.6:0"), S5Advertise: ip("127.92.0.6"),
		PGWControl: pgw.LocalAddr(), SGWUAccessIP: ip("127.92.0.7"), SGWUCoreIP: ip("127.92.0.8"),
		AllowedMME: mmeIPs, InvertedMMEARP: []netip.Addr{mmeIPs[1]}, SubscriberSalt: []byte("test"),
		ProcedureTimeout: time.Second, Transport: testGTPTransport(),
	}, store, arpQoSPlane{})
	if err != nil {
		pgw.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	stopped := make(chan struct{}, 2)
	go func() { pgw.Serve(ctx); stopped <- struct{}{} }()
	go func() { sg.Serve(ctx); stopped <- struct{}{} }()
	defer func() { cancel(); <-stopped; <-stopped }()
	for i, mmeIP := range mmeIPs {
		conn := listenUDP(t, mmeIP, 2123)
		defer conn.Close()
		for n, standardBits := range []byte{0x08, 0x09, 0x48, 0x49, 0x61} {
			// Internal and S5 wire are legacy. Peer zero inherits that convention;
			// peer one sends and receives 3GPP. Only the PCI and PVI bits differ.
			internal := standardBits ^ 0x41
			wireARP := internal
			if i == 1 {
				wireARP = standardBits
			}
			ebi := uint8(5 + n + i*5)
			request := createSessionRequest(t, mmeIP, 0x30000+uint32(ebi), ebi)
			imsi, _ := gtpv2.NewIMSIIE(fmt.Sprintf("0010101234567%02d", ebi))
			request.Upsert(imsi)
			request.Header.SequenceNumber = uint32(0x4000 + n)
			arp, _ := gtpv2.NewARPIE(0, 2, false, false)
			arp.Value[0] = wireARP
			request.Upsert(arp)
			qos, _ := gtpv2.NewBearerQoSIE(0, 9, 2)
			qos.Value[0] = wireARP
			grouped, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, gtpv2.UpsertIE(mustBearerChildren(t, request), qos)...)
			request.Upsert(grouped)
			writePeerWire(t, conn, sg.S11Addr(), request)
			response, originalWire := readPeerWire(t, conn)
			assertAccepted(t, response)
			assertWireARP(t, response, wireARP)
			var s5 gtpv2.Message
			select {
			case s5 = <-rawS5:
			case <-ctx.Done():
				t.Fatal("missing actual S5 request")
			}
			assertWireARP(t, s5, internal)
			// An identical sequence from each MME must receive its own cached encoding.
			writePeerWire(t, conn, sg.S11Addr(), request)
			_, duplicate := readPeerWire(t, conn)
			if !bytes.Equal(originalWire, duplicate) {
				t.Fatal("cached S11 response changed")
			}
			s11TEID := mustFTEID(t, response.IEs, 0).TEID
			s5TEID := mustFTEID(t, s5.IEs, 0).TEID
			update := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: s5TEID}}
			// Deliberately change the flags, so replay of the create values cannot pass.
			qos.Value[0] = internal ^ 0x40
			arp.Value[0] = internal ^ 0x40
			eb, _ := gtpv2.NewEBIIE(ebi, 0)
			grouped, _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, eb, qos)
			update.IEs = []gtpv2.IE{grouped, arp}
			type result struct {
				m   gtpv2.Message
				err error
			}
			done := make(chan result, 1)
			go func() { m, err := pgw.Do(ctx, sg.S5Addr(), update); done <- result{m, err} }()
			forwarded, _ := readPeerWire(t, conn)
			assertWireARP(t, forwarded, wireARP^0x40)
			forwarded.Header.MessageType = gtpv2.MessageUpdateBearerResponse
			forwarded.Header.TEID = s11TEID
			forwarded.Upsert(gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
			fields := gtpv2.UpsertIE(mustBearerChildren(t, forwarded), gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
			resultGroup, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, fields...)
			forwarded.Upsert(resultGroup)
			writePeerWire(t, conn, sg.S11Addr(), forwarded)
			res := <-done
			if res.err != nil {
				t.Fatal(res.err)
			}
			assertAccepted(t, res.m)
			assertWireARP(t, res.m, internal^0x40)
			current, ok := store.FindByS11TEID(s11TEID)
			b := current.Bearers[ebi]
			if !ok || b.PreemptionCapable != ((internal^0x40)&0x40 != 0) || b.PreemptionVulnerable != (internal&1 != 0) {
				t.Fatal("wrong semantic ARP in SGW-C state")
			}
		}
	}
	s11, _ := sg.TransportCounters()
	if s11.CacheHits != 10 {
		t.Fatalf("cached S11 response count = %d, want 10", s11.CacheHits)
	}
}
