package gateway

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/radiusacct"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/radius"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// radiusObserver feeds the gateway's charging observers into RADIUS
// accounting, as cmd/pgw-c does.
type radiusObserver struct{ manager *radiusacct.Manager }

func (o radiusObserver) PDNStarted(pdn PDNCharging, ids identity.Identities) {
	o.manager.Started(radiusacct.PDN{ID: pdn.ID, CPSEID: pdn.CPSEID, ChargingID: pdn.ChargingID, APN: pdn.APN,
		SubscriberKey: pdn.SubscriberKey, Started: pdn.Started}, ids)
}

func (o radiusObserver) PDNEnded(cpSEID uint64) { o.manager.Ended(cpSEID, radius.TerminateUserRequest) }

type noUsage struct{}

func (noUsage) QueryUsage(context.Context, uint64) error { return nil }

// Real PGW-C procedures must send exactly the committed PDN's Start and
// Stop to an RFC 2866 collector, including when no identity is exportable.
// Ported from the Start/Stop-only client: the collector form of this
// branch's accounting keeps its four attributes.
func TestPDNLifecycleRadiusOnWire(t *testing.T) {
	svc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	secret := []byte("fixture shared secret")
	client, err := radius.NewClient(radius.ClientConfig{Servers: []radius.Server{{Address: svc.LocalAddr().(*net.UDPAddr).AddrPort(), Secret: secret}},
		Timeout: time.Second, Attempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accounting, err := radiusacct.Open(radiusacct.Config{Client: client, NASIdentifier: "core-a", SessionOnly: true,
		SessionKey: []byte("fixture pseudonym salt")}, noUsage{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { accounting.Run(ctx); close(done) }()
	defer func() { cancel(); <-done; accounting.Close() }()
	pool, err := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 10)
	if err != nil {
		t.Fatal(err)
	}
	g, err := New(Config{ChargingObservers: []ChargingObserver{radiusObserver{accounting}}, S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"), AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		APN: "lodestartest", ProcedureTimeout: time.Second, SubscriberSalt: []byte("unit-test-salt"), Transport: gtptransport.DefaultConfig()}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	peer := netip.MustParseAddrPort("127.0.0.1:2123")
	response := g.createSession(context.Background(), peer, makeCreateRequest(t, peer.Addr()))
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create failed")
	}
	row := g.Sessions()[0]
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: row.SGWControl.TEID, IPv4: row.SGWControl.IP})
	ebi, _ := gtpv2.NewEBIIE(0, row.EBI)
	deletion := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: row.PGWControl.TEID}, IEs: []gtpv2.IE{ebi, sender}}
	if responseCause(t, *g.deleteSession(context.Background(), peer, deletion)) != gtpv2.CauseRequestAccepted {
		t.Fatal("delete failed")
	}
	if responseCause(t, *g.deleteSession(context.Background(), peer, deletion)) != gtpv2.CauseContextNotFound {
		t.Fatal("duplicate delete unexpectedly found PDN")
	}
	sid := ""
	for _, status := range []uint32{1, 2} {
		dat := make([]byte, 4096)
		_ = svc.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := svc.ReadFromUDP(dat)
		if err != nil {
			t.Fatal(err)
		}
		p := dat[:n]
		if n < 20 || p[0] != 4 || int(binary.BigEndian.Uint16(p[2:4])) != n {
			t.Fatal("invalid accounting request")
		}
		material := bytes.Clone(p)
		clear(material[4:20])
		want := md5.Sum(append(material, secret...))
		if !bytes.Equal(p[4:20], want[:]) {
			t.Fatal("invalid request authenticator")
		}
		attrs := map[byte][]byte{}
		for a := p[20:]; len(a) > 0; a = a[int(a[1]):] {
			if len(a) < 2 || a[1] < 2 || int(a[1]) > len(a) {
				t.Fatal("invalid attribute")
			}
			if _, dup := attrs[a[0]]; dup {
				t.Fatal("duplicate attribute")
			}
			attrs[a[0]] = a[2:a[1]]
		}
		if len(attrs) != 4 || string(attrs[32]) != "core-a" || len(attrs[40]) != 4 || binary.BigEndian.Uint32(attrs[40]) != status || len(attrs[44]) != 32 || len(attrs[55]) != 4 {
			t.Fatalf("unexpected Start/Stop attributes for %d", status)
		}
		if sid != "" && string(attrs[44]) != sid {
			t.Fatal("Stop ID differs from Start")
		}
		sid = string(attrs[44])
		reply := []byte{5, p[1], 0, 20}
		digest := md5.Sum(append(append(bytes.Clone(reply), p[4:20]...), secret...))
		if _, err = svc.WriteToUDP(append(reply, digest[:]...), addr); err != nil {
			t.Fatal(err)
		}
	}
	_ = svc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	if _, _, err := svc.ReadFromUDP(make([]byte, 4096)); err == nil {
		t.Fatal("duplicate Stop queued")
	}
}
