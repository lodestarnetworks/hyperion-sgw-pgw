package gx

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
)

// TestAssociationCarriesAnotherApplication runs the shared plumbing for an
// application other than Gx: SWx (16777265), which the default dictionary
// knows. The client's request is answered and correlated, and the peer's own
// request reaches the handler on the trusted association.
func TestAssociationCarriesAnotherApplication(t *testing.T) {
	const swx, mar, rtr = 16777265, 303, 304
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "aaa.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String()}
	server := sm.New(&sm.Settings{OriginHost: "aaa.test", OriginRealm: "test", ProductName: "test AAA"})
	conns := make(chan diam.Conn, 1)
	server.HandleIdx(diam.CommandIndex{AppID: swx, Code: mar, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		select {
		case conns <- c:
		default:
		}
		answer := m.Answer(diam.Success)
		answer.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(singleValue(m.AVP, avp.SessionID, 0)))
		answer.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
		answer.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		answer.WriteTo(c)
	}))
	go diam.Serve(l, server)

	requests := make(chan bool, 1)
	a := NewAssociation(cfg, swx, "swx: test AAA", []uint32{mar}, map[uint32]RequestHandler{
		rtr: func(a *Association, c diam.Conn, m *diam.Message) {
			requests <- a.Trusted(c, m)
			answer := a.Answer(m, diam.Success)
			answer.WriteTo(c)
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go a.Run(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !a.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("association never opened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	request := a.NewRequest(mar)
	request.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw.test;1;1"))
	request.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	request.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(swx))
	exchange, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	answer, err := a.Exchange(exchange, request)
	if err != nil || uintValue(answer.AVP, avp.ResultCode, 0) != diam.Success {
		t.Fatalf("answer %v, %v", answer, err)
	}
	// The peer sends its own request on the same association.
	c := <-conns
	peerRequest := diam.NewRequest(rtr, swx, nil)
	peerRequest.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw.test;1;1"))
	peerRequest.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
	peerRequest.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	peerRequest.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
	peerRequest.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(swx))
	if _, err := peerRequest.WriteTo(c); err != nil {
		t.Fatal(err)
	}
	select {
	case trusted := <-requests:
		if !trusted {
			t.Fatal("request on the open association from the peer was not trusted")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("peer request never reached its handler")
	}
}
