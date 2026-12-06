package s6b

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
)

func TestS6bAuthorizationAndTerminationOverDiameter(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "aaa.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String()}
	server := sm.New(&sm.Settings{OriginHost: "aaa.test", OriginRealm: "test", ProductName: "test AAA"})
	const id = "pgw.test;1;1"
	nai, err := permanentNAI("001010000000001", "00101")
	if err != nil || nai != "001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org" {
		t.Fatal("home NAI")
	}
	if _, err := permanentNAI("999990000000001", "00101"); !errors.Is(err, gateway.ErrAccessDenied) {
		t.Fatal("foreign IMSI accepted")
	}
	requests := make(chan *diam.Message, 8)
	handler := func(c diam.Conn, m *diam.Message) {
		requests <- m
		result := uint32(diam.Success)
		if textAVP(m, avp.ServiceSelection) == "refused" {
			result = diam.AuthorizationRejected
		}
		ans := m.Answer(result)
		ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(textAVP(m, avp.SessionID))))
		ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
		ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
		if m.Header.CommandCode == diam.AA {
			ans.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
			ans.NewAVP(avp.AuthRequestType, avp.Mbit, 0, datatype.Enumerated(authorizeOnly))
			switch textAVP(m, avp.ServiceSelection) {
			case "missing-feature":
			case "no-gtp-feature":
				ans.NewAVP(avp.MIP6FeatureVector, avp.Mbit, 0, datatype.Unsigned64(0))
			default:
				ans.NewAVP(avp.MIP6FeatureVector, avp.Mbit, 0, datatype.Unsigned64(gtpv2Supported))
			}
		}
		ans.WriteTo(c)
	}
	for _, code := range []uint32{diam.AA, diam.SessionTermination} {
		server.HandleIdx(diam.CommandIndex{AppID: application, Code: code, Request: true}, diam.HandlerFunc(handler))
	}
	go diam.Serve(l, server)
	a := gx.NewAssociation(cfg, application, "s6b", []uint32{diam.AA, diam.SessionTermination}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx) }()
	defer func() { cancel(); <-done }()
	for !a.Ready() {
		select {
		case <-ctx.Done():
			t.Fatal("S6b CER/CEA timed out")
		case <-time.After(5 * time.Millisecond):
		}
	}
	ip := netip.MustParseAddr("192.0.2.9")
	for _, tc := range []struct {
		apn  string
		want error
	}{{"ims", nil}, {"refused", gateway.ErrAccessDenied}, {"missing-feature", nil}, {"no-gtp-feature", invalidAnswer}} {
		err := aa(ctx, a, id, nai, tc.apn, ip)
		if !errors.Is(err, tc.want) {
			select {
			case report := <-server.ErrorReports():
				t.Logf("AAA decoder: %v", report.Error)
			default:
			}
			t.Fatalf("AA for %s: %v", tc.apn, err)
		}
		m := <-requests
		if m.Header.ApplicationID != application || m.AVP[0].Code != avp.SessionID || textAVP(m, avp.DestinationHost) != "aaa.test" || textAVP(m, avp.UserName) != nai || textAVP(m, avp.ServiceSelection) != tc.apn || number(m, avp.AuthRequestType) != authorizeOnly {
			t.Fatal("AAR registration fields")
		}
		agent := one(m, avp.MIP6AgentInfo)
		g, ok := agent.Data.(*diam.GroupedAVP)
		if !ok || len(g.AVP) != 2 || g.AVP[0].Code != avp.MIPHomeAgentAddress || !net.IP(g.AVP[0].Data.(datatype.Address)).Equal(net.IP(ip.AsSlice())) {
			t.Fatal("AAR PGW identity")
		}
	}
	if err := terminate(ctx, a, id, nai, gateway.AccessUserMoved); err != nil {
		t.Fatal(err)
	}
	m := <-requests
	if m.Header.CommandCode != diam.SessionTermination || textAVP(m, avp.UserName) != nai || number(m, avp.TerminationCause) != 7 {
		t.Fatal("STR did not identify the moved user and session")
	}
}
