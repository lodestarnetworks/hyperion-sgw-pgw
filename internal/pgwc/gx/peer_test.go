package gx

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestPrivatePCRFReleasesOrphanAfterRestart(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String()}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "test PCRF"})
	var attempts atomic.Int32
	terms := make(chan string, 8)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
		id := string(singleValue(m.AVP, avp.SessionID, 0))
		typ, num := uintValue(m.AVP, avp.CCRequestType, 0), uintValue(m.AVP, avp.CCRequestNumber, 0)
		attempt := int32(0)
		result := uint32(diam.Success)
		if typ == creditInitial {
			attempt = attempts.Add(1)
			switch attempt {
			case 3:
				result = diam.AuthorizationRejected
			case 4:
				result = diam.TooBusy
			}
		}
		ans := m.Answer(result)
		ans.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		ans.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(typ))
		ans.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(num))
		if typ == 1 {
			requested := children(m.AVP, 1049)
			priority := children(requested, avp.AllocationRetentionPriority)
			rates := children(m.AVP, avp.QoSInformation)
			ul, okUL := authorizedRate(rates, 1041, 2849)
			dl, okDL := authorizedRate(rates, 1040, 2848)
			if !okUL || !okDL || ul != 1000000000 || dl != 5000000000 || uintValue(requested, avp.QoSClassIdentifier, vendor) != 5 || uintValue(priority, avp.PriorityLevel, vendor) != 1 || uintValue(priority, avp.PreemptionCapability, vendor) != 1 || uintValue(priority, avp.PreemptionVulnerability, vendor) != 1 {
				t.Error("wrong subscribed default QoS or aggregate rates on CCR-I")
			}
			if !bytes.Equal(singleValue(m.AVP, avp.FramedIPv6Prefix, 0), []byte{0, 64, 0xfd, 0x42, 0, 0, 0, 0, 0, 7}) {
				t.Error("incorrect framed IPv6 prefix")
			}
			if string(singleValue(m.AVP, avp.FramedIPAddress, 0)) != "\x0a\x00\x00\x02" {
				t.Error("incorrect framed IPv4")
			}
			num := func(code uint32, n uint32) *diam.AVP {
				return diam.NewAVP(code, avp.Vbit, vendor, datatype.Unsigned32(n))
			}
			arp := diam.NewAVP(1034, avp.Vbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{num(1046, 1), num(1047, 1), num(1048, 1)}})
			qci := uint32(5)
			if attempt > 1 {
				qci = 9
			}
			if attempt == 6 {
				qci = 1
			}
			if attempt == 7 {
				ans.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(23))
			}
			ans.NewAVP(1049, avp.Vbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{num(1028, qci), arp}})
			ans.NewAVP(1016, avp.Vbit, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{num(1041, 1530000), num(1040, 3850000)}})
		}
		ans.WriteTo(c)
		if typ == 3 {
			terms <- id
		}
	}))
	go diam.Serve(l, server)
	path := filepath.Join(t.TempDir(), "peer")
	open := func(active []session.Session) *Peer {
		p, err := Open(cfg, path, 1<<20, 20, []byte("fixture"), active)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	start := func(p *Peer) func() {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			p.Run(ctx, func(context.Context, string, *diam.Message) uint32 { return diam.UnableToComply })
		}()
		until := time.Now().Add(3 * time.Second)
		for !p.Ready() && time.Now().Before(until) {
			time.Sleep(time.Millisecond * 5)
		}
		if !p.Ready() {
			cancel()
			<-done
			t.Fatal("did not negotiate PCRF Gx association")
		}
		return func() {
			cancel()
			<-done
			if e := p.Close(); e != nil {
				t.Fatal(e)
			}
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	p := open(nil)
	stop := start(p)
	req := gateway.PolicyRequest{IMSI: "001010000000001", APN: "ims", APNAMBRUplinkBPS: 1000000000, APNAMBRDownlinkBPS: 5000000000, IPv4: netip.MustParseAddr("10.0.0.2"), IPv6: netip.MustParsePrefix("fd42:0:0:7::/64"), QoS: gateway.PolicyQoS{QCI: 5, ARP: 1}}
	grant, err := p.Authorize(ctx, req)
	if err != nil {
		stop()
		t.Fatal(err)
	}
	if !validID(cfg.OriginHost, grant.SessionID) || grant.UplinkBPS != 1530000 || grant.DownlinkBPS != 3850000 {
		t.Fatal("invalid grant")
	}
	stop()
	// The PGW crashed before creating its session WAL record.
	p = open(nil)
	stop = start(p)
	defer func() { stop() }()
	select {
	case id := <-terms:
		if id != grant.SessionID {
			t.Fatal("released a different session")
		}
	case <-ctx.Done():
		t.Fatal("orphan remained")
	}
	if _, err = p.Authorize(ctx, req); err == nil {
		t.Fatal("accepted wrong default QCI")
	}
	select {
	case id := <-terms:
		if id == grant.SessionID {
			t.Fatal("terminated old subscriber generation")
		}
	case <-ctx.Done():
		t.Fatal("rejected QoS remained at PCRF")
	}
	if _, err = p.Authorize(ctx, req); !errors.Is(err, gateway.ErrPolicyDenied) {
		t.Fatal("explicit PCRF refusal lost", err)
	}
	if _, err = p.Authorize(ctx, req); err == nil || errors.Is(err, gateway.ErrPolicyDenied) {
		t.Fatal("PCRF busy misclassified as authorization denial", err)
	}

	stop()
	cfg.AuthorizeDefaultQoS = true
	p = open(nil)
	stop = start(p)
	authorized, e := p.Authorize(ctx, req)
	if e != nil || authorized.DefaultQoS == nil || *authorized.DefaultQoS != (gateway.PolicyQoS{QCI: 9, ARP: 1}) {
		t.Fatal("opt-in PCRF authorization did not change default QCI", e)
	}
	p.Release(authorized.SessionID)
	if _, e := p.Authorize(ctx, req); e == nil {
		t.Fatal("accepted GBR QCI on the default bearer")
	}
	if _, e := p.Authorize(ctx, req); e == nil {
		t.Fatal("accepted mandatory policy the gateway could not enforce")
	}

}

func TestGxExperimentalDenialRequiresValidIssuerAndCorrelation(t *testing.T) {
	for _, tc := range []struct {
		name         string
		issuer, code uint32
		mixed        bool
		number       uint32
		denied       bool
	}{
		{"3GPP bearer rejected", vendor, 5143, false, 0, true},
		{"other vendor", 12345, 5143, false, 0, false},
		{"initial parameters invalid", vendor, 5140, false, 0, false},
		{"conflicting results", vendor, 5143, true, 0, false},
		{"unrelated request", vendor, 5143, false, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := diam.NewRequest(diam.CreditControl, application, nil)
			m.Header.CommandFlags &^= diam.RequestFlag
			m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw.test;fixture"))
			m.NewAVP(avp.CCRequestType, avp.Mbit, 0, datatype.Enumerated(creditInitial))
			m.NewAVP(avp.CCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(tc.number))
			m.NewAVP(avp.ExperimentalResult, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
				diam.NewAVP(avp.VendorID, avp.Mbit, 0, datatype.Unsigned32(tc.issuer)),
				diam.NewAVP(avp.ExperimentalResultCode, avp.Mbit, 0, datatype.Unsigned32(tc.code)),
			}})
			if tc.mixed {
				m.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(diam.Success))
			}
			raw, e := m.Serialize()
			if e != nil {
				t.Fatal(e)
			}
			decoded, e := diam.ReadMessage(bytes.NewReader(raw), dict.Default)
			if e != nil {
				t.Fatal(e)
			}
			e = checkCCA(decoded, "pgw.test;fixture", creditInitial, 0)
			if e == nil || errors.Is(e, gateway.ErrPolicyDenied) != tc.denied {
				t.Fatal("wrong result class", e)
			}
		})
	}
}

func TestAuthorizedExtendedAPNAMBR(t *testing.T) {
	when := func(rate uint64) []*diam.AVP { return appendRate(nil, 1041, 2849, rate) }
	for _, rate := range []uint64{1000, 4_294_967_000, 4_294_968_000, 5_000_000_000, 4_294_967_295_000} {
		n, ok := authorizedRate(when(rate), 1041, 2849)
		if !ok || n != rate {
			t.Fatalf("rate %d became %d", rate, n)
		}
	}
	ext := when(5_000_000_000)
	if _, ok := authorizedRate(append(ext, ext[1]), 1041, 2849); ok {
		t.Fatal("accepted a repeated extended grant")
	}
	if _, ok := authorizedRate(ext[:1], 1041, 2849); ok {
		t.Fatal("accepted a saturated grant without its extension")
	}
	if _, ok := authorizedRate(append(when(2000), ext[1]), 1041, 2849); ok {
		t.Fatal("accepted contradictory base and extended grants")
	}
}

func TestGXAccessOmittedAndReservedValues(t *testing.T) {
	req := gateway.PolicyRequest{IMSI: "001010000000001", Access: gateway.PolicyAccess{RAT: 250, MSISDN: "123", IMEISV: "1234567890123456"}}
	m := initialCredit(config.GxPeer{}, "test", req)
	for _, code := range []uint32{avp.RATType, avp.ANGWAddress, avp.TGPPMSTimeZone, avp.TGPPSGSNMCCMNC} {
		if singleAVP(m.AVP, code, vendor) != nil {
			t.Fatalf("reported absent access AVP %d", code)
		}
	}
	if singleAVP(m.AVP, avp.UserEquipmentInfo, 0) != nil || singleAVP(m.AVP, avp.SubscriptionID, 0) == nil {
		t.Fatal("default identity configuration")
	}
	for _, tc := range []struct {
		gtp   uint8
		gx    int64
		ipCAN int64
	}{
		{0, -1, 5}, {2, 1001, 5}, {3, 0, 6}, {6, 1004, 5}, {7, 1, 6}, {8, 1005, 5}, {9, 1007, 5}, {11, 1011, 5}, {18, 1024, 5}, {22, 1034, 5}, {23, -1, 5},
	} {
		req.Access.RAT = tc.gtp
		m := initialCredit(config.GxPeer{}, "test", req)
		if uintValue(m.AVP, avp.RATType, vendor) != tc.gx || uintValue(m.AVP, avp.IPCANType, vendor) != tc.ipCAN {
			t.Fatalf("RAT %d", tc.gtp)
		}
	}
}
