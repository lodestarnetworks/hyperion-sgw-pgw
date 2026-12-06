package gateway_test

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type chargingPlane struct{ gateway.UserPlane }

func (chargingPlane) Establish(_ context.Context, plan pfcpclient.Establishment) (pfcpclient.Session, error) {
	return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: plan.CPSEID + 0x10000}, nil
}
func (chargingPlane) ActivateDownlink(context.Context, *pfcpclient.Session, pfcpclient.Tunnel) error {
	return nil
}
func (chargingPlane) ActivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	return nil
}
func (chargingPlane) SwitchBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	return nil
}

type chargingObserver struct {
	mu        sync.Mutex
	started   []gateway.PDNCharging
	ids       []identity.Identities
	locations map[uint64][][]byte
}

func (o *chargingObserver) PDNStarted(pdn gateway.PDNCharging, ids identity.Identities) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.started, o.ids = append(o.started, pdn), append(o.ids, ids)
}

func (o *chargingObserver) PDNLocationChanged(cpSEID uint64, location []byte) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.locations == nil {
		o.locations = make(map[uint64][][]byte)
	}
	o.locations[cpSEID] = append(o.locations[cpSEID], append([]byte(nil), location...))
}

// TS 32.251 clause 5.1.2.2.2: a committed PDN connection reaches the SGW-CDR
// recorder with the PGW's charging ID and address allocation; the raw
// identities go only to that call, never to the session store; and a Modify
// Bearer's ULI (TS 29.274 clause 8.21) reaches it as a location change.
func TestChargingObserverSeesCommittedPDNAndLocation(t *testing.T) {
	ip := netip.MustParseAddr
	mmeIP, pgwIP := ip("127.141.0.1"), ip("127.141.0.3")
	paa, _ := gtpv2.NewPAAIE(ip("10.45.0.7"), netip.Prefix{})
	ambr := gtpv2.IE{Type: gtpv2.IEAMBR, Value: []byte{0, 0, 0x03, 0xe8, 0, 0, 0x07, 0xd0}}
	scriptedPGW := &fakePGW{controlIP: pgwIP, userIP: ip("127.141.0.4"), controlTEID: 0x10000, userTEID: 0x20000,
		chargingID: 0xc0ffee, assignedPDN: []gtpv2.IE{paa, ambr}}
	pgw, err := gtptransport.Listen(netip.AddrPortFrom(pgwIP, 0), scriptedPGW.handle, testGTPTransport())
	if err != nil {
		t.Fatal(err)
	}
	observer := &chargingObserver{}
	store := session.NewStore()
	sg, err := gateway.New(gateway.Config{
		S11Listen: netip.MustParseAddrPort("127.141.0.5:0"), S11Advertise: ip("127.141.0.5"),
		S5Listen: netip.MustParseAddrPort("127.141.0.6:0"), S5Advertise: ip("127.141.0.6"),
		PGWControl: pgw.LocalAddr(), SGWUAccessIP: ip("127.141.0.7"), SGWUCoreIP: ip("127.141.0.8"),
		AllowedMME: []netip.Addr{mmeIP}, SubscriberSalt: []byte("charging-test"),
		ProcedureTimeout: time.Second, Transport: testGTPTransport(),
		ChargingObservers: []gateway.ChargingObserver{observer},
	}, store, chargingPlane{})
	if err != nil {
		pgw.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	stopped := make(chan struct{}, 2)
	go func() { pgw.Serve(ctx); stopped <- struct{}{} }()
	go func() { sg.Serve(ctx); stopped <- struct{}{} }()
	defer func() { cancel(); <-stopped; <-stopped }()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(mmeIP, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	request := createSessionRequest(t, mmeIP, 0x30005, 5)
	msisdn := gtpv2.IE{Type: gtpv2.IEMSISDN, Value: []byte{0x44, 0x77, 0x00, 0x09, 0x10, 0x32}}
	rat := gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}
	uli := gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x18, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x01}}
	zone := gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 0x00}}
	for _, ie := range []gtpv2.IE{msisdn, rat, uli, zone} {
		request.Upsert(ie)
	}
	request.Header.SequenceNumber = 0x100
	writePeerWire(t, conn, sg.S11Addr(), request)
	response, _ := readPeerWire(t, conn)
	assertAccepted(t, response)
	sessions := store.Snapshot()
	if len(sessions) != 1 {
		t.Fatalf("sessions %d", len(sessions))
	}
	stored := sessions[0]
	observer.mu.Lock()
	if len(observer.started) != 1 {
		observer.mu.Unlock()
		t.Fatalf("started %d", len(observer.started))
	}
	pdn, ids := observer.started[0], observer.ids[0]
	observer.mu.Unlock()
	if pdn.CPSEID != stored.PFCPControlSEID || pdn.ChargingID != 0xc0ffee || pdn.IPv4 != ip("10.45.0.7") ||
		pdn.APNAMBRUplinkBPS != 1_000_000 || pdn.APNAMBRDownlinkBPS != 2_000_000 || pdn.SGW != ip("127.141.0.6") ||
		pdn.PGW != pgwIP || pdn.MME != mmeIP || pdn.RAT != 6 || string(pdn.UserLocationInfo) != string(uli.Value) ||
		string(pdn.TimeZone) != string(zone.Value) || pdn.SubscriberKey != stored.SubscriberKey || pdn.APN != "internet" || pdn.QCI != 9 {
		t.Fatalf("PDN %+v", pdn)
	}
	if ids.IMSI != "001010123456789" || ids.MSISDN != "447700900123" {
		t.Fatalf("identities %+v", ids)
	}
	if raw, _ := json.Marshal(sessions); strings.Contains(string(raw), "001010123456789") || strings.Contains(string(raw), "447700900123") {
		t.Fatal("the session store holds a raw identity")
	}

	sgwControl := mustFTEID(t, response.IEs, 0)
	modify := modifyBearerRequest(t, sgwControl.TEID, ip("127.141.0.9"), 0x4005, 5)
	moved := gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x18, 0x00, 0xf1, 0x10, 0x00, 0x02, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x00, 0x02}}
	modify.Upsert(moved)
	modify.Header.SequenceNumber = 0x101
	writePeerWire(t, conn, sg.S11Addr(), modify)
	modified, _ := readPeerWire(t, conn)
	assertAccepted(t, modified)
	observer.mu.Lock()
	defer observer.mu.Unlock()
	if got := observer.locations[stored.PFCPControlSEID]; len(got) != 1 || string(got[0]) != string(moved.Value) {
		t.Fatalf("locations %x", got)
	}
}
