package gateway_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type testUserPlane struct {
	rules  *rules.Store
	server *pfcpserver.Server
	client *pfcpclient.Client
	access netip.Addr
	core   netip.Addr
}

// (TS 23.214 clause 5.12.3, TS 29.244): one SGW-C drives two SGW-Us
// over one PFCP socket. A UE in SGW-U b's tracking area is placed on b, any
// other on a; every later PFCP operation for a PDN goes to the SGW-U whose
// F-TEIDs it carries, also after the SGW-C restarts.
func TestSGWCPlacesPDNsOnSeveralUserPlanes(t *testing.T) {
	ip := netip.MustParseAddr
	mmeIP, s11, s5, cp := ip("127.91.0.1"), ip("127.91.0.2"), ip("127.91.0.3"), ip("127.91.1.1")
	enodeb := ip("127.91.4.1")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serve := func(fn func(context.Context) error) { go fn(ctx) }

	shared, err := pfcpclient.Listen(netip.AddrPortFrom(cp, 0), testPFCPTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	serve(shared.Serve)
	planes := map[string]*testUserPlane{}
	for i, name := range []string{"a", "b"} {
		up := &testUserPlane{rules: rules.NewStore(), access: ip("127.91.2." + string(rune('1'+i))), core: ip("127.91.3." + string(rune('1'+i)))}
		pfcpIP := ip("127.91.1." + string(rune('2'+i)))
		up.server, err = pfcpserver.New(pfcpserver.Config{
			Listen: netip.AddrPortFrom(pfcpIP, 0), Advertise: pfcpIP, AccessUserIP: up.access, CoreUserIP: up.core,
			AllowedCP: []netip.Addr{cp}, StartedAt: time.Unix(1_700_200_000, 0), Transport: testPFCPTransport(),
		}, up.rules)
		if err != nil {
			t.Fatal(err)
		}
		defer up.server.Close()
		serve(up.server.Serve)
		up.client, err = pfcpclient.NewOnShared(pfcpclient.Config{Advertise: cp, Remote: up.server.LocalAddr(), StartedAt: time.Unix(1_700_200_100, 0), Transport: testPFCPTransport()}, shared)
		if err != nil {
			t.Fatal(err)
		}
		defer up.client.Close()
		if err := up.client.Associate(ctx); err != nil {
			t.Fatalf("associate SGW-U %s: %v", name, err)
		}
		planes[name] = up
	}

	pgws := map[string]*fakePGW{}
	pgwAddrs := map[string]netip.AddrPort{}
	for i, apn := range []string{"internet", "ims"} {
		control := ip("127.91.0." + string(rune('4'+i)))
		pgws[apn] = &fakePGW{controlIP: control, userIP: ip("127.91.5.1"), controlTEID: uint32(0x7000_0001 + i), userTEID: uint32(0x7000_1001 + i)}
		endpoint, err := gtptransport.Listen(netip.AddrPortFrom(control, 0), pgws[apn].handle, testGTPTransport())
		if err != nil {
			t.Fatal(err)
		}
		defer endpoint.Close()
		serve(endpoint.Serve)
		pgwAddrs[apn] = endpoint.LocalAddr()
	}
	config := gateway.Config{
		S11Listen: netip.AddrPortFrom(s11, 0), S11Advertise: s11, S5Listen: netip.AddrPortFrom(s5, 0), S5Advertise: s5,
		PGWControl: pgwAddrs["internet"], PGWRoutes: map[string]netip.AddrPort{"ims": pgwAddrs["ims"]},
		SGWUAccessIP: planes["a"].access, SGWUCoreIP: planes["a"].core,
		PrimaryUserPlane: gateway.UserPlaneSelection{Name: "a"},
		UserPlanes: []gateway.UserPlaneConfig{{UserPlaneSelection: gateway.UserPlaneSelection{Name: "b", TACs: []uint16{0x42}},
			AccessIP: planes["b"].access, CoreIP: planes["b"].core, Plane: planes["b"].client}},
		AllowedMME: []netip.Addr{mmeIP}, RecoveryCounter: 7, ProcedureTimeout: 2 * time.Second,
		SubscriberSalt: []byte("unit-test-salt"), Transport: testGTPTransport(),
	}
	store := session.NewStore()
	sgw, err := gateway.New(config, store, planes["a"].client)
	if err != nil {
		t.Fatal(err)
	}
	defer sgw.Close()
	serve(sgw.Serve)
	mmeHarness := newFakeMME(enodeb, 0x1000_0001)
	mme, err := gtptransport.Listen(netip.AddrPortFrom(mmeIP, 2123), mmeHarness.handle, testGTPTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer mme.Close()
	serve(mme.Serve)

	attach := func(imsi, apn string, mmeTEID uint32, ebi uint8, tac uint16) gtpv2.Message {
		t.Helper()
		request := createSessionRequestForPDN(t, mmeIP, mmeTEID, 0, apn, ebi, 9)
		request.Remove(gtpv2.IEIMSI, 0)
		imsiIE, _ := gtpv2.NewIMSIIE(imsi)
		request.IEs = append(request.IEs, imsiIE,
			gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}},
			gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x08, 0x00, 0xf1, 0x10, byte(tac >> 8), byte(tac)}})
		response, err := mme.Do(ctx, sgw.S11Addr(), request)
		if err != nil {
			t.Fatalf("Create Session: %v", err)
		}
		assertAccepted(t, response)
		return response
	}
	near := attach("001010000000901", "internet", 0x1000_0001, 5, 0x42)
	elsewhere := attach("001010000000902", "ims", 0x1000_0002, 6, 0x01)
	if access := mustFTEID(t, mustBearerChildren(t, near), 0); access.IPv4 != planes["b"].access {
		t.Fatalf("UE in TAC 0x42 got S1-U %s, want SGW-U b %s", access.IPv4, planes["b"].access)
	}
	if core := pgws["internet"].createdSGWUserTunnel(t, 5); core.IPv4 != planes["b"].core {
		t.Fatalf("PGW got S5-U %s, want SGW-U b %s", core.IPv4, planes["b"].core)
	}
	if access := mustFTEID(t, mustBearerChildren(t, elsewhere), 0); access.IPv4 != planes["a"].access {
		t.Fatalf("UE elsewhere got S1-U %s, want SGW-U a", access.IPv4)
	}
	if len(planes["a"].rules.Snapshot()) != 1 || len(planes["b"].rules.Snapshot()) != 1 {
		t.Fatalf("SGW-U sessions a=%d b=%d, want 1 each", len(planes["a"].rules.Snapshot()), len(planes["b"].rules.Snapshot()))
	}

	// Modify Bearer for the PDN on b reaches b only.
	sgwControl := mustFTEID(t, near.IEs, 0)
	modify, err := mme.Do(ctx, sgw.S11Addr(), modifyBearerRequest(t, sgwControl.TEID, enodeb, 0x2000_0001, 5))
	if err != nil {
		t.Fatal(err)
	}
	assertAccepted(t, modify)
	onB := planes["b"].rules.Snapshot()[0]
	if far := onB.FARs[pfcpclient.DefaultRuleIDs.DownlinkFAR]; far.OuterHeader == nil || far.OuterHeader.TEID != 0x2000_0001 {
		t.Fatalf("SGW-U b downlink FAR %+v after Modify Bearer", far)
	}
	if far := planes["a"].rules.Snapshot()[0].FARs[pfcpclient.DefaultRuleIDs.DownlinkFAR]; far.OuterHeader != nil {
		t.Fatal("Modify Bearer of b's PDN changed SGW-U a")
	}
	states := sgw.UserPlaneStates()
	if len(states) != 2 || states[0].Sessions != 1 || states[0].Selections != 1 || states[1].Sessions != 1 || states[1].Selections != 1 {
		t.Fatalf("user-plane states %+v", states)
	}

	// A restarted SGW-C (new PFCP socket and recovery time stamp) finds each
	// PDN's SGW-U from its stored F-TEIDs and replays it there.
	sgw.Close()
	sharedAgain, err := pfcpclient.Listen(netip.AddrPortFrom(cp, 0), testPFCPTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer sharedAgain.Close()
	serve(sharedAgain.Serve)
	again := map[string]*pfcpclient.Client{}
	for _, name := range []string{"a", "b"} {
		again[name], err = pfcpclient.NewOnShared(pfcpclient.Config{Advertise: cp, Remote: planes[name].server.LocalAddr(), StartedAt: time.Unix(1_700_200_500, 0), Transport: testPFCPTransport()}, sharedAgain)
		if err != nil {
			t.Fatal(err)
		}
		defer again[name].Close()
		if err := again[name].Associate(ctx); err != nil {
			t.Fatalf("re-associate SGW-U %s: %v", name, err)
		}
	}
	config.UserPlanes[0].Plane = again["b"]
	restarted, err := gateway.New(config, store, again["a"])
	if err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	for name, want := range map[string]int{"a": 1, "b": 1} {
		if replayed, err := restarted.ReconcileUserPlane(ctx, name); err != nil || replayed != want {
			t.Fatalf("replay to SGW-U %s: %d %v", name, replayed, err)
		}
		if err := again[name].CompleteReconciliation(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if len(planes["a"].rules.Snapshot()) != 1 || len(planes["b"].rules.Snapshot()) != 1 {
		t.Fatal("reconciliation moved or dropped a PDN between SGW-Us")
	}
	// Without SGW-U b in the configuration its PDN cannot be served.
	withoutB := config
	withoutB.UserPlanes = []gateway.UserPlaneConfig{{UserPlaneSelection: gateway.UserPlaneSelection{Name: "c"},
		AccessIP: ip("127.91.2.9"), CoreIP: ip("127.91.3.9"), Plane: again["b"]}}
	if _, err := gateway.New(withoutB, store, again["a"]); err == nil {
		t.Fatal("SGW-C started without the SGW-U that holds a recovered PDN")
	}
}

type recordingMME struct {
	mu      sync.Mutex
	sgwTEID map[uint32]uint32 // MME S11 TEID -> SGW S11 TEID
	deletes []gtpv2.Message
}

func (m *recordingMME) handle(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	if request.Header.MessageType != gtpv2.MessageDeleteBearerRequest {
		return nil, nil
	}
	m.mu.Lock()
	m.deletes = append(m.deletes, request)
	teid := m.sgwTEID[request.Header.TEID]
	m.mu.Unlock()
	ebi, _ := request.Find(gtpv2.IEEBI, 0)
	return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: teid},
		IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), ebi}}, nil
}

func (m *recordingMME) reactivations() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, d := range m.deletes {
		if ie, ok := d.Find(gtpv2.IECause, 0); ok {
			if c, err := ie.Cause(); err == nil && c.Value == gtpv2.CauseReactivationRequested {
				n++
			}
		}
	}
	return n
}

type lostPlanePersister struct {
	lost chan string
}

func (p lostPlanePersister) Commit(_, _ *session.Session) error            { return nil }
func (p lostPlanePersister) CommitRelocation(_, _ []session.Session) error { return nil }
func (p lostPlanePersister) CommitUserPlaneLoss(previous *session.Session) error {
	p.lost <- previous.APN
	return nil
}

// TS 23.007 clause 16.1A.4: an SGW-U lost for user_plane_failover_after
// while another SGW-U is associated has its PDN connections released, so
// their UEs reconnect through an SGW-U that works. With no SGW-U left the
// SGW-C waits instead.
func TestSGWCReleasesPDNsOfALostUserPlane(t *testing.T) {
	ip := netip.MustParseAddr
	mmeIP, s11, s5, cp := ip("127.92.0.1"), ip("127.92.0.2"), ip("127.92.0.3"), ip("127.92.1.1")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	serve := func(fn func(context.Context) error) { go fn(ctx) }
	shared, err := pfcpclient.Listen(netip.AddrPortFrom(cp, 0), testPFCPTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer shared.Close()
	serve(shared.Serve)
	planes := map[string]*testUserPlane{}
	for i, name := range []string{"a", "b"} {
		up := &testUserPlane{rules: rules.NewStore(), access: ip("127.92.2." + string(rune('1'+i))), core: ip("127.92.3." + string(rune('1'+i)))}
		pfcpIP := ip("127.92.1." + string(rune('2'+i)))
		up.server, err = pfcpserver.New(pfcpserver.Config{
			Listen: netip.AddrPortFrom(pfcpIP, 0), Advertise: pfcpIP, AccessUserIP: up.access, CoreUserIP: up.core,
			AllowedCP: []netip.Addr{cp}, StartedAt: time.Unix(1_700_300_000, 0), Transport: testPFCPTransport(),
		}, up.rules)
		if err != nil {
			t.Fatal(err)
		}
		defer up.server.Close()
		serve(up.server.Serve)
		up.client, err = pfcpclient.NewOnShared(pfcpclient.Config{Advertise: cp, Remote: up.server.LocalAddr(), StartedAt: time.Unix(1_700_300_100, 0), Transport: testPFCPTransport()}, shared)
		if err != nil {
			t.Fatal(err)
		}
		defer up.client.Close()
		if err := up.client.Associate(ctx); err != nil {
			t.Fatal(err)
		}
		planes[name] = up
	}
	pgws := map[string]*fakePGW{}
	pgwAddrs := map[string]netip.AddrPort{}
	for i, apn := range []string{"internet", "ims"} {
		control := ip("127.92.0." + string(rune('4'+i)))
		pgws[apn] = &fakePGW{controlIP: control, userIP: ip("127.92.5.1"), controlTEID: uint32(0x7100_0001 + i), userTEID: uint32(0x7100_1001 + i)}
		endpoint, err := gtptransport.Listen(netip.AddrPortFrom(control, 0), pgws[apn].handle, testGTPTransport())
		if err != nil {
			t.Fatal(err)
		}
		defer endpoint.Close()
		serve(endpoint.Serve)
		pgwAddrs[apn] = endpoint.LocalAddr()
	}
	changes := lostPlanePersister{lost: make(chan string, 2)}
	store := session.NewStoreWithPersister(session.DefaultMaxSessions, changes)
	sgw, err := gateway.New(gateway.Config{
		S11Listen: netip.AddrPortFrom(s11, 0), S11Advertise: s11, S5Listen: netip.AddrPortFrom(s5, 0), S5Advertise: s5,
		PGWControl: pgwAddrs["internet"], PGWRoutes: map[string]netip.AddrPort{"ims": pgwAddrs["ims"]},
		SGWUAccessIP: planes["a"].access, SGWUCoreIP: planes["a"].core, PrimaryUserPlane: gateway.UserPlaneSelection{Name: "a"},
		UserPlanes: []gateway.UserPlaneConfig{{UserPlaneSelection: gateway.UserPlaneSelection{Name: "b", TACs: []uint16{0x42}},
			AccessIP: planes["b"].access, CoreIP: planes["b"].core, Plane: planes["b"].client}},
		UserPlaneFailoverAfter: time.Second, UserPlaneFailoverRate: 50,
		AllowedMME: []netip.Addr{mmeIP}, RecoveryCounter: 7, ProcedureTimeout: 2 * time.Second,
		SubscriberSalt: []byte("unit-test-salt"), Transport: testGTPTransport(),
	}, store, planes["a"].client)
	if err != nil {
		t.Fatal(err)
	}
	defer sgw.Close()
	serve(sgw.Serve)
	harness := &recordingMME{sgwTEID: map[uint32]uint32{}}
	mme, err := gtptransport.Listen(netip.AddrPortFrom(mmeIP, 2123), harness.handle, testGTPTransport())
	if err != nil {
		t.Fatal(err)
	}
	defer mme.Close()
	serve(mme.Serve)
	attach := func(imsi, apn string, mmeTEID uint32, ebi uint8, tac uint16) {
		t.Helper()
		request := createSessionRequestForPDN(t, mmeIP, mmeTEID, 0, apn, ebi, 9)
		request.Remove(gtpv2.IEIMSI, 0)
		imsiIE, _ := gtpv2.NewIMSIIE(imsi)
		request.IEs = append(request.IEs, imsiIE, gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x08, 0x00, 0xf1, 0x10, byte(tac >> 8), byte(tac)}})
		response, err := mme.Do(ctx, sgw.S11Addr(), request)
		if err != nil {
			t.Fatal(err)
		}
		assertAccepted(t, response)
		harness.mu.Lock()
		harness.sgwTEID[mmeTEID] = mustFTEID(t, response.IEs, 0).TEID
		harness.mu.Unlock()
	}
	attach("001010000000911", "internet", 0x1100_0001, 5, 0x42) // on b
	attach("001010000000912", "ims", 0x1100_0002, 6, 0x01)      // on a
	wait := func(what string, done func() bool) {
		t.Helper()
		for !done() {
			if ctx.Err() != nil {
				t.Fatalf("waiting for %s: %v", what, ctx.Err())
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// SGW-U b is lost: its heartbeat loop marks the association unavailable.
	planes["b"].server.Close()
	planes["b"].client.MarkUnavailable()
	wait("the PGW to delete b's PDN", func() bool { return pgws["internet"].wasDeleted(5) })
	wait("the MME to be asked to reactivate", func() bool { return harness.reactivations() == 1 })
	wait("b's PDN to leave the SGW-C", func() bool { return len(store.Snapshot()) == 1 })
	select {
	case apn := <-changes.lost:
		if apn != "internet" {
			t.Fatalf("recorded user-plane loss on %s", apn)
		}
	default:
		t.Fatal("SGW-U loss was recorded as a normal release")
	}
	if left := store.Snapshot()[0]; left.APN != "ims" || pgws["ims"].wasDeleted(6) {
		t.Fatal("the PDN on SGW-U a was released")
	}
	if states := sgw.UserPlaneStates(); states[1].FailoverReleases != 1 || states[0].FailoverReleases != 0 {
		t.Fatalf("failover counters %+v", states)
	}
	// With no SGW-U associated, releasing would only make UEs retry in vain.
	planes["a"].client.MarkUnavailable()
	time.Sleep(2500 * time.Millisecond)
	if len(store.Snapshot()) != 1 || harness.reactivations() != 1 {
		t.Fatal("PDNs released with no SGW-U to reconnect through")
	}
}
