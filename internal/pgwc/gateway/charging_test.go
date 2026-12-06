package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type fakeCredit struct {
	mu                         sync.Mutex
	grant                      CreditGrant
	err                        error
	requests                   []CreditRequest
	commits, abandons, release []uint64
	reauthorised               []uint64
}

func (f *fakeCredit) Initiate(_ context.Context, request CreditRequest) (CreditGrant, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	return f.grant, f.err
}
func (f *fakeCredit) Commit(id uint64) { f.mu.Lock(); f.commits = append(f.commits, id); f.mu.Unlock() }
func (f *fakeCredit) Abandon(id uint64) {
	f.mu.Lock()
	f.abandons = append(f.abandons, id)
	f.mu.Unlock()
}
func (f *fakeCredit) Released(id uint64) {
	f.mu.Lock()
	f.release = append(f.release, id)
	f.mu.Unlock()
}
func (f *fakeCredit) Rebuild(uint64) ([]pfcpclient.Quota, uint32, bool) {
	return []pfcpclient.Quota{{URRID: 0x50000000, HasVolume: true, HasTotal: true}}, 0x50000000, true
}
func (f *fakeCredit) BearerURR(uint64) uint32 { return 0x50000000 }
func (f *fakeCredit) Reauthorise(id uint64) {
	f.mu.Lock()
	f.reauthorised = append(f.reauthorised, id)
	f.mu.Unlock()
}
func (f *fakeCredit) Usage(uint64, []usagereport.Report) {}

func chargedGrant() CreditGrant {
	return CreditGrant{Charged: true, QuotaURR: 0x50000000, Quotas: []pfcpclient.Quota{{
		URRID: 0x50000000, RatingGroup: 100, HasVolume: true, HasTotal: true, VolumeTotal: 10_000_000, VolumeThreshold: 8_000_000,
	}}}
}

func chargedGateway(t *testing.T, credit *fakeCredit, plane UserPlane, sgw netip.Addr) (*Gateway, *ipam.Pool, *session.Store) {
	t.Helper()
	pool, _ := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 10)
	store := session.NewStore()
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	g, err := New(Config{S5Listen: netip.AddrPortFrom(netip.MustParseAddr("127.94.0.1"), 0), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"), AllowedSGW: []netip.Addr{sgw}, APN: "lodestartest",
		ProcedureTimeout: time.Second, Transport: transport, Credit: credit}, store, pool, plane)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	return g, pool, store
}

// TS 32.251 clause 5.2.2.1: the CCR-I precedes the PGW-U session, so the
// grant is in its establishment, and the identities stay out of the WAL.
func TestCreditGrantReachesPFCPWithoutIdentitiesInState(t *testing.T) {
	credit := &fakeCredit{grant: chargedGrant()}
	plane := &fakeUserPlane{}
	sgw := netip.MustParseAddr("127.94.0.2")
	g, _, store := chargedGateway(t, credit, plane, sgw)
	response := g.createSession(context.Background(), netip.AddrPortFrom(sgw, 2123), makeCreateRequest(t, sgw))
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted || len(plane.established) != 1 {
		t.Fatalf("create session cause %d, established %d", responseCause(t, *response), len(plane.established))
	}
	plan := plane.established[0]
	if len(plan.Quotas) != 1 || plan.QuotaURR != 0x50000000 || plan.Quotas[0].VolumeTotal != 10_000_000 {
		t.Fatalf("establishment charging rules %+v / %d", plan.Quotas, plan.QuotaURR)
	}
	sessions := store.Snapshot()
	if len(sessions) != 1 || len(credit.requests) != 1 || len(credit.commits) != 1 || credit.commits[0] != sessions[0].PFCPControlSEID || len(credit.abandons) != 0 {
		t.Fatalf("credit lifecycle requests=%d commits=%v abandons=%v", len(credit.requests), credit.commits, credit.abandons)
	}
	request := credit.requests[0]
	if request.IMSI != "001010123456789" || request.APN != "lodestartest" || request.EBI != 5 || request.PDNType != gtpv2.PDNTypeIPv4 ||
		request.SubscriberKey != sessions[0].SubscriberKey || request.CPSEID != sessions[0].PFCPControlSEID || !request.IPv4.IsValid() {
		t.Fatalf("credit request %+v", request)
	}
	state, err := json.Marshal(sessions[0])
	if err != nil || strings.Contains(string(state), "001010123456789") {
		t.Fatalf("session state carries the IMSI: %v", err)
	}
}

func TestCreditRefusalAndFailureRejectWithoutResources(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want uint8
	}{
		{"credit refused", fmt.Errorf("ocs: %w", ErrCreditDenied), gtpv2.CauseRequestRejected},
		{"OCS unavailable", context.DeadlineExceeded, gtpv2.CauseSystemFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			credit := &fakeCredit{err: tc.err}
			plane := &fakeUserPlane{}
			sgw := netip.MustParseAddr("127.94.0.2")
			g, pool, store := chargedGateway(t, credit, plane, sgw)
			response := g.createSession(context.Background(), netip.AddrPortFrom(sgw, 2123), makeCreateRequest(t, sgw))
			if responseCause(t, *response) != tc.want || pool.Used() != 0 || len(store.Snapshot()) != 0 || len(plane.established) != 0 {
				t.Fatalf("cause %d, pool %d, sessions %d, PGW-U %d", responseCause(t, *response), pool.Used(), len(store.Snapshot()), len(plane.established))
			}
		})
	}
}

type failingEstablishPlane struct{ fakeUserPlane }

func (*failingEstablishPlane) Establish(context.Context, pfcpclient.Establishment) (pfcpclient.Session, error) {
	return pfcpclient.Session{}, errors.New("PGW-U unavailable")
}

// A PDN that is not created ends its credit session (CCR-T).
func TestCreditAbandonedWhenThePDNFails(t *testing.T) {
	credit := &fakeCredit{grant: chargedGrant()}
	sgw := netip.MustParseAddr("127.94.0.2")
	g, pool, _ := chargedGateway(t, credit, &failingEstablishPlane{}, sgw)
	response := g.createSession(context.Background(), netip.AddrPortFrom(sgw, 2123), makeCreateRequest(t, sgw))
	if responseCause(t, *response) != gtpv2.CauseSystemFailure || len(credit.abandons) != 1 || len(credit.commits) != 0 || pool.Used() != 0 {
		t.Fatalf("cause %d abandons %v commits %v", responseCause(t, *response), credit.abandons, credit.commits)
	}
}

// RFC 4006 section 5.6 and TS 29.274 clause 7.2.9.2: online charging ends
// the PDN with a Delete Bearer Request for the linked EBI after removing the
// PGW-U session, and the credit session learns of the release.
func TestReleaseCreditPDN(t *testing.T) {
	sgw := netip.MustParseAddr("127.94.0.3")
	var mu sync.Mutex
	var pgwControl uint32
	deletes := make(chan uint8, 2)
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	peer, err := gtptransport.Listen(netip.AddrPortFrom(sgw, 2123), func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		if request.Header.MessageType != gtpv2.MessageDeleteBearerRequest {
			return nil, fmt.Errorf("unexpected message %d", request.Header.MessageType)
		}
		linked, ok := request.Find(gtpv2.IEEBI, 0)
		if !ok {
			return nil, errors.New("no linked EBI")
		}
		ebi, _ := linked.EBI()
		deletes <- ebi
		mu.Lock()
		teid := pgwControl
		mu.Unlock()
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: teid},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), linked}}, nil
	}, transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go peer.Serve(ctx)
	defer peer.Close()

	credit := &fakeCredit{grant: chargedGrant()}
	plane := &fakeUserPlane{}
	g, pool, store := chargedGateway(t, credit, plane, sgw)
	go g.Serve(ctx)
	response := g.createSession(context.Background(), netip.AddrPortFrom(sgw, 2123), makeCreateRequest(t, sgw))
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session failed")
	}
	created := store.Snapshot()[0]
	mu.Lock()
	pgwControl = created.PGWControl.TEID
	mu.Unlock()
	if err := g.ReleaseCreditPDN(context.Background(), created.PFCPControlSEID); err != nil {
		t.Fatal(err)
	}
	if ebi := <-deletes; ebi != 5 {
		t.Fatalf("Delete Bearer linked EBI %d", ebi)
	}
	_, _, deleted := plane.counts()
	if len(store.Snapshot()) != 0 || pool.Used() != 0 || deleted != 1 || len(credit.release) != 1 || credit.release[0] != created.PFCPControlSEID {
		t.Fatalf("sessions %d pool %d PGW-U deletions %d released %v", len(store.Snapshot()), pool.Used(), deleted, credit.release)
	}
	if err := g.ReleaseCreditPDN(context.Background(), created.PFCPControlSEID); err != nil {
		t.Fatalf("second release of a gone PDN: %v", err)
	}
}

// A rebuilt charged PGW-U session carries closed quotas on every bearer.
func TestChargingRebuildClosesEveryBearer(t *testing.T) {
	credit := &fakeCredit{}
	g := &Gateway{config: Config{Credit: credit}}
	plan := pfcpclient.Establishment{AdditionalBearers: []pfcpclient.BearerPlan{{}, {}}}
	if !g.chargingRebuild(&plan, session.Session{PFCPControlSEID: 9}) {
		t.Fatal("charged PDN not rebuilt with charging rules")
	}
	if plan.QuotaURR != 0x50000000 || len(plan.Quotas) != 1 || plan.Quotas[0].VolumeTotal != 0 || !plan.Quotas[0].HasVolume {
		t.Fatalf("rebuild plan %+v", plan)
	}
	for _, bearer := range plan.AdditionalBearers {
		if bearer.QuotaURR != 0x50000000 {
			t.Fatal("dedicated bearer rebuilt without its charging URR")
		}
	}
	if (&Gateway{}).chargingRebuild(&plan, session.Session{}) {
		t.Fatal("rebuild without online charging")
	}
}

type recordingObserver struct {
	mu      sync.Mutex
	started []PDNCharging
	ids     []identity.Identities
	ended   []uint64
}

func (r *recordingObserver) PDNStarted(pdn PDNCharging, ids identity.Identities) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started, r.ids = append(r.started, pdn), append(r.ids, ids)
}

func (r *recordingObserver) PDNEnded(cpSEID uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ended = append(r.ended, cpSEID)
}

// Accounting and charging records hear about each committed PDN once, with
// the identities handed over only then, and about its end.
func TestChargingObserversFollowThePDN(t *testing.T) {
	observer := &recordingObserver{}
	pool, _ := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 10)
	store := session.NewStore()
	plane := &fakeUserPlane{}
	sgw := netip.MustParseAddr("127.94.0.4")
	g, err := New(Config{S5Listen: netip.AddrPortFrom(netip.MustParseAddr("127.94.0.5"), 0), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"), AllowedSGW: []netip.Addr{sgw}, APN: "lodestartest", ProcedureTimeout: time.Second,
		Transport: gtptransport.DefaultConfig(), ChargingObservers: []ChargingObserver{observer}}, store, pool, plane)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	response := g.createSession(context.Background(), netip.AddrPortFrom(sgw, 2123), makeCreateRequest(t, sgw))
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create failed")
	}
	created := store.Snapshot()[0]
	if len(observer.started) != 1 || observer.started[0].CPSEID != created.PFCPControlSEID || observer.started[0].APN != "lodestartest" ||
		observer.started[0].IPv4 != created.UEIPv4 || observer.started[0].QCI != 9 || observer.ids[0].IMSI != "001010123456789" {
		t.Fatalf("started %+v", observer.started)
	}
	if strings.Contains(fmt.Sprintf("%+v", observer.started[0]), "001010123456789") {
		t.Fatal("the PDN description carries the IMSI")
	}
	g.releaseResources(created)
	if len(observer.ended) != 1 || observer.ended[0] != created.PFCPControlSEID {
		t.Fatalf("ended %v", observer.ended)
	}
}

type changeObserver struct {
	recordingObserver
	qos       []uint64
	locations [][]byte
}

func (c *changeObserver) PDNQoSChanged(_ uint64, _, _ uint8, uplink, _ uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.qos = append(c.qos, uplink)
}

func (c *changeObserver) PDNLocationChanged(_ uint64, location []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.locations = append(c.locations, location)
}

// TS 32.251 clause 5.1.2.2.1: QoS and user location changes reach the CDR
// observer; observers without the optional interface are not asked.
func TestChargingChangeNotifications(t *testing.T) {
	changes := &changeObserver{}
	plain := &recordingObserver{}
	g := &Gateway{config: Config{ChargingObservers: []ChargingObserver{plain, changes}}}
	g.notifyQoS(session.Session{PFCPControlSEID: 4, QCI: 9, APNAMBRUplinkBPS: 7_000_000})
	uli := gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x18, 0x00, 0xf1, 0x10, 0x00, 0x01}}
	g.notifyLocation(session.Session{PFCPControlSEID: 4}, gtpv2.Message{IEs: []gtpv2.IE{uli}})
	g.notifyLocation(session.Session{PFCPControlSEID: 4}, gtpv2.Message{})
	if len(changes.qos) != 1 || changes.qos[0] != 7_000_000 || len(changes.locations) != 1 || !bytes.Equal(changes.locations[0], uli.Value) {
		t.Fatalf("changes %+v %x", changes.qos, changes.locations)
	}
}
