package gateway

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// deadlineUserPlane fails a request whose context is already done, as the
// real PFCP client does.
type deadlineUserPlane struct{ *fakeUserPlane }

func (p deadlineUserPlane) AddBearer(ctx context.Context, current *pfcpclient.Session, plan pfcpclient.BearerPlan) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.fakeUserPlane.AddBearer(ctx, current, plan)
}

func (p deadlineUserPlane) RemoveBearer(ctx context.Context, current *pfcpclient.Session, ids pfcpclient.RuleIDs) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return p.fakeUserPlane.RemoveBearer(ctx, current, ids)
}

// A Delete Bearer that gets no answer before the caller's deadline leaves the
// bearer in PGW-C, so the PGW-U rules removed for the attempt must be put
// back. Before the fix the rollback reused the caller's expired context and
// failed at once (live canary, 25 Nov 2026: PGW-C kept the policy, PGW-U had
// no QCI 1 rules).
func TestDeleteBearerWithoutAnswerRestoresPGWUAfterCallerDeadline(t *testing.T) {
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	peerAddress := netip.MustParseAddr("127.90.0.3")
	peerHarness := &fakeSGWBearerPeer{}
	var silent atomic.Bool
	handler := func(ctx context.Context, from netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		if silent.Load() && request.Header.MessageType == gtpv2.MessageDeleteBearerRequest {
			return nil, nil // the SGW-C (or the MME behind it) never answers
		}
		return peerHarness.handle(ctx, from, request)
	}
	peer, err := gtptransport.Listen(netip.AddrPortFrom(peerAddress, 2123), handler, transport)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := ipam.New(netip.MustParsePrefix("10.90.0.0/24"), netip.MustParseAddr("10.90.0.1"), 100)
	if err != nil {
		t.Fatal(err)
	}
	userPlane := &fakeUserPlane{}
	gateway, err := New(Config{
		S5Listen: netip.MustParseAddrPort("127.90.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"), PGWUQCI1UserIP: netip.MustParseAddr("10.200.0.22"), AllowedSGW: []netip.Addr{peerAddress},
		APN: "lodestartest", RecoveryCounter: 7, ProcedureTimeout: time.Second,
		SubscriberSalt: []byte("test-salt"), Transport: transport,
	}, session.NewStoreWithLimit(100), pool, deadlineUserPlane{userPlane})
	if err != nil {
		_ = peer.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = gateway.Close(); _ = peer.Close() })
	go func() { _ = gateway.Serve(ctx) }()
	go func() { _ = peer.Serve(ctx) }()
	operation, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()

	createResponse, err := peer.Do(operation, gateway.S5Addr(), makeCreateRequest(t, peerAddress))
	if err != nil || responseCause(t, createResponse) != gtpv2.CauseRequestAccepted {
		t.Fatalf("Create Session response=%#v error=%v", createResponse, err)
	}
	controlIE, ok := createResponse.Find(gtpv2.IEFTEID, 1)
	if !ok {
		t.Fatal("Create Session response omitted PGW control F-TEID")
	}
	control, err := controlIE.FTEID()
	if err != nil {
		t.Fatal(err)
	}
	peerHarness.setPGWControlTEID(control.TEID)
	current := gateway.Sessions()[0]
	created, err := gateway.CreateDedicatedBearer(operation, current.ID, DedicatedBearerPlan{
		PolicyID: "ims-voice", QCI: 1, ARP: 2,
		UplinkMBR: 8_000_000, DownlinkMBR: 12_000_000, UplinkGBR: 3_000_000, DownlinkGBR: 4_000_000,
		TFT: gtpv2.TrafficFlowTemplate{
			Operation: gtpv2.TFTOperationCreate,
			Filters: []gtpv2.PacketFilter{{
				ID: 1, Direction: gtpv2.TFTDirectionBidirectional, Precedence: 10,
				Components: []gtpv2.PacketFilterComponent{
					{Type: gtpv2.TFTComponentProtocol, Value: []byte{17}},
					{Type: gtpv2.TFTComponentSingleRemotePort, Value: []byte{0x13, 0x8c}},
				},
			}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	silent.Store(true)
	deadline, expire := context.WithTimeout(ctx, 300*time.Millisecond)
	defer expire()
	if err := gateway.DeleteDedicatedBearer(deadline, current.ID, created.EBI); err == nil {
		t.Fatal("a Delete Bearer without an answer must fail")
	}
	if _, kept := gateway.Sessions()[0].DedicatedBearers[created.EBI]; !kept {
		t.Fatal("PGW-C must keep the bearer when the deletion is not answered")
	}
	userPlane.mu.Lock()
	added, removed := len(userPlane.added), len(userPlane.removed)
	userPlane.mu.Unlock()
	if removed != 1 || added != 2 {
		t.Fatalf("PGW-U bearer not restored after the caller's deadline: added=%d removed=%d", added, removed)
	}
}
