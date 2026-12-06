package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

const pgwResourceSequence = 1<<23 | 0x55

// triggerSGW answers the PGW's triggered Create and Delete Bearer Requests
// and records them.
type triggerSGW struct {
	mu      sync.Mutex
	seen    []gtpv2.Message
	pgwTEID uint32
}

func (s *triggerSGW) handle(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	s.mu.Lock()
	s.seen = append(s.seen, request.Clone())
	pgwTEID := s.pgwTEID
	s.mu.Unlock()
	switch request.Header.MessageType {
	case gtpv2.MessageCreateBearerRequest:
		group, _ := request.Find(gtpv2.IEBearerContext, 0)
		children, _ := group.Children()
		pgwUserIE, _ := gtpv2.FindIE(children, gtpv2.IEFTEID, 1)
		pgwUser, err := pgwUserIE.FTEID()
		if err != nil {
			return nil, err
		}
		ebi, _ := gtpv2.NewEBIIE(6, 0)
		remote, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 0x3306, IPv4: netip.MustParseAddr("10.200.0.11")})
		local, _ := gtpv2.NewFTEIDIE(3, pgwUser)
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), remote, local)
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: pgwTEID},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), bearer}}, nil
	case gtpv2.MessageDeleteBearerRequest:
		ebi, ok := request.Find(gtpv2.IEEBI, 1)
		if !ok {
			return nil, fmt.Errorf("delete without a dedicated EBI")
		}
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, gtpv2.IE{Type: gtpv2.IEEBI, Value: ebi.Value}, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerResponse, TEID: pgwTEID},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), bearer}}, nil
	}
	return nil, fmt.Errorf("unexpected %d", request.Header.MessageType)
}

func (s *triggerSGW) last() gtpv2.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.seen) == 0 {
		return gtpv2.Message{}
	}
	return s.seen[len(s.seen)-1]
}

func resourcePGWC(t *testing.T, policy PolicyPeer) (*Gateway, session.Session, netip.AddrPort, *triggerSGW) {
	t.Helper()
	sgw := &triggerSGW{}
	endpoint, err := gtptransport.Listen(netip.MustParseAddrPort("127.0.0.1:0"), sgw.handle, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = endpoint.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	pool, _ := ipam.New(netip.MustParsePrefix("10.98.0.0/24"), netip.MustParseAddr("10.98.0.1"), 10)
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		BearerResourceCommand: true, PolicyPeer: policy}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = g.Serve(ctx) }()
	t.Cleanup(func() { _ = g.Close(); <-served })
	if response := g.createSession(ctx, netip.MustParseAddrPort("127.0.0.1:2123"), makeCreateRequest(t, netip.MustParseAddr("127.0.0.1"))); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	current := g.Sessions()[0]
	sgw.mu.Lock()
	sgw.pgwTEID = current.PGWControl.TEID
	sgw.mu.Unlock()
	return g, current, endpoint.LocalAddr(), sgw
}

func resourceCommand(current session.Session, tad []byte, extra ...gtpv2.IE) gtpv2.Message {
	lbi, _ := gtpv2.NewEBIIE(current.EBI, 0)
	ies := append([]gtpv2.IE{lbi, {Type: gtpv2.IEPTI, Value: []byte{9}}, {Type: ieTAD, Value: tad}}, extra...)
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageBearerResourceCommand, TEID: current.PGWControl.TEID, SequenceNumber: pgwResourceSequence}, IEs: ies}
}

func flowQoS(qci uint8) gtpv2.IE {
	return gtpv2.IE{Type: ieFlowQoS, Value: append([]byte{qci}, make([]byte, 20)...)}
}

// By local policy, a new TFT with a non-GBR QCI creates a dedicated bearer
// and "delete existing TFT" releases it; each Create or Delete Bearer Request
// is the command's triggered request, with its PTI (TS 23.401 5.4.5).
func TestPGWBearerResourceCommandByLocalPolicy(t *testing.T) {
	g, current, sgw, fake := resourcePGWC(t, nil)
	ctx := context.Background()
	createTFT := []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}
	if response, err := g.handleS5(ctx, sgw, resourceCommand(current, createTFT, flowQoS(8))); err != nil || response != nil {
		t.Fatalf("command answered %+v %v; the triggered Create Bearer Request is the answer", response, err)
	}
	created := fake.last()
	if created.Header.MessageType != gtpv2.MessageCreateBearerRequest || created.Header.SequenceNumber != pgwResourceSequence {
		t.Fatalf("SGW got %+v", created.Header)
	}
	if pti, ok := created.Find(gtpv2.IEPTI, 0); !ok || pti.Value[0] != 9 {
		t.Fatal("no PTI in the triggered Create Bearer Request")
	}
	live, _ := g.store.Find(current.ID)
	if _, ok := live.DedicatedBearers[6]; !ok {
		t.Fatalf("dedicated bearer not created: %+v", live.DedicatedBearers)
	}
	release, _ := gtpv2.NewEBIIE(6, 1)
	if response, _ := g.handleS5(ctx, sgw, resourceCommand(current, []byte{0x40}, release)); response != nil {
		t.Fatalf("delete answered %+v", response)
	}
	if deleted := fake.last(); deleted.Header.MessageType != gtpv2.MessageDeleteBearerRequest || deleted.Header.SequenceNumber != pgwResourceSequence {
		t.Fatalf("SGW got %+v", deleted.Header)
	}
	live, _ = g.store.Find(current.ID)
	if len(live.DedicatedBearers) != 0 {
		t.Fatal("dedicated bearer not released")
	}
	// Local policy grants no guaranteed bit rate.
	response, _ := g.handleS5(ctx, sgw, resourceCommand(current, createTFT, flowQoS(1)))
	if response == nil || response.Header.MessageType != gtpv2.MessageBearerResourceFailureIndication || responseCause(t, *response) != causeServiceDenied {
		t.Fatalf("GBR request answered %+v", response)
	}
}

// Under Gx the PCRF would decide, which is not built: the command is refused.
func TestPGWBearerResourceCommandUnderGx(t *testing.T) {
	g, current, sgw, _ := resourcePGWC(t, authorizedPolicy{})
	response, _ := g.handleS5(context.Background(), sgw, resourceCommand(current, []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}, flowQoS(8)))
	if response == nil || responseCause(t, *response) != gtpv2.CauseServiceNotSupported {
		t.Fatalf("answer %+v", response)
	}
}
