package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// restorationSGW answers the PGW-C's Update and Delete Bearer Requests on
// 127.93.0.9:2123, an address no other test uses.
type restorationSGW struct {
	mu   sync.Mutex
	seen []gtpv2.Message
	pgw  uint32
}

var restorationSGWAddr = netip.MustParseAddrPort("127.93.0.9:2123")

func (s *restorationSGW) handle(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	s.mu.Lock()
	s.seen = append(s.seen, request.Clone())
	pgw := s.pgw
	s.mu.Unlock()
	header := gtpv2.Header{Version: gtpv2.Version, HasTEID: true, TEID: pgw}
	accepted := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
	switch request.Header.MessageType {
	case gtpv2.MessageUpdateBearerRequest:
		group, _ := request.Find(gtpv2.IEBearerContext, 0)
		children, _ := group.Children()
		ebi, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, accepted)
		header.MessageType = gtpv2.MessageUpdateBearerResponse
		return &gtpv2.Message{Header: header, IEs: []gtpv2.IE{accepted, bearer}}, nil
	case gtpv2.MessageDeleteBearerRequest:
		linked, _ := request.Find(gtpv2.IEEBI, 0)
		header.MessageType = gtpv2.MessageDeleteBearerResponse
		return &gtpv2.Message{Header: header, IEs: []gtpv2.IE{accepted, linked}}, nil
	case gtpv2.MessageEchoRequest:
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(1)}}, nil
	}
	return nil, fmt.Errorf("unexpected message %d", request.Header.MessageType)
}

func (s *restorationSGW) requests() []gtpv2.Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(s.seen), func(m gtpv2.Message) bool { return m.Header.MessageType == gtpv2.MessageEchoRequest })
}

var restorationPCSCFs = []netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("10.9.0.2")}

// restorationPGWC serves a PGW-C whose APN has two IPv4 P-CSCFs and creates
// one PDN connection whose UE sent containers in its PCO.
func restorationPGWC(t *testing.T, enabled bool, pcscfs []netip.Addr, containers ...uint16) (*Gateway, session.Session, *restorationSGW) {
	t.Helper()
	sgw := &restorationSGW{}
	endpoint, err := gtptransport.Listen(restorationSGWAddr, sgw.handle, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = endpoint.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done; _ = endpoint.Close() })
	pool, _ := ipam.New(netip.MustParsePrefix("10.94.0.0/24"), netip.MustParseAddr("10.94.0.1"), 10)
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.93.0.1:0"), S5Advertise: netip.MustParseAddr("127.93.0.1"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{restorationSGWAddr.Addr()}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		PCSCFIPv4: pcscfs, PCSCFRestoration: enabled}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan struct{})
	go func() { defer close(served); _ = g.Serve(ctx) }()
	t.Cleanup(func() { _ = g.Close(); <-served })
	request := makeCreateRequest(t, restorationSGWAddr.Addr())
	pco := gtpv2.PCO{Extension: true}
	for _, id := range containers {
		pco.Containers = append(pco.Containers, gtpv2.PCOContainer{ID: id})
	}
	pcoIE, err := gtpv2.NewPCOIE(0, pco)
	if err != nil {
		t.Fatal(err)
	}
	request.IEs = gtpv2.UpsertIE(request.IEs, pcoIE)
	if response := g.createSession(ctx, restorationSGWAddr, request); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	current := g.Sessions()[0]
	sgw.mu.Lock()
	sgw.pgw = current.PGWControl.TEID
	sgw.mu.Unlock()
	return g, current, sgw
}

func pcscfAddresses(t *testing.T, m gtpv2.Message) []netip.Addr {
	t.Helper()
	group, ok := m.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		t.Fatal("Update Bearer Request without a bearer context")
	}
	children, _ := group.Children()
	pcoIE, ok := gtpv2.FindIE(children, gtpv2.IEPCO, 0)
	if !ok {
		t.Fatal("bearer context without PCO")
	}
	pco, err := pcoIE.DownlinkPCO()
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Addr
	for _, c := range pco.Containers {
		if c.ID != gtpv2.PCOContainerPCSCFIPv4 || len(c.Contents) != 4 {
			t.Fatalf("unexpected container %#04x %x", c.ID, c.Contents)
		}
		out = append(out, netip.AddrFrom4([4]byte(c.Contents)))
	}
	return out
}

// A UE that announced P-CSCF re-selection support gets the remaining P-CSCFs
// in an Update Bearer Request for its default bearer (TS 23.380 clause 5.4,
// TS 29.274 table 7.2.15-2); its PDN connection stays up.
func TestPCSCFRestorationUpdatesSupportingUE(t *testing.T) {
	g, current, sgw := restorationPGWC(t, true, restorationPCSCFs, gtpv2.PCOContainerPCSCFReselect, gtpv2.PCOContainerPCSCFIPv4)
	if got := g.RestorePCSCF(context.Background(), current.ID, restorationPCSCFs[:1]); got != PCSCFUpdated {
		t.Fatalf("outcome %s", got)
	}
	seen := sgw.requests()
	if len(seen) != 1 || seen[0].Header.MessageType != gtpv2.MessageUpdateBearerRequest || seen[0].Header.TEID != current.SGWControl.TEID {
		t.Fatalf("requests %+v", seen)
	}
	group, _ := seen[0].Find(gtpv2.IEBearerContext, 0)
	children, _ := group.Children()
	if ebi, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0); len(ebi.Value) != 1 || ebi.Value[0] != current.EBI {
		t.Fatalf("bearer %x, want default EBI %d", ebi.Value, current.EBI)
	}
	if got := pcscfAddresses(t, seen[0]); !slices.Equal(got, restorationPCSCFs[1:]) {
		t.Fatalf("P-CSCF list %v, want %v", got, restorationPCSCFs[1:])
	}
	if sessions := g.Sessions(); len(sessions) != 1 || sessions[0].State != session.StateActive {
		t.Fatalf("PDN connection changed: %+v", sessions)
	}
	if c := g.Counters(); c.PCSCFUpdates != 1 || c.PCSCFReleases != 0 || c.PCSCFFailures != 0 {
		t.Fatalf("counters %+v", c)
	}
}

// Any other UE has its PDN connection released with cause #8 "Reactivation
// requested" (TS 29.274 clause 7.2.9.2), and the PGW-C then withdraws it.
func TestPCSCFRestorationReleasesOtherUEs(t *testing.T) {
	for name, containers := range map[string][]uint16{
		"no re-selection support":   {gtpv2.PCOContainerPCSCFIPv4},
		"no P-CSCF left to give it": {gtpv2.PCOContainerPCSCFReselect, gtpv2.PCOContainerPCSCFIPv4},
	} {
		t.Run(name, func(t *testing.T) {
			g, current, sgw := restorationPGWC(t, true, restorationPCSCFs, containers...)
			failed := []netip.Addr(nil)
			if slices.Contains(containers, gtpv2.PCOContainerPCSCFReselect) {
				failed = restorationPCSCFs
			}
			if got := g.RestorePCSCF(context.Background(), current.ID, failed); got != PCSCFReleased {
				t.Fatalf("outcome %s", got)
			}
			seen := sgw.requests()
			if len(seen) != 1 || seen[0].Header.MessageType != gtpv2.MessageDeleteBearerRequest {
				t.Fatalf("requests %+v", seen)
			}
			linked, ok := seen[0].Find(gtpv2.IEEBI, 0)
			cause, _ := seen[0].Find(gtpv2.IECause, 0)
			if !ok || linked.Value[0] != current.EBI || len(cause.Value) == 0 || cause.Value[0] != gtpv2.CauseReactivationRequested {
				t.Fatalf("Delete Bearer Request %+v", seen[0])
			}
			deadline := time.Now().Add(5 * time.Second)
			for len(g.Sessions()) != 0 {
				if time.Now().After(deadline) {
					t.Fatalf("PDN connection not withdrawn: %+v", g.Sessions())
				}
				time.Sleep(10 * time.Millisecond)
			}
			if c := g.Counters(); c.PCSCFReleases != 1 || c.PCSCFUpdates != 0 {
				t.Fatalf("counters %+v", c)
			}
		})
	}
}

func pcriModify(t *testing.T, current session.Session) gtpv2.Message {
	request := s5ModifyRequest(t, current.PGWControl.TEID, nil, map[uint8]uint32{current.EBI: current.SGWUser.TEID})
	request.IEs = append(request.IEs, gtpv2.IE{Type: gtpv2.IEIndication, Value: []byte{0, 0, 0, 0, 0x04, 0}})
	return request
}

// A Modify Bearer Request with the PCRI flag (HSS-based restoration, TS
// 23.380 clause 5.4.2) is answered, then restoration follows.
func TestPCSCFRestorationOnPCRI(t *testing.T) {
	g, current, sgw := restorationPGWC(t, true, restorationPCSCFs, gtpv2.PCOContainerPCSCFReselect, gtpv2.PCOContainerPCSCFIPv4)
	response, err := g.handleS5(context.Background(), restorationSGWAddr, pcriModify(t, current))
	if err != nil || responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatalf("modify bearer %+v %v", response, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(sgw.requests()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no restoration after PCRI")
		}
		time.Sleep(10 * time.Millisecond)
	}
	seen := sgw.requests()
	if seen[0].Header.MessageType != gtpv2.MessageUpdateBearerRequest || !slices.Equal(pcscfAddresses(t, seen[0]), restorationPCSCFs) {
		t.Fatalf("restoration %+v", seen[0])
	}
}

// Off by default: PCRI is ignored and the operator call is refused. An APN
// without P-CSCFs has nothing to restore (TestPCSCFRestorationNotApplicable).
func TestPCSCFRestorationOff(t *testing.T) {
	g, current, sgw := restorationPGWC(t, false, restorationPCSCFs, gtpv2.PCOContainerPCSCFReselect, gtpv2.PCOContainerPCSCFIPv4)
	if got := g.RestorePCSCF(context.Background(), current.ID, nil); got != PCSCFDisabled {
		t.Fatalf("outcome %s", got)
	}
	if response, _ := g.handleS5(context.Background(), restorationSGWAddr, pcriModify(t, current)); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("modify bearer refused")
	}
	time.Sleep(pcscfTriggerDelay + 300*time.Millisecond)
	if seen := sgw.requests(); len(seen) != 0 {
		t.Fatalf("restoration while switched off: %+v", seen)
	}
}

func TestPCSCFRestorationNotApplicable(t *testing.T) {
	other, current, _ := restorationPGWC(t, true, nil, gtpv2.PCOContainerPCSCFReselect)
	if got := other.RestorePCSCF(context.Background(), current.ID, nil); got != PCSCFNotApplicable {
		t.Fatalf("APN without P-CSCF: %s", got)
	}
	if got := other.RestorePCSCF(context.Background(), current.ID+1000, nil); got != PCSCFGone {
		t.Fatalf("unknown PDN: %s", got)
	}
}

func TestRequestedPCSCF(t *testing.T) {
	pco := gtpv2.PCO{Containers: []gtpv2.PCOContainer{{ID: gtpv2.PCOContainerPCSCFReselect}, {ID: gtpv2.PCOContainerPCSCFIPv4}, {ID: gtpv2.PCOContainerPCSCFIPv6}}}
	if got := requestedPCSCF(pco, gtpv2.PDNTypeIPv4, false); got != (pcscfSupport{reselect: true, ipv4: true}) {
		t.Fatalf("IPv4 PDN: %+v", got)
	}
	if got := requestedPCSCF(pco, gtpv2.PDNTypeIPv4v6, true); got != (pcscfSupport{reselect: true, ipv4: true, ipv6: true, extended: true}) {
		t.Fatalf("IPv4v6 PDN over ePCO: %+v", got)
	}
	if got := requestedPCSCF(gtpv2.PCO{}, gtpv2.PDNTypeIPv6, false); got != (pcscfSupport{}) {
		t.Fatalf("no PCO request: %+v", got)
	}
}
