package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// forwardingTestPlane records indirect forwarding changes per PFCP session.
type forwardingTestPlane struct {
	*recoveryUserPlane
	mu      sync.Mutex
	added   map[uint64][]pfcpclient.Forwarding
	removed map[uint64][]pfcpclient.Forwarding
	failAdd map[uint64]error
}

func (p *forwardingTestPlane) AddForwarding(_ context.Context, s *pfcpclient.Session, tunnels []pfcpclient.Forwarding) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.failAdd[s.CPSEID]; err != nil {
		return err
	}
	p.added[s.CPSEID] = append(p.added[s.CPSEID], tunnels...)
	return nil
}

func (p *forwardingTestPlane) RemoveForwarding(_ context.Context, s *pfcpclient.Session, tunnels []pfcpclient.Forwarding) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.removed[s.CPSEID] = append(p.removed[s.CPSEID], tunnels...)
	return nil
}

func (p *forwardingTestPlane) snapshot() (added, removed map[uint64][]pfcpclient.Forwarding) {
	p.mu.Lock()
	defer p.mu.Unlock()
	added, removed = make(map[uint64][]pfcpclient.Forwarding), make(map[uint64][]pfcpclient.Forwarding)
	for k, v := range p.added {
		added[k] = append([]pfcpclient.Forwarding(nil), v...)
	}
	for k, v := range p.removed {
		removed[k] = append([]pfcpclient.Forwarding(nil), v...)
	}
	return added, removed
}

// forwardingHarness serves an SGW-C holding one PDN connection per APN on one
// S11 context: EBI 5 for the first, 6 for the second.
func forwardingHarness(t *testing.T, configure func(*Config), apns ...string) (*Gateway, *forwardingTestPlane, netip.AddrPort) {
	t.Helper()
	mmeIP := netip.MustParseAddr("127.86.0.9")
	store := session.NewStore()
	for index, apn := range apns {
		createDeleteTestSession(t, store, mmeIP, apn, uint32(index))
	}
	plane := &forwardingTestPlane{recoveryUserPlane: &recoveryUserPlane{},
		added: map[uint64][]pfcpclient.Forwarding{}, removed: map[uint64][]pfcpclient.Forwarding{}, failAdd: map[uint64]error{}}
	cfg := Config{
		S11Listen: netip.MustParseAddrPort("127.86.0.1:0"), S11Advertise: netip.MustParseAddr("127.86.0.1"),
		S5Listen: netip.MustParseAddrPort("127.86.0.3:0"), S5Advertise: netip.MustParseAddr("127.86.0.3"),
		PGWControl:   netip.MustParseAddrPort("127.86.0.2:2123"),
		SGWUAccessIP: netip.MustParseAddr("127.86.0.4"), SGWUCoreIP: netip.MustParseAddr("127.86.0.5"),
		AllowedMME: []netip.Addr{mmeIP}, RecoveryCounter: 1, ProcedureTimeout: 2 * time.Second,
		SubscriberSalt: []byte("forwarding-test"), Transport: gtptransport.DefaultConfig(),
		IndirectForwarding: true,
	}
	if configure != nil {
		configure(&cfg)
	}
	gateway, err := New(cfg, store, plane)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = gateway.Close() })
	return gateway, plane, netip.AddrPortFrom(mmeIP, gtpControlPort)
}

type forwardingRequestBearer struct {
	ebi              uint8
	downlink, uplink uint32 // target eNodeB TEIDs, zero when absent
}

func createForwardingRequest(t *testing.T, bearers ...forwardingRequestBearer) gtpv2.Message {
	t.Helper()
	target := netip.MustParseAddr("127.86.0.20")
	ies := make([]gtpv2.IE, 0, len(bearers))
	for _, b := range bearers {
		ebi, _ := gtpv2.NewEBIIE(b.ebi, 0)
		children := []gtpv2.IE{ebi}
		if b.downlink != 0 {
			f, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceENodeBDLForwardingGTPU, b.downlink, target))
			if err != nil {
				t.Fatal(err)
			}
			children = append(children, f)
		}
		if b.uplink != 0 {
			f, err := gtpv2.NewFTEIDIE(4, gtpv2.EndpointFTEID(gtpv2.InterfaceENodeBULForwardingGTPU, b.uplink, target))
			if err != nil {
				t.Fatal(err)
			}
			children = append(children, f)
		}
		grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err != nil {
			t.Fatal(err)
		}
		ies = append(ies, grouped)
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateIndirectDataForwardingTunnelRequest, TEID: deleteTestS11TEID},
		IEs:    ies,
	}
}

func deleteForwardingRequest() gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteIndirectDataForwardingTunnelRequest, TEID: deleteTestS11TEID}}
}

// forwardingResponseBearers returns, per EBI, the bearer cause and the SGW
// forwarding F-TEIDs by instance.
func forwardingResponseBearers(t *testing.T, response gtpv2.Message) map[uint8]struct {
	cause  uint8
	fteids map[uint8]gtpv2.FTEID
} {
	t.Helper()
	out := map[uint8]struct {
		cause  uint8
		fteids map[uint8]gtpv2.FTEID
	}{}
	for _, group := range gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0) {
		children, err := group.Children()
		if err != nil {
			t.Fatal(err)
		}
		ebiIE, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		ebi, _ := ebiIE.EBI()
		causeIE, _ := gtpv2.FindIE(children, gtpv2.IECause, 0)
		cause, _ := causeIE.Cause()
		entry := struct {
			cause  uint8
			fteids map[uint8]gtpv2.FTEID
		}{cause: cause.Value, fteids: map[uint8]gtpv2.FTEID{}}
		for _, child := range children {
			if child.Type == gtpv2.IEFTEID {
				f, err := child.FTEID()
				if err != nil {
					t.Fatal(err)
				}
				entry.fteids[child.Instance] = f
			}
		}
		out[ebi] = entry
	}
	return out
}

// Create Indirect Data Forwarding Tunnel allocates S1-U SGW forwarding tunnels
// per bearer, installs them on each PDN connection's SGW-U session, and
// reports an unknown bearer on its own (TS 29.274 clauses 7.2.18-7.2.19).
// Delete Indirect Data Forwarding Tunnel removes them.
func TestIndirectForwardingTunnelsForS1Handover(t *testing.T) {
	g, plane, mme := forwardingHarness(t, nil, "internet", "ims")
	ctx := context.Background()
	response, err := g.handleS11(ctx, mme, createForwardingRequest(t,
		forwardingRequestBearer{ebi: 5, downlink: 0x7001, uplink: 0x7002},
		forwardingRequestBearer{ebi: 6, downlink: 0x7003},
		forwardingRequestBearer{ebi: 9, downlink: 0x7004}))
	if err != nil || response == nil {
		t.Fatalf("no response: %v", err)
	}
	cause, _ := messageCause(*response)
	if response.Header.MessageType != gtpv2.MessageCreateIndirectDataForwardingTunnelResponse || response.Header.TEID != deleteTestMMETEID || cause != gtpv2.CauseRequestAcceptedPartially {
		t.Fatalf("response type %d TEID %#x cause %d", response.Header.MessageType, response.Header.TEID, cause)
	}
	bearers := forwardingResponseBearers(t, *response)
	access := netip.MustParseAddr("127.86.0.4")
	internetDL, internetUL, imsDL := bearers[5].fteids[0], bearers[5].fteids[4], bearers[6].fteids[0]
	if bearers[5].cause != gtpv2.CauseRequestAccepted || internetDL.InterfaceType != gtpv2.InterfaceSGWDLForwardingGTPU || internetDL.IPv4 != access ||
		internetUL.InterfaceType != gtpv2.InterfaceSGWULForwardingGTPU || internetUL.IPv4 != access || internetDL.TEID == internetUL.TEID {
		t.Fatalf("EBI 5: %+v", bearers[5])
	}
	if bearers[6].cause != gtpv2.CauseRequestAccepted || imsDL.TEID == 0 || len(bearers[6].fteids) != 1 {
		t.Fatalf("EBI 6: %+v", bearers[6])
	}
	if bearers[9].cause != gtpv2.CauseContextNotFound || len(bearers[9].fteids) != 0 {
		t.Fatalf("unknown EBI 9: %+v", bearers[9])
	}
	added, _ := plane.snapshot()
	internet, ims := added[0x0400], added[0x0401]
	if len(internet) != 2 || len(ims) != 1 {
		t.Fatalf("installed %v", added)
	}
	want := map[uint32]pfcpclient.Forwarding{
		internetDL.TEID: {PDR: 0xf00a, FAR: 0xf000a, QCI: 9, Local: pfcpclient.Tunnel{TEID: internetDL.TEID, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x7001, IP: netip.MustParseAddr("127.86.0.20")}},
		internetUL.TEID: {PDR: 0xf00b, FAR: 0xf000b, QCI: 9, Local: pfcpclient.Tunnel{TEID: internetUL.TEID, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x7002, IP: netip.MustParseAddr("127.86.0.20")}},
		imsDL.TEID:      {PDR: 0xf00c, FAR: 0xf000c, QCI: 9, Local: pfcpclient.Tunnel{TEID: imsDL.TEID, IP: access}, Remote: pfcpclient.Tunnel{TEID: 0x7003, IP: netip.MustParseAddr("127.86.0.20")}},
	}
	for _, tunnel := range append(internet, ims...) {
		if want[tunnel.Local.TEID] != tunnel {
			t.Fatalf("tunnel %+v, want %+v", tunnel, want[tunnel.Local.TEID])
		}
	}
	if got := g.Counters(); got.ForwardingTunnels != 3 || got.ForwardingRequests != 1 {
		t.Fatalf("counters %+v", got)
	}

	response, err = g.handleS11(ctx, mme, deleteForwardingRequest())
	if cause, _ := messageCause(*response); err != nil || response.Header.MessageType != gtpv2.MessageDeleteIndirectDataForwardingTunnelResponse || cause != gtpv2.CauseRequestAccepted || response.Header.TEID != deleteTestMMETEID {
		t.Fatalf("delete response %+v %v", response, err)
	}
	_, removed := plane.snapshot()
	if len(removed[0x0400]) != 2 || len(removed[0x0401]) != 1 || g.Counters().ForwardingTunnels != 0 {
		t.Fatalf("removed %v, tunnels %d", removed, g.Counters().ForwardingTunnels)
	}
	// A repeated Delete finds nothing left and still succeeds.
	response, _ = g.handleS11(ctx, mme, deleteForwardingRequest())
	if cause, _ := messageCause(*response); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("repeated delete cause %d", cause)
	}
}

// Without the setting both requests keep the cause #68 answer.
func TestIndirectForwardingOffByDefault(t *testing.T) {
	g, plane, mme := forwardingHarness(t, func(c *Config) { c.IndirectForwarding = false }, "internet")
	for _, request := range []gtpv2.Message{createForwardingRequest(t, forwardingRequestBearer{ebi: 5, downlink: 0x7001}), deleteForwardingRequest()} {
		response, err := g.handleS11(context.Background(), mme, request)
		if cause, _ := messageCause(*response); err != nil || cause != gtpv2.CauseServiceNotSupported || response.Header.MessageType != request.Header.MessageType+1 {
			t.Fatalf("message %d answered %+v", request.Header.MessageType, response)
		}
	}
	if added, _ := plane.snapshot(); len(added) != 0 {
		t.Fatal("installed tunnels while switched off")
	}
}

// Tunnels the MME never deletes are removed by the backstop timer.
func TestIndirectForwardingBackstopRemovesTunnels(t *testing.T) {
	g, plane, mme := forwardingHarness(t, func(c *Config) { c.IndirectForwardingHold = 50 * time.Millisecond }, "internet")
	if _, err := g.handleS11(context.Background(), mme, createForwardingRequest(t, forwardingRequestBearer{ebi: 5, downlink: 0x7001})); err != nil {
		t.Fatal(err)
	}
	// Expiry is counted before the asynchronous PFCP removal finishes.
	waitFor(t, "backstop removal", func() bool {
		_, removed := plane.snapshot()
		return g.Counters().ForwardingExpired == 1 && len(removed[0x0400]) != 0
	})
	if _, removed := plane.snapshot(); len(removed[0x0400]) != 1 || g.Counters().ForwardingTunnels != 0 {
		t.Fatalf("backstop removed %v", removed)
	}
}

// Only the MME that owns the S11 context may ask for forwarding.
func TestIndirectForwardingRefusesAnotherMME(t *testing.T) {
	g, plane, _ := forwardingHarness(t, func(c *Config) {
		c.AllowedMME = append(c.AllowedMME, netip.MustParseAddr("127.86.0.19"))
	}, "internet")
	response, _ := g.handleS11(context.Background(), netip.MustParseAddrPort("127.86.0.19:2123"), createForwardingRequest(t, forwardingRequestBearer{ebi: 5, downlink: 0x7001}))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("foreign MME got cause %d", cause)
	}
	if added, _ := plane.snapshot(); len(added) != 0 {
		t.Fatal("installed tunnels for a foreign MME")
	}
}

// A PDN connection whose SGW-U refuses the rules fails the whole request and
// undoes the PDN connections already installed.
func TestIndirectForwardingIsAllOrNothing(t *testing.T) {
	g, plane, mme := forwardingHarness(t, nil, "internet", "ims")
	plane.failAdd[0x0401] = errors.New("SGW-U refused")
	response, _ := g.handleS11(context.Background(), mme, createForwardingRequest(t,
		forwardingRequestBearer{ebi: 5, downlink: 0x7001}, forwardingRequestBearer{ebi: 6, downlink: 0x7003}))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseSystemFailure {
		t.Fatalf("cause %d", cause)
	}
	added, removed := plane.snapshot()
	if len(added[0x0400]) != 1 || len(removed[0x0400]) != 1 || g.Counters().ForwardingTunnels != 0 {
		t.Fatalf("added %v removed %v", added, removed)
	}
}

// A new request replaces the tunnels of an earlier attempt, and tunnels go
// with a PDN connection that is deleted.
func TestIndirectForwardingReplacedAndReleasedWithPDN(t *testing.T) {
	g, plane, mme := forwardingHarness(t, nil, "internet")
	ctx := context.Background()
	for range 2 {
		if _, err := g.handleS11(ctx, mme, createForwardingRequest(t, forwardingRequestBearer{ebi: 5, downlink: 0x7001})); err != nil {
			t.Fatal(err)
		}
	}
	if added, removed := plane.snapshot(); len(added[0x0400]) != 2 || len(removed[0x0400]) != 1 || g.Counters().ForwardingTunnels != 1 {
		t.Fatalf("replacement: added %v removed %v", added, removed)
	}
	current, _ := g.store.FindBySubscriberAndEBI("delete-session-subscriber", 5)
	if err := g.releasePDN(ctx, current); err != nil {
		t.Fatal(err)
	}
	if g.Counters().ForwardingTunnels != 0 {
		t.Fatal("tunnels outlived their PDN connection")
	}
}

// Malformed requests are refused whole: no Bearer Context, a missing EBI or a
// bearer without a destination.
func TestIndirectForwardingRequestValidation(t *testing.T) {
	g, _, mme := forwardingHarness(t, nil, "internet")
	empty := createForwardingRequest(t)
	response, _ := g.handleS11(context.Background(), mme, empty)
	if cause, _ := messageCause(*response); cause != gtpv2.CauseMandatoryIEMissing {
		t.Fatalf("empty request cause %d", cause)
	}
	response, _ = g.handleS11(context.Background(), mme, createForwardingRequest(t, forwardingRequestBearer{ebi: 5}))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseConditionalIEMissing {
		t.Fatalf("bearer without destination: cause %d", cause)
	}
}
