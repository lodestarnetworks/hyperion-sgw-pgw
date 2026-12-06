package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func suspendPGWC(t *testing.T, enabled bool) (*Gateway, session.Session) {
	t.Helper()
	pool, _ := ipam.New(netip.MustParsePrefix("10.95.0.0/24"), netip.MustParseAddr("10.95.0.1"), 10)
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		SuspendNotification: enabled}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	if response := g.createSession(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), makeCreateRequest(t, netip.MustParseAddr("127.0.0.1"))); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	return g, g.Sessions()[0]
}

func s5Suspend(messageType uint8, teid uint32, lbi uint8) gtpv2.Message {
	ebi, _ := gtpv2.NewEBIIE(lbi, 0)
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid}, IEs: []gtpv2.IE{ebi}}
}

// The PGW acknowledges suspension and resumption of a PDN connection (TS
// 29.274 clauses 7.4.3-7.4.6); Modify Bearer also resumes it.
func TestPGWSuspendAndResume(t *testing.T) {
	g, current := suspendPGWC(t, true)
	sgw := netip.MustParseAddrPort("127.0.0.1:2123")
	ctx := context.Background()
	response, _ := g.handleS5(ctx, sgw, s5Suspend(gtpv2.MessageSuspendNotification, current.PGWControl.TEID, current.EBI))
	if response.Header.MessageType != gtpv2.MessageSuspendAcknowledge || response.Header.TEID != current.SGWControl.TEID || responseCause(t, *response) != gtpv2.CauseRequestAccepted || g.Counters().SuspendedPDNs != 1 {
		t.Fatalf("suspend answered %+v, %d suspended", response, g.Counters().SuspendedPDNs)
	}
	response, _ = g.handleS5(ctx, sgw, s5Suspend(gtpv2.MessageResumeNotification, current.PGWControl.TEID, current.EBI))
	if response.Header.MessageType != gtpv2.MessageResumeAcknowledge || responseCause(t, *response) != gtpv2.CauseRequestAccepted || g.Counters().SuspendedPDNs != 0 {
		t.Fatalf("resume answered %+v", response)
	}
	response, _ = g.handleS5(ctx, sgw, s5Suspend(gtpv2.MessageSuspendNotification, current.PGWControl.TEID, current.EBI+1))
	if responseCause(t, *response) != gtpv2.CauseContextNotFound {
		t.Fatalf("wrong LBI: cause %d", responseCause(t, *response))
	}
	if _, err := g.handleS5(ctx, sgw, s5Suspend(gtpv2.MessageSuspendNotification, current.PGWControl.TEID, current.EBI)); err != nil {
		t.Fatal(err)
	}
	if response, _ := g.handleS5(ctx, sgw, s5ModifyRequest(t, current.PGWControl.TEID, nil, nil)); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("modify bearer refused")
	}
	if got := g.Counters(); got.SuspendedPDNs != 0 || got.Suspends != 2 || got.Resumes != 2 {
		t.Fatalf("counters %+v", got)
	}
}

func TestPGWSuspendOffByDefault(t *testing.T) {
	g, current := suspendPGWC(t, false)
	response, _ := g.handleS5(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), s5Suspend(gtpv2.MessageSuspendNotification, current.PGWControl.TEID, current.EBI))
	if responseCause(t, *response) != gtpv2.CauseServiceNotSupported {
		t.Fatalf("cause %d", responseCause(t, *response))
	}
}
