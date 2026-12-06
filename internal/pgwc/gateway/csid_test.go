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

func connectionSetPGWC(t *testing.T, enabled bool) (*Gateway, session.Session, *gtpv2.Message) {
	t.Helper()
	pool, _ := ipam.New(netip.MustParsePrefix("10.97.0.0/24"), netip.MustParseAddr("10.97.0.1"), 10)
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		FQCSID: enabled}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	request := makeCreateRequest(t, netip.MustParseAddr("127.0.0.1"))
	mmeSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDForAddress(netip.MustParseAddr("10.0.11.1"), 4))
	sgwSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDSGWInstance, gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.0.0.1"), 1))
	request.IEs = append(request.IEs, mmeSet, sgwSet)
	response := g.createSession(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), request)
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	return g, g.Sessions()[0], response
}

func pgwConnectionSetRequest(t *testing.T, messageType uint8, teid uint32, instance uint8, owner netip.Addr, csid uint16) gtpv2.Message {
	t.Helper()
	ie, err := gtpv2.NewFQCSIDIE(instance, gtpv2.FQCSIDForAddress(owner, csid))
	if err != nil {
		t.Fatal(err)
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid}, IEs: []gtpv2.IE{ie}}
}

// The PGW names its connection set in Create Session Response and withdraws
// the PDN connections of an MME or SGW set the SGW reports failed (TS 23.007
// clause 17).
func TestPGWConnectionSetFailureWithdrawsPDNs(t *testing.T) {
	g, current, response := connectionSetPGWC(t, true)
	if ie, ok := response.Find(gtpv2.IEFQCSID, gtpv2.FQCSIDPGWResponse); !ok {
		t.Fatal("no PGW-FQ-CSID in Create Session Response")
	} else if f, err := ie.FQCSID(); err != nil || f.CSIDs[0] != pgwConnectionSet {
		t.Fatalf("PGW-FQ-CSID %+v %v", f, err)
	}
	sgw := netip.MustParseAddrPort("127.0.0.1:2123")
	// Another MME's set leaves the PDN alone.
	answer, _ := g.handleS5(context.Background(), sgw, pgwConnectionSetRequest(t, gtpv2.MessageDeletePDNConnectionSetRequest, 0, gtpv2.FQCSIDMMEInstance, netip.MustParseAddr("10.0.11.2"), 4))
	if responseCause(t, *answer) != gtpv2.CauseRequestAccepted {
		t.Fatalf("cause %d", responseCause(t, *answer))
	}
	if s, _ := g.store.Find(current.ID); s.State == session.StateDeleting {
		t.Fatal("withdrew a PDN of another MME set")
	}
	answer, _ = g.handleS5(context.Background(), sgw, pgwConnectionSetRequest(t, gtpv2.MessageDeletePDNConnectionSetRequest, 0, gtpv2.FQCSIDMMEInstance, netip.MustParseAddr("10.0.11.1"), 4))
	if answer.Header.MessageType != gtpv2.MessageDeletePDNConnectionSetResponse || responseCause(t, *answer) != gtpv2.CauseRequestAccepted {
		t.Fatalf("answer %+v", answer)
	}
	if s, _ := g.store.Find(current.ID); s.State != session.StateDeleting {
		t.Fatal("PDN of the failed MME set not withdrawn")
	}
	if got := g.Counters(); got.ConnectionSetDeletes != 2 || got.ConnectionSetPDNs != 1 {
		t.Fatalf("counters %+v", got)
	}
}

// Update PDN Connection Set records the new MME set and answers with the PGW's.
func TestPGWUpdateConnectionSet(t *testing.T) {
	g, current, _ := connectionSetPGWC(t, true)
	sgw := netip.MustParseAddrPort("127.0.0.1:2123")
	update := pgwConnectionSetRequest(t, gtpv2.MessageUpdatePDNConnectionSetRequest, current.PGWControl.TEID, gtpv2.FQCSIDSGWInstance, netip.MustParseAddr("127.0.0.1"), 1)
	newMME, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDForAddress(netip.MustParseAddr("10.0.11.9"), 6))
	update.IEs = append(update.IEs, newMME)
	answer, _ := g.handleS5(context.Background(), sgw, update)
	if answer.Header.MessageType != gtpv2.MessageUpdatePDNConnectionSetResponse || answer.Header.TEID != current.SGWControl.TEID || responseCause(t, *answer) != gtpv2.CauseRequestAccepted {
		t.Fatalf("answer %+v", answer)
	}
	if _, ok := answer.Find(gtpv2.IEFQCSID, gtpv2.FQCSIDPGWResponse); !ok {
		t.Fatal("no PGW-FQ-CSID in the answer")
	}
	g.handleS5(context.Background(), sgw, pgwConnectionSetRequest(t, gtpv2.MessageDeletePDNConnectionSetRequest, 0, gtpv2.FQCSIDMMEInstance, netip.MustParseAddr("10.0.11.9"), 6))
	if s, _ := g.store.Find(current.ID); s.State != session.StateDeleting {
		t.Fatal("updated MME set not honoured")
	}
}

func TestPGWConnectionSetOffByDefault(t *testing.T) {
	g, current, response := connectionSetPGWC(t, false)
	if _, ok := response.Find(gtpv2.IEFQCSID, gtpv2.FQCSIDPGWResponse); ok {
		t.Fatal("PGW-FQ-CSID sent while switched off")
	}
	answer, _ := g.handleS5(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), pgwConnectionSetRequest(t, gtpv2.MessageDeletePDNConnectionSetRequest, 0, gtpv2.FQCSIDMMEInstance, netip.MustParseAddr("10.0.11.1"), 4))
	if responseCause(t, *answer) == gtpv2.CauseRequestAccepted {
		t.Fatal("accepted while switched off")
	}
	if s, _ := g.store.Find(current.ID); s.State == session.StateDeleting {
		t.Fatal("withdrew while switched off")
	}
}
