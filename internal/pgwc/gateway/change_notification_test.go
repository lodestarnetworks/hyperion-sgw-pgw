package gateway

import (
	"bytes"
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// locationPolicy grants the default bearer as requested and records location
// reports, like a Gx peer whose PCRF armed USER_LOCATION_CHANGE.
type locationPolicy struct {
	mu      sync.Mutex
	reports map[string][][]byte
}

func (*locationPolicy) Authorize(_ context.Context, req PolicyRequest) (PolicyGrant, error) {
	return PolicyGrant{SessionID: "pgw.test;location", UplinkBPS: req.APNAMBRUplinkBPS, DownlinkBPS: req.APNAMBRDownlinkBPS, LocationReporting: gtpv2.ChangeReportingTAIAndECGI}, nil
}
func (*locationPolicy) Release(string) {}
func (p *locationPolicy) ReportLocation(id string, location []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.reports == nil {
		p.reports = map[string][][]byte{}
	}
	p.reports[id] = append(p.reports[id], bytes.Clone(location))
	return nil
}
func (p *locationPolicy) reported(id string) [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.reports[id]...)
}

func locationPGWC(t *testing.T, enabled bool) (*Gateway, *locationPolicy, session.Session) {
	t.Helper()
	pool, _ := ipam.New(netip.MustParsePrefix("10.91.0.0/24"), netip.MustParseAddr("10.91.0.1"), 10)
	policy := &locationPolicy{}
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		PolicyPeer: policy, ChangeNotification: enabled}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	response := g.createSession(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), makeCreateRequest(t, netip.MustParseAddr("127.0.0.1")))
	if responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	action, present := response.Find(gtpv2.IEChangeReportingAction, 0)
	if enabled != present || present && (len(action.Value) != 1 || action.Value[0] != gtpv2.ChangeReportingTAIAndECGI) {
		t.Fatalf("Change Reporting Action %+v present=%v with reporting enabled=%v", action, present, enabled)
	}
	sessions := g.Sessions()
	if len(sessions) != 1 {
		t.Fatalf("%d sessions", len(sessions))
	}
	return g, policy, sessions[0]
}

func eutranULI(cell byte) gtpv2.IE {
	return gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x18, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, cell}}
}

func changeNotificationRequest(teid uint32, ies ...gtpv2.IE) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: teid}, IEs: ies}
}

// The PGW answers Change Notification and passes the reported location to the
// PCRF (TS 29.274 clauses 7.3.14-7.3.15, TS 23.401 clause 5.9.2).
func TestChangeNotificationReportsLocation(t *testing.T) {
	g, policy, current := locationPGWC(t, true)
	sgw := netip.MustParseAddrPort("127.0.0.1:2123")
	imsi, _ := gtpv2.NewIMSIIE("001010000000001")
	response, err := g.handleS5(context.Background(), sgw, changeNotificationRequest(current.PGWControl.TEID, imsi, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}, eutranULI(2)))
	if err != nil || response == nil {
		t.Fatalf("no answer: %v", err)
	}
	if response.Header.MessageType != gtpv2.MessageChangeNotificationResponse || response.Header.TEID != current.SGWControl.TEID || responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatalf("answer %+v", response)
	}
	if echoed, ok := response.Find(gtpv2.IEIMSI, 0); !ok || !bytes.Equal(echoed.Value, imsi.Value) {
		t.Fatal("IMSI not echoed")
	}
	want := []byte{130, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 2}
	if reports := policy.reported(current.GxSessionID); len(reports) != 1 || !bytes.Equal(reports[0], want) {
		t.Fatalf("reported %x, want %x", reports, want)
	}
	// RAT Type is mandatory.
	response, _ = g.handleS5(context.Background(), sgw, changeNotificationRequest(current.PGWControl.TEID, eutranULI(3)))
	if responseCause(t, *response) != gtpv2.CauseMandatoryIEMissing {
		t.Fatalf("missing RAT Type: cause %d", responseCause(t, *response))
	}
	// An unknown TEID gets #64.
	response, _ = g.handleS5(context.Background(), sgw, changeNotificationRequest(current.PGWControl.TEID+99, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}))
	if responseCause(t, *response) != gtpv2.CauseContextNotFound {
		t.Fatalf("unknown TEID: cause %d", responseCause(t, *response))
	}
	if got := g.Counters(); got.ChangeNotifications != 1 || got.LocationReports != 1 {
		t.Fatalf("counters %+v", got)
	}
}

// Without the setting the PGW neither asks for reports nor answers them.
func TestChangeNotificationOffByDefault(t *testing.T) {
	g, policy, current := locationPGWC(t, false)
	response, _ := g.handleS5(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), changeNotificationRequest(current.PGWControl.TEID, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}, eutranULI(2)))
	if responseCause(t, *response) != gtpv2.CauseServiceNotSupported {
		t.Fatalf("cause %d", responseCause(t, *response))
	}
	if len(policy.reported(current.GxSessionID)) != 0 {
		t.Fatal("reported a location while switched off")
	}
}

// A Modify Bearer Request that carries the UE's location, as at a path switch
// or TAU, reports it too.
func TestModifyBearerReportsLocation(t *testing.T) {
	g, policy, current := locationPGWC(t, true)
	request := s5ModifyRequest(t, current.PGWControl.TEID, nil, map[uint8]uint32{current.EBI: current.SGWUser.TEID})
	request.IEs = append(request.IEs, eutranULI(7))
	response, err := g.handleS5(context.Background(), netip.MustParseAddrPort("127.0.0.1:2123"), request)
	if err != nil || responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatalf("modify bearer %+v %v", response, err)
	}
	if reports := policy.reported(current.GxSessionID); len(reports) != 1 || reports[0][len(reports[0])-1] != 7 {
		t.Fatalf("reported %x", reports)
	}
}
