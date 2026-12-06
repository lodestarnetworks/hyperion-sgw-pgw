package gateway

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func pgwTraceInformation(id byte) gtpv2.IE {
	value := []byte{0x00, 0xf1, 0x10, 0x00, 0x00, id}
	value = append(value, make([]byte, 9)...)
	value = append(value, 0x80, 0x01, 0)
	interfaces := make([]byte, 12)
	interfaces[10] = 1 << 3 // PDN GW: S5
	value = append(value, interfaces...)
	value = append(value, netip.MustParseAddr("10.1.2.3").AsSlice()...)
	return gtpv2.IE{Type: gtpv2.IETraceInformation, Value: value}
}

// The PGW records a traced PDN connection's S5 exchanges from activation to
// deactivation; Trace Information in Create Session starts a trace too.
func TestPGWTraceSession(t *testing.T) {
	dir := t.TempDir()
	pool, _ := ipam.New(netip.MustParsePrefix("10.96.0.0/24"), netip.MustParseAddr("10.96.0.1"), 10)
	g, err := New(Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"), PGWUUserIP: netip.MustParseAddr("10.200.0.21"),
		AllowedSGW: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, APN: "lodestartest", ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		TraceDirectory: dir}, session.NewStore(), pool, &fakeUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	sgw := netip.MustParseAddrPort("127.0.0.1:2123")
	ctx := context.Background()
	if response := g.createSession(ctx, sgw, makeCreateRequest(t, netip.MustParseAddr("127.0.0.1"))); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("create session refused")
	}
	current := g.Sessions()[0]
	activation := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageTraceSessionActivation, TEID: current.PGWControl.TEID}, IEs: []gtpv2.IE{pgwTraceInformation(9)}}
	if response, _ := g.handleS5(ctx, sgw, activation); response != nil || g.Counters().ActiveTraces != 1 {
		t.Fatalf("activation: response %+v, %d active", response, g.Counters().ActiveTraces)
	}
	if response, _ := g.handleS5(ctx, sgw, s5ModifyRequest(t, current.PGWControl.TEID, nil, nil)); responseCause(t, *response) != gtpv2.CauseRequestAccepted {
		t.Fatal("modify bearer refused")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "00f110000009-pgw.jsonl"))
	if err != nil || strings.Count(string(raw), "\n") != 2 {
		t.Fatalf("trace file %q %v", raw, err)
	}
	deactivation := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageTraceSessionDeactivation, TEID: current.PGWControl.TEID},
		IEs: []gtpv2.IE{gtpv2.NewTraceReferenceIE([6]byte{0x00, 0xf1, 0x10, 0x00, 0x00, 9})}}
	g.handleS5(ctx, sgw, deactivation)
	if g.Counters().ActiveTraces != 0 {
		t.Fatal("deactivation left the trace running")
	}
	request := makeCreateRequestForAPN(t, netip.MustParseAddr("127.0.0.1"), "lodestartest", 6, 300, 400)
	imsi, _ := gtpv2.NewIMSIIE("001010000000777")
	request.IEs = gtpv2.UpsertIE(gtpv2.UpsertIE(request.IEs, imsi), pgwTraceInformation(10))
	if response, _ := g.handleS5(ctx, sgw, request); responseCause(t, *response) != gtpv2.CauseRequestAccepted || g.Counters().ActiveTraces != 1 {
		t.Fatalf("create session with trace: %d active", g.Counters().ActiveTraces)
	}
}
