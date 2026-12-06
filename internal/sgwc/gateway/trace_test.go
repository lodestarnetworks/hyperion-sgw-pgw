package gateway

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// traceInformation builds a Trace Information IE (TS 29.274 clause 8.31)
// tracing the SGW and the PDN GW on S11 and S5.
func traceInformation(id byte) gtpv2.IE {
	value := []byte{0x00, 0xf1, 0x10, 0x00, 0x00, id}
	value = append(value, make([]byte, 9)...)
	value = append(value, 0x80, 0x01, 0)
	interfaces := make([]byte, 12)
	interfaces[9] = 1<<3 | 1<<1
	interfaces[10] = 1 << 3
	value = append(value, interfaces...)
	value = append(value, netip.MustParseAddr("10.1.2.3").AsSlice()...)
	return gtpv2.IE{Type: gtpv2.IETraceInformation, Value: value}
}

func traceMessage(messageType uint8, ies ...gtpv2.IE) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: deleteTestS11TEID}, IEs: ies}
}

// The MME's Trace Session Activation starts recording the UE's S11 messages
// and reaches every PGW of the UE; Deactivation stops both (TS 32.422 clause
// 4.2.2).
func TestTraceSessionRecordsAndReachesPGWs(t *testing.T) {
	dir := t.TempDir()
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.TraceDirectory = dir }, "internet", "ims")
	ctx := context.Background()
	if response, _ := h.gateway.handleS11(ctx, h.mme, traceMessage(gtpv2.MessageTraceSessionActivation, traceInformation(42))); response != nil {
		t.Fatal("answered a one-way Trace Session Activation")
	}
	if h.gateway.Counters().ActiveTraces != 1 {
		t.Fatalf("counters %+v", h.gateway.Counters())
	}
	waitFor(t, "activation at both PGWs", func() bool { return len(atPGW(h, gtpv2.MessageTraceSessionActivation)) == 2 })
	// Any S11 exchange of the UE is now recorded: request and answer.
	if _, err := h.gateway.handleS11(ctx, h.mme, traceMessage(gtpv2.MessageChangeNotificationRequest, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}})); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "00f11000002a-sgw.jsonl"))
	if err != nil || strings.Count(string(raw), "\n") != 2 || !strings.Contains(string(raw), `"interface":"S11"`) {
		t.Fatalf("trace file %q %v", raw, err)
	}
	reference := gtpv2.NewTraceReferenceIE([6]byte{0x00, 0xf1, 0x10, 0x00, 0x00, 42})
	h.gateway.handleS11(ctx, h.mme, traceMessage(gtpv2.MessageTraceSessionDeactivation, reference))
	if got := h.gateway.Counters(); got.ActiveTraces != 0 || got.TraceActivations != 1 || got.TraceDeactivations != 1 || got.TraceRecords != 2 {
		t.Fatalf("counters %+v", got)
	}
	waitFor(t, "deactivation at both PGWs", func() bool { return len(atPGW(h, gtpv2.MessageTraceSessionDeactivation)) == 2 })
}

// Trace Information in an accepted Create Session Request starts the trace for
// the UE's new S11 context.
func TestCreateSessionTraceInformationStartsTrace(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.TraceDirectory = t.TempDir() })
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS11SGWGTPC, 0x4242, netip.MustParseAddr("127.86.0.1")))
	request := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}, IEs: []gtpv2.IE{traceInformation(7)}}
	response := &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), sender}}
	h.gateway.traceS11(request, response)
	if job, ok := h.gateway.traces.Get(0x4242); !ok || job.Reference[5] != 7 {
		t.Fatal("trace not started from Create Session")
	}
	h.gateway.endTrace(0x4242)
	if h.gateway.Counters().ActiveTraces != 0 {
		t.Fatal("trace outlived the UE")
	}
}

// Without a trace directory the messages are ignored, as before.
func TestTraceOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	h.gateway.handleS11(context.Background(), h.mme, traceMessage(gtpv2.MessageTraceSessionActivation, traceInformation(1)))
	if got := h.gateway.Counters(); got.ActiveTraces != 0 || got.TraceActivations != 0 || len(atPGW(h, gtpv2.MessageTraceSessionActivation)) != 0 {
		t.Fatalf("counters %+v", got)
	}
}
