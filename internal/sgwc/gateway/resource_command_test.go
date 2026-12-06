package gateway

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

const resourceCommandSequence = 1<<23 | 0x77

func bearerResourceCommand(lbi uint8, withTAD bool) gtpv2.Message {
	ebi, _ := gtpv2.NewEBIIE(lbi, 0)
	ies := []gtpv2.IE{ebi, {Type: gtpv2.IEPTI, Value: []byte{9}}}
	if withTAD {
		// TS 24.008 TFT: create new TFT, one filter towards a remote port.
		ies = append(ies, gtpv2.IE{Type: ieTAD, Value: []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}})
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageBearerResourceCommand, TEID: deleteTestS11TEID, SequenceNumber: resourceCommandSequence}, IEs: ies}
}

// triggeredCreateBearer is the PGW's Create Bearer Request answering the
// command: a new dedicated bearer for the internet PDN, with the command's PTI.
func triggeredCreateBearer() gtpv2.Message {
	linked, _ := gtpv2.NewEBIIE(5, 0)
	unassigned := gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}}
	pgwUser, _ := gtpv2.NewFTEIDIE(1, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 0x901, IPv4: netip.MustParseAddr("127.86.0.6")})
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 1, 2, 64_000, 64_000, 64_000, 64_000)
	tft := gtpv2.IE{Type: gtpv2.IEBearerTFT, Value: []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}}
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, unassigned, tft, pgwUser, qos)
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: deleteTestS5Base},
		IEs:    []gtpv2.IE{linked, {Type: gtpv2.IEPTI, Value: []byte{9}}, bearer},
	}
}

// The command reaches the PGW, whose triggered Create Bearer Request goes to
// the MME on the command's sequence number with its PTI, and the new bearer
// is committed (TS 23.401 clause 5.4.5, TS 29.274 clauses 7.2.5 and 7.6).
func TestBearerResourceCommandRelaysTriggeredCreateBearer(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.BearerResourceCommand = true }, "internet")
	var pgwAnswer gtpv2.Message
	pgwDone := make(chan struct{})
	h.pgw.setResourceCommand(func(ctx context.Context, peer netip.AddrPort, command gtpv2.Message) (*gtpv2.Message, error) {
		defer close(pgwDone)
		if command.Header.TEID != deleteTestPGWBase || command.Header.SequenceNumber < 1<<23 {
			t.Errorf("relayed command %+v", command.Header)
		}
		response, err := h.pgw.endpoint.DoTriggeredCreateBearer(ctx, peer, command.Header.SequenceNumber, triggeredCreateBearer())
		if err != nil {
			t.Error(err)
		}
		pgwAnswer = response
		return nil, nil
	})
	var mu sync.Mutex
	var mmeSaw gtpv2.Message
	mme, err := gtptransport.Listen(h.mme, func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		mu.Lock()
		mmeSaw = request.Clone()
		mu.Unlock()
		ebi, _ := gtpv2.NewEBIIE(7, 0)
		access, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x778, IPv4: netip.MustParseAddr("127.86.0.30")})
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), access)
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: deleteTestS11TEID},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), bearer}}, nil
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = mme.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	if response, err := h.gateway.handleS11(ctx, h.mme, bearerResourceCommand(5, true)); err != nil || response != nil {
		t.Fatalf("command answered %+v %v; the triggered Create Bearer Request is the answer", response, err)
	}
	<-pgwDone
	mu.Lock()
	defer mu.Unlock()
	if mmeSaw.Header.MessageType != gtpv2.MessageCreateBearerRequest || mmeSaw.Header.SequenceNumber != resourceCommandSequence {
		t.Fatalf("MME got %+v, want a Create Bearer Request on the command's sequence", mmeSaw.Header)
	}
	if pti, ok := mmeSaw.Find(gtpv2.IEPTI, 0); !ok || pti.Value[0] != 9 {
		t.Fatal("PTI not relayed to the MME")
	}
	if cause, _ := messageCause(pgwAnswer); pgwAnswer.Header.MessageType != gtpv2.MessageCreateBearerResponse || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("PGW got %+v", pgwAnswer)
	}
	if sessions := h.store.Snapshot(); len(sessions) != 1 || len(sessions[0].Bearers) != 2 {
		t.Fatalf("dedicated bearer not committed: %+v", sessions)
	}
}

// A PGW refusal reaches the MME as Bearer Resource Failure Indication with the
// command's LBI and PTI.
func TestBearerResourceCommandRelaysRefusal(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.BearerResourceCommand = true }, "internet")
	h.pgw.setResourceCommand(func(_ context.Context, _ netip.AddrPort, command gtpv2.Message) (*gtpv2.Message, error) {
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageBearerResourceFailureIndication, TEID: deleteTestS5Base},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseServiceDenied, 0)}}, nil
	})
	response, err := h.gateway.handleS11(context.Background(), h.mme, bearerResourceCommand(5, true))
	if err != nil || response == nil {
		t.Fatalf("no answer: %v", err)
	}
	cause, _ := messageCause(*response)
	if response.Header.MessageType != gtpv2.MessageBearerResourceFailureIndication || response.Header.TEID != deleteTestMMETEID || cause != gtpv2.CauseServiceDenied {
		t.Fatalf("answer %+v", response)
	}
	// Mandatory TAD, and an LBI naming a PDN connection.
	response, _ = h.gateway.handleS11(context.Background(), h.mme, bearerResourceCommand(5, false))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseMandatoryIEMissing {
		t.Fatalf("missing TAD: cause %d", cause)
	}
	response, _ = h.gateway.handleS11(context.Background(), h.mme, bearerResourceCommand(9, true))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("unknown LBI: cause %d", cause)
	}
}

// Without the setting the command keeps its #68 answer.
func TestBearerResourceCommandOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	response, _ := h.gateway.handleS11(context.Background(), h.mme, bearerResourceCommand(5, true))
	if cause, _ := messageCause(*response); response.Header.MessageType != gtpv2.MessageBearerResourceFailureIndication || cause != gtpv2.CauseServiceNotSupported {
		t.Fatalf("answer %+v", response)
	}
}

func (p *deletePGW) setResourceCommand(hook func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resourceCommand = hook
}
