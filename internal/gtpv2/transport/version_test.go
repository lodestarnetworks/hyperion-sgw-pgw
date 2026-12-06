package transport

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Exercise normal header serialization and negotiation without external peers.
func TestFutureVersionCorrelation(t *testing.T) {
	for _, m := range []gtpv2.Message{{Header: gtpv2.Header{MessageType: gtpv2.MessageEchoRequest, SequenceNumber: 0x10305}}, {Header: gtpv2.Header{MessageType: gtpv2.MessageCreateSessionRequest, HasTEID: true, SequenceNumber: 0x10204}}} {
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range []byte{0, 1, 2, 3} {
			b[0] = (b[0] & 31) | (v << 5)
			s, ok := futureVersionSequence(b)
			if ok != (v == 3) || ok && s != m.Header.SequenceNumber {
				t.Fatalf("version %d, correlation %d valid %v", v, s, ok)
			}
		}
	}
}

func TestCorrelatedVersionIndicationEndsTransaction(t *testing.T) {
	ep := netip.MustParseAddrPort("127.0.0.1:0")
	cfg := DefaultConfig()
	cfg.RetransmitTimeout = time.Second
	server, err := Listen(ep, func(_ context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
		return &gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageVersionNotSupported}}, nil
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Listen(ep, nil, cfg)
	if err != nil {
		server.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	defer server.Close()
	defer client.Close()
	go server.Serve(ctx)
	go client.Serve(ctx)
	_, err = client.Do(ctx, server.LocalAddr(), gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageEchoRequest}})
	if !errors.Is(err, gtpv2.ErrUnsupportedVersion) || client.Counters().Retransmitted != 0 {
		t.Fatalf("negotiation %v, counters %+v", err, client.Counters())
	}
}

func TestVersionRepliesRequireConfiguredPeerAndBudget(t *testing.T) {
	first := netip.MustParseAddr("192.0.2.1")
	second := netip.MustParseAddr("192.0.2.2")
	e := &Endpoint{diagnosticPeers: map[netip.Addr]time.Time{first: {}, second: {}}}
	now := time.Now()
	if e.allowDiagnosticReply(netip.MustParseAddr("192.0.2.3"), now) ||
		!e.allowDiagnosticReply(first, now) || e.allowDiagnosticReply(first, now.Add(999*time.Millisecond)) ||
		!e.allowDiagnosticReply(second, now) || !e.allowDiagnosticReply(first, now.Add(time.Second)) || len(e.diagnosticPeers) != 2 {
		t.Fatal("incorrect per-peer version reply admission")
	}
}

func TestInvalidLengthRejectionUsesPeerTunnelAndRequestSequence(t *testing.T) {
	response := invalidLengthResponse(gtpv2.MessageModifyBearerResponse, 0x091122, 17)
	wire, err := response.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := gtpv2.ParseMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.Header.HasTEID || decoded.Header.TEID != 17 || decoded.Header.SequenceNumber != 0x091122 || len(decoded.IEs) != 1 {
		t.Fatal(decoded)
	}
	cause, err := decoded.IEs[0].Cause()
	if err != nil || cause.Value != gtpv2.CauseInvalidLength {
		t.Fatal(err, cause)
	}
}
