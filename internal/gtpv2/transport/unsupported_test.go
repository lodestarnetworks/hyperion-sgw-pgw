package transport

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestUnsupportedResponseAnswersKnownRequests(t *testing.T) {
	ebi, _ := gtpv2.NewEBIIE(6, 0)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
	linked, _ := gtpv2.NewEBIIE(5, 0)
	pti := gtpv2.IE{Type: gtpv2.IEPTI, Value: []byte{7}}
	for _, tc := range []struct {
		request  uint8
		ies      []gtpv2.IE
		response uint8
		extra    int
	}{
		{gtpv2.MessageDeleteBearerCommand, []gtpv2.IE{bearer}, 67, 1},
		{gtpv2.MessageBearerResourceCommand, []gtpv2.IE{linked, pti}, 69, 2},
		{gtpv2.MessageModifyBearerCommand, nil, 65, 0},
		{gtpv2.MessageSuspendNotification, nil, 163, 0},
		{gtpv2.MessageCreateIndirectDataForwardingTunnelRequest, nil, 167, 0},
		{gtpv2.MessageModifyAccessBearersRequest, nil, 212, 0},
	} {
		request := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: tc.request, TEID: 9}, IEs: tc.ies}
		response := UnsupportedResponse(request, 0x77)
		if response == nil || response.Header.MessageType != tc.response || response.Header.TEID != 0x77 || len(response.IEs) != 1+tc.extra {
			t.Fatalf("request %d answered with %+v", tc.request, response)
		}
		cause, err := response.IEs[0].Cause()
		if err != nil || cause.Value != gtpv2.CauseServiceNotSupported {
			t.Fatalf("request %d cause=%+v err=%v", tc.request, cause, err)
		}
		if _, err := response.MarshalBinary(); err != nil {
			t.Fatalf("request %d response does not encode: %v", tc.request, err)
		}
	}
	// One-way messages have no answer.
	for _, oneWay := range []uint8{70, 71, 72, 73} {
		if response := UnsupportedResponse(gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: oneWay}}, 1); response != nil {
			t.Fatalf("one-way message %d answered with %+v", oneWay, response)
		}
	}
}

// DoPatient keeps waiting after its retransmissions for a slow answer, while
// Do gives up when its retransmission window ends.
func TestDoPatientWaitsForLateResponse(t *testing.T) {
	config := DefaultConfig()
	config.RetransmitTimeout = 20 * time.Millisecond
	config.MaxRetransmits = 1
	slow := func(ctx context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		time.Sleep(150 * time.Millisecond)
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: 1},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}}, nil
	}
	server, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), slow, config)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	defer server.Close()
	defer client.Close()
	request := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: 2}}
	if _, err := client.Do(ctx, server.LocalAddr(), request); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Do with a short window returned %v, want timeout", err)
	}
	patient, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	response, err := client.DoPatient(patient, server.LocalAddr(), request)
	if err != nil || response.Header.MessageType != gtpv2.MessageCreateBearerResponse {
		t.Fatalf("DoPatient = %+v, %v", response, err)
	}
	expired, stopExpired := context.WithTimeout(ctx, 60*time.Millisecond)
	defer stopExpired()
	if _, err := client.DoPatient(expired, server.LocalAddr(), request); !errors.Is(err, ErrTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("DoPatient past its deadline returned %v", err)
	}
}
