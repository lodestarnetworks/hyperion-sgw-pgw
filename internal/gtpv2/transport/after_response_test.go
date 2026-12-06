package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func readMessage(t *testing.T, conn *net.UDPConn) (gtpv2.Message, netip.AddrPort) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 4096)
	n, from, err := conn.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := gtpv2.ParseMessages(buffer[:n])
	if err != nil || len(messages) != 1 {
		t.Fatalf("datagram holds %d messages, err %v", len(messages), err)
	}
	return messages[0], from
}

func sendMessage(t *testing.T, conn *net.UDPConn, to netip.AddrPort, message gtpv2.Message) {
	t.Helper()
	wire, err := message.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.WriteToUDPAddrPort(wire, to); err != nil {
		t.Fatal(err)
	}
}

// A request the handler schedules with AfterResponse reaches the peer after
// the response, as a DDN re-sent to a new MME must follow its Modify Bearer
// Response (TS 23.401 clause 5.3.4.3).
func TestAfterResponseFollowsTheResponse(t *testing.T) {
	config := DefaultConfig()
	followed := make(chan error, 1)
	var server *Endpoint
	handler := func(ctx context.Context, peer netip.AddrPort, _ gtpv2.Message) (*gtpv2.Message, error) {
		scheduled := AfterResponse(ctx, func() {
			opCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_, err := server.Do(opCtx, peer, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest}})
			followed <- err
		})
		if !scheduled {
			return nil, errors.New("AfterResponse refused a live handler context")
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse, TEID: 7}}, nil
	}
	server, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), handler, config)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx)

	client, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sendMessage(t, client, server.LocalAddr(), gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: 1, SequenceNumber: 0x55},
	})
	first, _ := readMessage(t, client)
	if first.Header.MessageType != gtpv2.MessageModifyBearerResponse || first.Header.SequenceNumber != 0x55 {
		t.Fatalf("first datagram %+v, want the Modify Bearer Response", first.Header)
	}
	second, from := readMessage(t, client)
	if second.Header.MessageType != gtpv2.MessageEchoRequest {
		t.Fatalf("second datagram %+v, want the scheduled Echo Request", second.Header)
	}
	sendMessage(t, client, from, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse, SequenceNumber: second.Header.SequenceNumber},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(1)},
	})
	if err := <-followed; err != nil {
		t.Fatalf("scheduled request: %v", err)
	}
}

func TestAfterResponseNeedsALiveHandlerAndAResponse(t *testing.T) {
	if AfterResponse(context.Background(), func() {}) {
		t.Fatal("AfterResponse accepted a context that no handler received")
	}
	var ran atomic.Int32
	contexts := make(chan context.Context, 2)
	handler := func(ctx context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		AfterResponse(ctx, func() { ran.Add(1) })
		contexts <- ctx
		if request.Header.SequenceNumber == 1 {
			return nil, nil
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse}}, nil
	}
	server, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), handler, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go server.Serve(ctx)
	client, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for sequence := uint32(1); sequence <= 2; sequence++ {
		sendMessage(t, client, server.LocalAddr(), gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: 1, SequenceNumber: sequence},
		})
	}
	if response, _ := readMessage(t, client); response.Header.SequenceNumber != 2 {
		t.Fatalf("response %+v, want only the answer to sequence 2", response.Header)
	}
	handled := []context.Context{<-contexts, <-contexts}
	deadline := time.Now().Add(3 * time.Second)
	for ran.Load() != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := ran.Load(); got != 1 {
		t.Fatalf("scheduled functions ran %d times, want once: never for the unanswered request", got)
	}
	for _, handlerCtx := range handled {
		if AfterResponse(handlerCtx, func() {}) {
			t.Fatal("AfterResponse accepted work after its handler returned")
		}
	}
}
