package transport

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Notify sends a message without a response exactly once, and only for the
// message types that have none.
func TestNotifySendsOneWayMessagesOnce(t *testing.T) {
	received := make(chan gtpv2.Message, 4)
	receiver, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(_ context.Context, _ netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		received <- m
		return nil, nil
	}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	sender, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error) { return nil, nil }, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go receiver.Serve(ctx)
	go sender.Serve(ctx)
	defer receiver.Close()
	defer sender.Close()
	if err := sender.Notify(receiver.LocalAddr(), gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}}); err == nil {
		t.Fatal("Notify sent a request that expects a response")
	}
	if err := sender.Notify(receiver.LocalAddr(), gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageTraceSessionActivation, TEID: 7}}); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-received:
		if m.Header.MessageType != gtpv2.MessageTraceSessionActivation || m.Header.TEID != 7 {
			t.Fatalf("received %+v", m.Header)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("nothing received")
	}
	select {
	case m := <-received:
		t.Fatalf("sent twice: %+v", m.Header)
	case <-time.After(300 * time.Millisecond):
	}
}
