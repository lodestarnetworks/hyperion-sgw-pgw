package transport

import (
	"context"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestReplyOwnsDecodedIEsAfterDatagramReuse(t *testing.T) {
	peer := netip.MustParseAddrPort("192.0.2.1:2123")
	reply := make(chan gtpv2.Message, 1)
	endpoint := &Endpoint{pending: map[transactionKey]pendingTransaction{{peer: peer, sequence: 1}: {expectedType: gtpv2.MessageEchoResponse, response: reply}}}
	original := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse, SequenceNumber: 1}, IEs: []gtpv2.IE{{Type: 3, Value: []byte{42}}}}
	wire, err := original.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := gtpv2.ParseMessages(wire)
	if err != nil {
		t.Fatal(err)
	}
	clear(wire)
	ctx := context.Background()
	allocations := testing.AllocsPerRun(100, func() {
		endpoint.dispatch(ctx, peer, parsed[0])
		got := <-reply
		if got.IEs[0].Value[0] != 42 {
			t.Fatal("receive buffer overwrote response")
		}
	})
	if allocations != 0 {
		t.Fatalf("handing off an owned reply allocated %v objects", allocations)
	}
}
