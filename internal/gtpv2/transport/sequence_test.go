package transport

import (
	"context"
	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"net/netip"
	"testing"
	"time"
)

// Initiated requests must never use the Command sequence space (MSB set).
func TestAllocateSequenceKeepsCommandBitClear(t *testing.T) {
	e := &Endpoint{}
	for _, start := range []uint32{0, 0x7f_fffe, 0x7f_ffff, 0xff_fff0, 0xffff_fff0} {
		e.next.Store(start)
		for i := 0; i < 64; i++ {
			sequence := e.allocateSequence()
			if sequence == 0 || sequence&0x80_0000 != 0 {
				t.Fatalf("start %#x: allocated sequence %#x", start, sequence)
			}
		}
	}
}

func TestPersistentSequenceAvoidsConcurrentProcedures(t *testing.T) {
	addr := netip.MustParseAddrPort("127.98.2.1:0")
	observed := make(chan uint32, 1)
	peer, err := Listen(addr, func(_ context.Context, _ netip.AddrPort, r gtpv2.Message) (*gtpv2.Message, error) {
		observed <- r.Header.SequenceNumber
		return &gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoResponse}}, nil
	}, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	local, err := Listen(addr, nil, DefaultConfig())
	if err != nil {
		peer.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	defer peer.Close()
	defer local.Close()
	go peer.Serve(ctx)
	go local.Serve(ctx)
	const pin uint32 = 53
	if _, err := local.ReserveSequence(peer.LocalAddr(), pin); err != nil {
		t.Fatal(err)
	}
	if _, err := local.ReserveSequence(peer.LocalAddr(), pin); !errors.Is(err, ErrTransactionCollision) {
		t.Fatal("duplicate saved reservation assigned to another procedure")
	}
	local.next.Store(pin - 1)
	echo := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoRequest}}
	if _, err := local.Do(ctx, peer.LocalAddr(), echo); err != nil {
		t.Fatal(err)
	}
	if got := <-observed; got == pin {
		t.Fatal("ordinary transaction consumed retained sequence")
	}
	local.ReleaseSequence(peer.LocalAddr(), pin)
	if _, err := local.DoReserved(ctx, peer.LocalAddr(), echo, pin); !errors.Is(err, ErrTransactionCollision) {
		t.Fatal("released sequence accepted as an outstanding reservation")
	}
}
