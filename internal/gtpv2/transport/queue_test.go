package transport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A burst larger than the worker pool, such as an attach storm, must wait for
// a worker rather than be dropped: a dropped request costs the peer a full
// T3-RESPONSE, and after N3-REQUESTS the whole procedure (TS 29.274 7.6).
func TestBusyWorkersQueueRequestsInsteadOfDropping(t *testing.T) {
	config := DefaultConfig()
	config.MaxWorkers = 1
	entered := make(chan uint32, 8)
	release := make(chan struct{})
	server, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(ctx context.Context, _ netip.AddrPort, in gtpv2.Message) (*gtpv2.Message, error) {
		entered <- in.Header.SequenceNumber
		if in.Header.SequenceNumber == 1 {
			select {
			case <-release:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse}}, nil
	}, config)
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
	send := func(sequence uint32) {
		t.Helper()
		wire, err := (gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest, SequenceNumber: sequence}}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.WriteToUDPAddrPort(wire, server.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	send(1)
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("first handler did not start")
	}
	send(2)
	send(3)
	send(2) // the peer's retransmission joins the waiting request
	deadline := time.Now().Add(time.Second)
	for server.Counters().InflightDuplicates == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if c := server.Counters(); c.WorkerDrops != 0 || c.QueuedRequests != 2 || c.QueueDepth != 2 || c.InflightDuplicates != 1 {
		t.Fatalf("burst admission: %+v", c)
	}
	select {
	case n := <-entered:
		t.Fatalf("sequence %d exceeded the worker limit", n)
	default:
	}
	close(release)
	for _, want := range []uint32{2, 3} {
		select {
		case sequence := <-entered:
			if sequence != want {
				t.Fatalf("handled sequence %d, want %d: waiting requests run in arrival order", sequence, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("waiting sequence %d was never handled", want)
		}
	}
	got := map[uint32]int{}
	buffer := make([]byte, 2048)
	if err := client.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		n, _, err := client.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("response %d: %v (got %v)", i, err, got)
		}
		messages, err := gtpv2.ParseMessages(buffer[:n])
		if err != nil || len(messages) != 1 {
			t.Fatalf("response=%v err=%v", messages, err)
		}
		got[messages[0].Header.SequenceNumber]++
	}
	if got[1] != 1 || got[2] != 2 || got[3] != 1 {
		t.Fatalf("responses=%v, want one each and a replay for the retransmitted 2", got)
	}
	if c := server.Counters(); c.QueueDepth != 0 || c.WorkerDrops != 0 {
		t.Fatalf("after the burst: %+v", c)
	}
}

func TestFullOrStaleQueueRetiresRequests(t *testing.T) {
	config := DefaultConfig()
	config.MaxWorkers = 1
	config.MaxQueuedRequests = 1
	config.MaxQueueWait = 20 * time.Millisecond
	entered := make(chan uint32, 8)
	release := make(chan struct{})
	e, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(_ context.Context, _ netip.AddrPort, in gtpv2.Message) (*gtpv2.Message, error) {
		entered <- in.Header.SequenceNumber
		if in.Header.SequenceNumber == 1 {
			<-release
		}
		return nil, nil
	}, config)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := netip.MustParseAddrPort("127.0.0.2:2123")
	request := func(sequence uint32) gtpv2.Message {
		return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest, SequenceNumber: sequence}}
	}
	e.dispatch(ctx, peer, request(1))
	<-entered
	e.dispatch(ctx, peer, request(2)) // waits
	e.dispatch(ctx, peer, request(3)) // the waiting room is full
	if c := e.Counters(); c.QueuedRequests != 1 || c.WorkerDrops != 1 {
		t.Fatalf("admission: %+v", c)
	}
	time.Sleep(4 * config.MaxQueueWait)
	close(release)
	waitIdle(t, e)
	select {
	case n := <-entered:
		t.Fatalf("sequence %d ran after it went stale or was dropped", n)
	default:
	}
	if c := e.Counters(); c.QueueExpired != 1 || c.QueueDepth != 0 {
		t.Fatalf("expiry: %+v", c)
	}
	// A retired request leaves no in-flight entry, so the peer's next
	// retransmission is a fresh request.
	e.dispatch(ctx, peer, request(2))
	select {
	case n := <-entered:
		if n != 2 {
			t.Fatalf("handled sequence %d, want 2", n)
		}
	case <-time.After(time.Second):
		t.Fatal("retransmission after expiry was not handled")
	}
	waitIdle(t, e)
}

func TestClosedEndpointRetiresWaitingRequests(t *testing.T) {
	config := DefaultConfig()
	config.MaxWorkers = 1
	entered := make(chan uint32, 8)
	release := make(chan struct{})
	e, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(_ context.Context, _ netip.AddrPort, in gtpv2.Message) (*gtpv2.Message, error) {
		entered <- in.Header.SequenceNumber
		<-release
		return nil, nil
	}, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	peer := netip.MustParseAddrPort("127.0.0.2:2123")
	for sequence := uint32(1); sequence <= 3; sequence++ {
		e.dispatch(ctx, peer, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, SequenceNumber: sequence}})
	}
	<-entered
	e.Close()
	close(release)
	waitIdle(t, e)
	select {
	case n := <-entered:
		t.Fatalf("sequence %d ran after the endpoint closed", n)
	default:
	}
}

func waitIdle(t *testing.T, e *Endpoint) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); ; {
		e.workMu.Lock()
		busy := e.activeWorkers
		e.workMu.Unlock()
		e.inflightMu.Lock()
		inflight := len(e.inflight)
		e.inflightMu.Unlock()
		if busy == 0 && inflight == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("endpoint still has %d active workers and %d in-flight requests", busy, inflight)
		}
		time.Sleep(time.Millisecond)
	}
}
