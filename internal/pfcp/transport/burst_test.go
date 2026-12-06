package transport

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestPFCPBurstHasBoundedWaitingRoomAndCoalescesRetries(t *testing.T) {
	entered := make(chan uint32, 4)
	release := make(chan struct{})
	config := DefaultConfig()
	config.MaxWorkers = 1
	server, err := Listen(netip.MustParseAddrPort("127.78.45.1:0"), func(ctx context.Context, _ netip.AddrPort, in pfcp.Message) (*pfcp.Message, error) {
		entered <- in.Header.SequenceNumber
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return &pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageHeartbeatResponse}}, nil
	}, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer server.Close()
	go server.Serve(ctx)
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.78.45.2")})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	send := func(sequence uint32) {
		b, err := (pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageHeartbeatRequest, SequenceNumber: sequence}}).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDPAddrPort(b, server.LocalAddr()); err != nil {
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
	send(2)
	send(3)
	send(4)
	// One handler, two waiting unique transactions and one coalesced retry.
	deadline := time.Now().Add(time.Second)
	for server.Counters().WorkerDrops == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	c := server.Counters()
	if c.InflightDuplicates != 1 || c.WorkerDrops != 1 {
		t.Fatalf("burst admission: %+v", c)
	}
	select {
	case n := <-entered:
		t.Fatalf("sequence %d exceeded handler limit", n)
	default:
	}
	close(release)
	got := map[uint32]int{}
	buf := make([]byte, 128)
	peer.SetReadDeadline(time.Now().Add(time.Second))
	for i := 0; i < 4; i++ {
		n, _, err := peer.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := pfcp.ParseMessages(buf[:n])
		if err != nil || len(msg) != 1 {
			t.Fatalf("reply=%v err=%v", msg, err)
		}
		got[msg[0].Header.SequenceNumber]++
	}
	if got[1] != 1 || got[2] != 2 || got[3] != 1 || got[4] != 0 {
		t.Fatalf("responses=%v", got)
	}
	send(4)
	for _, want := range []uint32{2, 3, 4} {
		select {
		case sequence := <-entered:
			if sequence != want {
				t.Fatalf("received sequence %d want %d", sequence, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("sequence %d did not enter", want)
		}
	}
}

func TestWaitingPFCPRequestsAreRetired(t *testing.T) {
	for _, reason := range []string{"node report epoch", "close", "cancel"} {
		t.Run(reason, func(t *testing.T) {
			config := DefaultConfig()
			config.MaxWorkers = 1
			entered := make(chan uint32, 2)
			release := make(chan struct{})
			e, err := Listen(netip.MustParseAddrPort("127.78.45.3:0"), func(_ context.Context, _ netip.AddrPort, m pfcp.Message) (*pfcp.Message, error) {
				entered <- m.Header.SequenceNumber
				<-release
				return nil, nil
			}, config)
			if err != nil {
				t.Fatal(err)
			}
			defer e.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			peer := netip.MustParseAddrPort("127.78.45.4:8805")
			e.dispatch(ctx, peer, pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageHeartbeatRequest, SequenceNumber: 1}})
			<-entered
			e.dispatch(ctx, peer, pfcp.Message{Header: pfcp.Header{Version: 1, MessageType: pfcp.MessageNodeReportRequest, SequenceNumber: 2}})
			switch reason {
			case "node report epoch":
				e.ResetNodeReportEpoch()
			case "close":
				e.Close()
			case "cancel":
				cancel()
			}
			close(release)
			for deadline := time.Now().Add(time.Second); ; {
				e.inflightMu.Lock()
				empty := len(e.inflight) == 0 && e.activeWorkers == 0
				e.inflightMu.Unlock()
				if empty {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("pending PFCP work did not drain")
				}
				time.Sleep(time.Millisecond)
			}
			select {
			case seq := <-entered:
				t.Fatalf("obsolete sequence %d executed", seq)
			default:
			}
		})
	}
}
