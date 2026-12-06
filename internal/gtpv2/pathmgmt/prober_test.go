package pathmgmt

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type fakeTransport struct {
	mu       sync.Mutex
	dead     map[netip.AddrPort]bool
	requests []gtpv2.Message
}

func (f *fakeTransport) Do(_ context.Context, peer netip.AddrPort, request gtpv2.Message) (gtpv2.Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, request)
	if f.dead[peer] {
		return gtpv2.Message{}, errors.New("timeout")
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(42)},
	}, nil
}

func TestProberDetectsPathFailureAndRecoveryAndFeedsResponses(t *testing.T) {
	a := netip.MustParseAddrPort("192.0.2.1:2123")
	b := netip.MustParseAddrPort("192.0.2.2:2123")
	transport := &fakeTransport{dead: map[netip.AddrPort]bool{b: true}}
	var mu sync.Mutex
	responses := map[netip.AddrPort]uint8{}
	var changes []string
	prober := New(Config{
		NodeFeatures: gtpv2.NodeFeatureMABR,
		Transport:    transport, Recovery: 7,
		Peers: func() []netip.AddrPort { return []netip.AddrPort{a, b} },
		OnResponse: func(_ context.Context, peer netip.AddrPort, response gtpv2.Message) {
			ie, _ := response.Find(gtpv2.IERecovery, 0)
			counter, _ := ie.Recovery()
			mu.Lock()
			responses[peer] = counter
			mu.Unlock()
		},
		OnPathChange: func(peer netip.AddrPort, up bool) {
			mu.Lock()
			defer mu.Unlock()
			state := "down"
			if up {
				state = "up"
			}
			changes = append(changes, peer.Addr().String()+" "+state)
		},
	})
	ctx := context.Background()
	if got := prober.Paths("S11"); len(got) != 0 {
		t.Fatalf("unprobed paths reported: %v", got)
	}
	prober.Round(ctx)
	wantPaths := []PathState{{"S11", a, true}, {"S11", b, false}}
	if got := prober.Paths("S11"); !slices.Equal(got, wantPaths) {
		t.Fatalf("completed paths %v, want %v", got, wantPaths)
	}
	prober.Round(ctx) // a path already down is reported once
	transport.mu.Lock()
	transport.dead[b] = false
	transport.mu.Unlock()
	prober.Round(ctx)

	wantPaths[1].Up = true
	if got := prober.Paths("S11"); !slices.Equal(got, wantPaths) {
		t.Fatalf("recovered paths %v, want %v", got, wantPaths)
	}
	prober.forgetGone([]netip.AddrPort{a})
	if got := prober.Paths("S11"); !slices.Equal(got, wantPaths[:1]) {
		t.Fatalf("removed peer retained: %v", got)
	}
	if responses[a] != 42 || responses[b] != 42 {
		t.Fatalf("Echo Responses not delivered for restart detection: %v", responses)
	}
	if len(changes) != 2 || changes[0] != "192.0.2.2 down" || changes[1] != "192.0.2.2 up" {
		t.Fatalf("path changes = %v", changes)
	}
	for _, request := range transport.requests {
		features, ok := request.Find(gtpv2.IENodeFeatures, 0)
		if !ok || len(features.Value) != 1 || features.Value[0] != gtpv2.NodeFeatureMABR {
			t.Fatal("Echo Request omitted configured interface features")
		}
		ie, ok := request.Find(gtpv2.IERecovery, 0)
		counter, err := ie.Recovery()
		if request.Header.MessageType != gtpv2.MessageEchoRequest || request.Header.HasTEID || !ok || err != nil || counter != 7 {
			t.Fatalf("bad Echo Request: %+v", request)
		}
	}
	if got := prober.Counters(); got.EchoRequests != 6 || got.EchoFailures != 2 || got.PathFailures != 1 || got.PathsDown != 0 {
		t.Fatalf("counters = %+v", got)
	}
}

func TestProberDisabledByNegativeInterval(t *testing.T) {
	transport := &fakeTransport{}
	prober := New(Config{Transport: transport, Interval: -1, Peers: func() []netip.AddrPort {
		return []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:2123")}
	}})
	prober.Run(context.Background()) // must return at once
	if len(transport.requests) != 0 {
		t.Fatal("disabled prober sent Echo Requests")
	}
}
