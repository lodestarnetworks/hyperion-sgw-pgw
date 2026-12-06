//go:build linux

package dataplane

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// Run only in the same isolated kernel fixture as the QCI 1 integration suite.
func TestKernelErrorIndicationBothInterfaces(t *testing.T) {
	if os.Getenv("SGW_NEXT_KERNEL_GTP_TEST") != "1" {
		t.Skip("requires disposable kernel GTP + TCX namespace")
	}
	cfg := kernelPolicyRestartConfig(t.TempDir(), "testerror0", "testerror1")
	f, err := OpenKernel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	store := rules.NewStoreWithApplier(100, f)
	var ready atomic.Bool
	f.SetErrorControl(store, func(send func(uint64)) {
		if ready.Load() {
			send(1)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	remote := netip.MustParseAddr("10.254.77.2")
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(remote, 2152)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	inner := ipv4Packet(netip.MustParseAddr("10.254.200.7"), netip.MustParseAddr("10.254.77.3"), []byte("bearer-complete"))
	const teid uint32 = 34001
	wire, err := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: teid}, inner)
	if err != nil {
		t.Fatal(err)
	}
	send := func(local netip.AddrPort) {
		t.Helper()
		if _, err := peer.WriteToUDPAddrPort(wire, local); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 512)
	send(cfg.S5)
	_ = peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, _, err := peer.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatal("unexpected indication during replay")
	}
	ready.Store(true)
	for _, local := range []netip.AddrPort{cfg.S5, cfg.QCI1S5} {
		send(local)
		_ = peer.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, from, err := peer.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatalf("control response from %v: %v", local, err)
		}
		h, body, err := gtpu.Parse(buf[:n])
		if err != nil {
			t.Fatal(err)
		}
		e, err := gtpu.ParseErrorIndication(h, body)
		if err != nil || from != local || e.Address != local.Addr() || e.TEID != teid || e.UDPPort != 2152 {
			t.Fatalf("invalid control response from %s: %+v, %v", from, e, err)
		}
	}
	if f.Counters().ErrorIndications != 2 {
		t.Fatal("kernel indication send count")
	}
}
