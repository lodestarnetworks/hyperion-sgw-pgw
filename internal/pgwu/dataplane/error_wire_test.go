package dataplane

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"net/netip"
	"testing"
)

func TestPGWUUnknownTunnelErrorGuardAndRate(t *testing.T) {
	local := netip.MustParseAddr("127.89.3.1")
	remote := netip.MustParseAddr("127.89.3.2")
	sent := 0
	makeForwarder := func(ready bool) *Forwarder {
		f := &Forwarder{localIP: local, tun: &memoryDevice{}, allowed: map[netip.Addr]struct{}{remote: {}}, rules: rules.NewStore(), policy: newPolicyEngine(0)}
		f.sendErrorGTP = func(wire []byte, peer netip.AddrPort) error {
			h, p, err := gtpu.Parse(wire)
			if err != nil {
				t.Fatal(err)
			}
			e, err := gtpu.ParseErrorIndication(h, p)
			if err != nil || e.TEID != 201 || e.Address != local || e.UDPPort != 32567 || peer != netip.AddrPortFrom(remote, 2152) {
				t.Fatalf("unexpected PGW-U reply: %+v %v %v", e, peer, err)
			}
			sent++
			return nil
		}
		f.SetErrorGuard(func(fn func(uint64)) {
			if ready {
				fn(1)
			}
		})
		return f
	}
	wire, _ := gtpu.Marshal(gtpu.Header{MessageType: gtpu.MessageGPDU, TEID: 201}, ipv4Packet(local, remote, nil))
	peer := netip.AddrPortFrom(remote, 32567)
	makeForwarder(false).handleGTP(peer, wire)
	if sent != 0 {
		t.Fatal("emitted while reconciling")
	}
	ready := makeForwarder(true)
	for i := 0; i < 20; i++ {
		ready.handleGTP(peer, wire)
	}
	if sent != 1 {
		t.Fatalf("emitted %d replies to immediate burst, want 1", sent)
	}
}
