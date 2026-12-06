package dataplane

import (
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"net/netip"
	"testing"
	"time"
)

type errorTestControl struct {
	ready bool
	seen  []rules.FTEID
}

func (c *errorTestControl) WithReconciledUserPlane(fn func(uint64)) {
	if c.ready {
		fn(1)
	}
}
func (c *errorTestControl) QueueAccessError(remote rules.FTEID) { c.seen = append(c.seen, remote) }
func TestSGWUAccessErrorWireAndPort(t *testing.T) {
	local := netip.MustParseAddr("127.89.2.1")
	core := netip.MustParseAddr("127.89.2.2")
	peer := netip.MustParseAddr("127.89.2.3")
	f, err := Listen(Config{Access: netip.AddrPortFrom(local, 2152), Core: netip.AddrPortFrom(core, 2152), AllowedAccessPeers: []netip.Addr{peer}, AllowedCorePeers: []netip.Addr{peer}}, rules.NewStore())
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ctrl := &errorTestControl{ready: true}
	f.SetErrorControl(ctrl)
	rx := listenTestUDP(t, peer)
	defer rx.Close()
	from := netip.AddrPortFrom(peer, 33455)
	wire := mustGPDU(t, 77, []byte{0x45})
	f.prepare(rules.SourceAccess, from, wire, 0)
	buf := make([]byte, 128)
	_ = rx.SetReadDeadline(time.Now().Add(time.Second))
	n, src, err := rx.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatal(err)
	}
	h, p, err := gtpu.Parse(buf[:n])
	if err != nil {
		t.Fatal(err)
	}
	ei, err := gtpu.ParseErrorIndication(h, p)
	if err != nil || src != f.AccessAddr() || ei != (gtpu.ErrorIndication{TEID: 77, Address: local, UDPPort: 33455}) {
		t.Fatalf("SGW-U reply: %+v %v %v", ei, src, err)
	}
	f.prepare(rules.SourceAccess, from, wire, 0)
	_ = rx.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, _, err := rx.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatal("duplicate in rate limit interval")
	}
	ctrl.ready = false
	f.prepare(rules.SourceCore, from, wire, 0)
	_ = rx.SetReadDeadline(time.Now().Add(10 * time.Millisecond))
	if _, _, err := rx.ReadFromUDPAddrPort(buf); err == nil {
		t.Fatal("sent while reconciling")
	}
	ctrl.ready = true
	indicate := func(addr netip.Addr, port uint16) {
		v, err := (gtpu.ErrorIndication{TEID: 78, Address: addr, UDPPort: port}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		f.prepare(rules.SourceAccess, from, v, 0)
	}
	indicate(core, 2152)
	indicate(peer, 33455)
	indicate(peer, 2152)
	if len(ctrl.seen) != 1 || ctrl.seen[0] != (rules.FTEID{TEID: 78, IP: peer}) {
		t.Fatalf("S1-U error reports %+v", ctrl.seen)
	}
}
