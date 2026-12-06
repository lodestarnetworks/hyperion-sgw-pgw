package echo

import (
	"context"
	"net"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"testing"
	"time"
)

type onePathController struct {
	active bool
	report []bool
	epoch  uint64
}

func (c *onePathController) WithPathOwner(_ netip.Addr, fn func(Owner)) {
	if c.active {
		fn(Owner{Controller: netip.MustParseAddrPort("127.0.0.1:8805"), Epoch: c.epoch})
	}
}
func (c *onePathController) ReportUserPath(_ context.Context, _ netip.Addr, _ Owner, recovered bool, guard func(func() error) error) error {
	return guard(func() error { c.report = append(c.report, recovered); return nil })
}
func TestActivePathCorrelationAndRecovery(t *testing.T) {
	radio, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.162.21.7:2152")))
	if err != nil {
		t.Fatal(err)
	}
	defer radio.Close()
	local, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.162.21.8:2152")))
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	ctrl := &onePathController{epoch: 1}
	p := Probe[netip.Addr]{path: radio.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), peer: radio.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), control: ctrl, socket: local, interval: time.Minute, timeout: time.Second, retries: 1, stats: &Stats{}, recordTX: func(int) {}}
	pollAt := func(t time.Time) { p.poll(func() time.Time { return t }) }
	now := time.Now()
	packet := func() uint16 {
		var b [512]byte
		radio.SetReadDeadline(time.Now().Add(time.Second))
		n, src, err := radio.ReadFromUDPAddrPort(b[:])
		if err != nil || src != local.LocalAddr().(*net.UDPAddr).AddrPort() {
			t.Fatal(src, err)
		}
		h, body, err := gtpu.Parse(b[:n])
		if err != nil || h.MessageType != 1 || !h.Sequence || h.TEID != 0 || len(body) != 0 {
			t.Fatal(h, err)
		}
		return h.SequenceNumber
	}
	pollAt(now)
	if p.attempts != 0 {
		t.Fatal("probed unused path")
	}
	ctrl.active = true
	pollAt(now)
	seq := packet()
	ctrl.epoch++
	p.Reply(seq, now.Add(time.Millisecond))
	if p.attempts != 1 {
		t.Fatal("reply from old association completed probe")
	}
	ctrl.epoch--
	p.Reply(seq+1, now.Add(time.Millisecond))
	if p.attempts != 1 {
		t.Fatal("uncorrelated response cleared transaction")
	}
	pollAt(now.Add(time.Second))
	if packet() != seq || p.down {
		t.Fatal("T3 did not retransmit same sequence")
	}
	pollAt(now.Add(2 * time.Second))
	if !p.down {
		t.Fatal("path still up")
	}
	p.publish(context.Background())
	p.publish(context.Background())
	p.Reply(seq, now.Add(3*time.Second))
	if !p.down {
		t.Fatal("late response restored path")
	}
	pollAt(now.Add(59 * time.Second))
	if p.attempts != 0 {
		t.Fatal("fresh echo before 60s")
	}
	pollAt(now.Add(time.Minute))
	seq2 := packet()
	if seq == seq2 {
		t.Fatal("fresh transaction reused sequence")
	}
	p.Reply(seq2, now.Add(time.Minute+time.Millisecond))
	p.publish(context.Background())
	if p.down || len(ctrl.report) != 2 || ctrl.report[0] || !ctrl.report[1] {
		t.Fatal("incorrect transitions", p.down, ctrl.report)
	}
}
