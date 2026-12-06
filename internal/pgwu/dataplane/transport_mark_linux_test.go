//go:build linux

package dataplane

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/udpstats"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestPGWOuterTransportMarkOnWire(t *testing.T) {
	t.Run("standard", func(t *testing.T) { checkWorkerDSField(t, false) })
	t.Run("end_marker_barrier", func(t *testing.T) { checkWorkerDSField(t, true) })
}
func checkWorkerDSField(t *testing.T, fenced bool) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	rd, err := udpstats.NewReader(rx)
	if err != nil {
		t.Fatal(err)
	}
	if err = rd.EnableReceiveTOS(); err != nil {
		t.Fatal(err)
	}
	read, err := rd.NewBatch(1, 2000)
	if err != nil {
		t.Fatal(err)
	}
	worker := &portableWorker{conn: tx, fencedDownlink: fenced}
	dst := rx.LocalAddr().(*net.UDPAddr).AddrPort()
	st := rules.NewStore()
	f := &Forwarder{rules: st, policy: newPolicyEngine(100 * time.Millisecond), sendGTP: func(payload []byte, peer netip.AddrPort, mark pfcp.TransportMark) error {
		if peer.Addr() != dst.Addr() || peer.Port() != GTPUPort {
			t.Fatal("incorrect S5-U destination", peer)
		}
		return worker.send(payload, dst, mark)
	}}
	for i, mark := range []pfcp.TransportMark{47, 0, 1, 9} {
		ue := netip.AddrFrom4([4]byte{10, 99, 0, byte(i + 1)})
		teid := uint32(100 + i)
		_, err = st.Create(rules.Session{CPSEID: uint64(i + 1), UPSEID: uint64(i + 10), UEIPv4: ue, DownlinkMark: mark, Local: rules.Tunnel{TEID: teid, IP: dst.Addr()}, Remote: rules.Tunnel{TEID: teid + 20, IP: dst.Addr()}, UplinkGateOpen: true, DownlinkGateOpen: true})
		if err != nil {
			t.Fatal(err)
		}
		inner := ipv4Packet(netip.MustParseAddr("198.51.100.1"), ue, []byte{1, 2, 3, 4})
		inner[1] = 0x2e
		f.handleTunnel(inner)
		rx.SetReadDeadline(time.Now().Add(time.Second))
		n, _, err := rd.ReadBatch(read)
		if err != nil || n != 1 {
			t.Fatal(err, n)
		}
		got := read.Datagrams[0]
		h, p, err := gtpu.Parse(got.Buffer[:got.N])
		if err != nil || got.TOS != mark.Apply(0) || h.TEID != teid+20 || !bytes.Equal(p, inner) {
			t.Fatalf("TOS=%02x TEID=%x payload=%x error=%v", got.TOS, h.TEID, p, err)
		}
	}
}

func TestKernelRejectsMarkedSessionBeforePublishing(t *testing.T) {
	k := &KernelForwarder{allowUnsupportedPolicy: true}
	for _, s := range []rules.Session{{DownlinkMark: 1}, {DedicatedBearers: []rules.Bearer{{DownlinkMark: 47}}}} {
		if err := k.validateSession(&s); !errors.Is(err, ErrKernelPolicyUnsupported) {
			t.Fatal(err)
		}
	}
}
