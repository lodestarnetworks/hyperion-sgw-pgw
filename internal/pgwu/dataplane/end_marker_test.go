package dataplane

import (
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

func TestEndMarkerFencesSocketWritesAndStaleIPv6Discovery(t *testing.T) {
	for _, base := range []string{"192.0.2.1", "fd22:aa::1"} {
		t.Run(base, func(t *testing.T) { checkFencedEndMarker(t, netip.MustParseAddr(base)) })
	}
}

func checkFencedEndMarker(t *testing.T, address netip.Addr) {
	local := rules.Tunnel{IP: address, TEID: 10}
	old := rules.Tunnel{IP: address.Next(), TEID: 20}
	next := rules.Tunnel{IP: old.IP.Next(), TEID: 30}
	ue := netip.MustParseAddr("10.1.2.3")
	st := rules.NewStore()
	f := &Forwarder{rules: st, localIP: local.IP, localPort: 2152, allowed: map[netip.Addr]struct{}{old.IP: {}, next.IP: {}}, endMarkerEnabled: true, policy: newPolicyEngine(time.Second)}
	st.SetObserver(f)
	row, err := st.Create(rules.Session{CPSEID: 1, UPSEID: 3, Local: local, Remote: old, UEIPv4: ue, DownlinkMark: 47, DownlinkGateOpen: true, UplinkGateOpen: true})
	if err != nil {
		t.Fatal(err)
	}
	packet := ipv4Packet(netip.MustParseAddr("198.51.100.2"), ue, []byte{1})
	original, ok := st.LookupDownlinkPacket(ue, packet)
	if !ok {
		t.Fatal("missing seeded rule")
	}
	var types []uint8
	var ids []uint32
	var mu sync.Mutex
	var retries int
	record := func(w []byte, peer netip.AddrPort, mark pfcp.TransportMark) error {
		h, p, err := gtpu.Parse(w)
		if err != nil || mark != 47 || peer.Port() != 2152 || (h.TEID == old.TEID && peer.Addr() != old.IP) || (h.TEID == next.TEID && peer.Addr() != next.IP) {
			t.Error("incorrect old or new tunnel header", err)
		}
		mu.Lock()
		defer mu.Unlock()
		if h.MessageType == gtpu.MessageEndMarker {
			if len(p) != 0 || len(w) != 8 || w[0] != 0x30 || h.TEID != old.TEID {
				t.Error("unexpected End Marker contents")
			}
			if retries == 0 {
				retries++
				return syscall.ENOBUFS
			}
		}
		types = append(types, h.MessageType)
		ids = append(ids, h.TEID)
		return nil
	}
	f.sendGTP = record
	if _, err := f.PrepareEndMarker(next, old, 47); err == nil {
		t.Fatal("accepted wrong source IP")
	}
	send, err := f.PrepareEndMarker(local, old, 47)
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var senders sync.WaitGroup
	senders.Go(func() {
		f.handleTunnelInto(packet, make([]byte, len(packet)+8), func(w []byte, p netip.AddrPort, m pfcp.TransportMark) error {
			close(entered)
			<-release
			return record(w, p, m)
		})
	})
	<-entered
	switching := make(chan struct{})
	locked := make(chan bool, 1)
	senders.Go(func() {
		close(switching)
		unlock, ok := f.LockPathSwitch(row.UPSEID)
		locked <- ok
		if !ok {
			return
		}
		defer unlock()
		_, err := st.Update(row.UPSEID, row.Revision, func(s *rules.Session) error { s.Remote = next; return nil })
		if err != nil {
			t.Error(err)
			return
		}
		if err = send(); err != nil {
			t.Error(err)
		}
	})
	<-switching
	select {
	case <-locked:
		t.Error("published while an old socket write remained in flight")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	senders.Wait()
	f.sendDiscovery(original, packet)
	f.handleTunnel(packet)
	if len(ids) != 3 || types[0] != gtpu.MessageGPDU || types[1] != gtpu.MessageEndMarker || types[2] != gtpu.MessageGPDU || ids[0] != old.TEID || ids[1] != old.TEID || ids[2] != next.TEID || retries != 1 {
		t.Fatal("expected old G-PDU, marker, new G-PDU; got", types, ids, retries)
	}
}
