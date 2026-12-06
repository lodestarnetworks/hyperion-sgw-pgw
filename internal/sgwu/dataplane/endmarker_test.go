package dataplane

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
)

// The End Marker for a moved bearer reaches the old eNodeB tunnel from the
// S1-U address, with and without the transmit scheduler (TS 29.281 7.3.2).
func TestSendEndMarkerReachesOldTunnel(t *testing.T) {
	d := config.SGWUSchedulerDirection{CapacityBPS: 2000000, VoiceBudgetBPS: 256000, SignallingBPS: 128000}
	scheduled := &config.SGWUScheduler{Uplink: d, Downlink: d, QueuePacketsPerClass: 32, QueueBytesPerClass: 65536}
	for index, scheduler := range []*config.SGWUScheduler{nil, scheduled} {
		accessIP := netip.AddrFrom4([4]byte{127, 78, byte(index), 2})
		coreIP := netip.AddrFrom4([4]byte{127, 78, byte(index), 3})
		oldENB := netip.AddrFrom4([4]byte{127, 78, byte(index), 4})
		newENB := netip.AddrFrom4([4]byte{127, 78, byte(index), 5})
		pgwIP := netip.AddrFrom4([4]byte{127, 78, byte(index), 6})
		old := listenTestUDP(t, oldENB)
		store := rules.NewStore()
		outerCore := rules.FTEID{TEID: 200, IP: pgwIP}
		outerAccess := rules.FTEID{TEID: 401, IP: newENB}
		forwarder, err := Listen(Config{
			Access: netip.AddrPortFrom(accessIP, GTPUPort), Core: netip.AddrPortFrom(coreIP, GTPUPort),
			AllowedAccessPeers: []netip.Addr{oldENB, newENB}, AllowedCorePeers: []netip.Addr{pgwIP}, Scheduler: scheduler,
		}, store)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Create(rules.Session{
			CPSEID: 1, UPSEID: 2,
			PDRs: map[uint16]rules.PDR{
				1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: accessIP}, FARID: 1},
				2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: coreIP}, FARID: 2},
			},
			FARs: map[uint32]rules.FAR{
				1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &outerCore},
				2: {ID: 2, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationAccess, OuterHeader: &outerAccess},
			},
			QERs: map[uint32]rules.QER{}, URRs: map[uint32]rules.URR{},
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- forwarder.Serve(ctx) }()

		forwarder.SendEndMarker(2, 2, rules.FTEID{TEID: 400, IP: oldENB})
		forwarder.SendEndMarker(2, 99, rules.FTEID{TEID: 400, IP: oldENB}) // unknown FAR: ignored
		_ = old.SetReadDeadline(time.Now().Add(time.Second))
		buffer := make([]byte, 2048)
		n, source, err := old.ReadFromUDPAddrPort(buffer)
		if err != nil {
			t.Fatalf("scheduler=%v: no End Marker: %v", scheduler != nil, err)
		}
		header, payload, err := gtpu.Parse(buffer[:n])
		if err != nil || header.MessageType != gtpu.MessageEndMarker || header.TEID != 400 || len(payload) != 0 || source.Addr() != accessIP {
			t.Fatalf("scheduler=%v: End Marker header=%+v payload=%x source=%s err=%v", scheduler != nil, header, payload, source, err)
		}
		_ = old.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, _, err := old.ReadFromUDPAddrPort(buffer); err == nil {
			t.Fatalf("scheduler=%v: more than one End Marker", scheduler != nil)
		}
		if counters := forwarder.Counters(); counters.EndMarkers != 1 || counters.ForwardedPackets != 0 {
			t.Fatalf("scheduler=%v: counters=%+v", scheduler != nil, counters)
		}
		cancel()
		_ = forwarder.Close()
		<-done
		_ = old.Close()
	}
}

type endMarkerReportCounter struct{ reports int }

func (counter *endMarkerReportCounter) QueueDownlinkReport(uint64, uint16, uint8, uint8, time.Duration, time.Time) bool {
	counter.reports++
	return true
}

func TestCoreEndMarkerSkipsIdlePagingAndBuffering(t *testing.T) {
	access := netip.MustParseAddr("127.93.2.1")
	core := netip.MustParseAddr("127.93.2.2")
	enb := netip.MustParseAddr("127.93.2.3")
	peer := netip.MustParseAddrPort("127.93.2.4:2152")
	store := rules.NewStore()
	f, err := Listen(Config{Access: netip.AddrPortFrom(access, GTPUPort), Core: netip.AddrPortFrom(core, GTPUPort),
		AllowedAccessPeers: []netip.Addr{enb}, AllowedCorePeers: []netip.Addr{peer.Addr()}}, store)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	report := &endMarkerReportCounter{}
	f.SetDownlinkReporter(report)
	down := rules.FAR{ID: 2, ApplyAction: rules.ActionBuffer | rules.ActionNotifyControlPlane, DestinationInterface: rules.DestinationAccess, BARID: 5}
	s, err := store.Create(rules.Session{CPSEID: 1, UPSEID: 2, PDRs: map[uint16]rules.PDR{
		1: {ID: 1, SourceInterface: rules.SourceAccess, LocalFTEID: rules.FTEID{TEID: 100, IP: access}, FARID: 1},
		2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 300, IP: core}, FARID: 2}},
		FARs: map[uint32]rules.FAR{1: {ID: 1, ApplyAction: rules.ActionForward, DestinationInterface: rules.DestinationCore, OuterHeader: &rules.FTEID{TEID: 400, IP: peer.Addr()}}, 2: down}, BARs: map[uint8]rules.BAR{5: {ID: 5}}})
	if err != nil {
		t.Fatal(err)
	}
	marker, err := gtpu.Marshal(gtpu.Header{Version: gtpu.Version, ProtocolType: true, MessageType: gtpu.MessageEndMarker, TEID: 300}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, forward := f.prepare(rules.SourceCore, peer, marker, 0); forward {
		t.Fatal("idle marker must terminate at SGW")
	}
	if stats := f.Counters(); report.reports != 0 || stats.DownlinkReports != 0 || stats.BufferedPackets != 0 {
		t.Fatalf("idle marker triggered %d reports and buffered %d packets", report.reports, stats.BufferedPackets)
	}
	if _, forward := f.prepare(rules.SourceCore, peer, mustGPDU(t, 300, []byte("first user packet")), 0); forward {
		t.Fatal("idle packet forwarded")
	}
	if report.reports != 1 || f.Counters().BufferedPackets != 1 {
		t.Fatal("first user data did not page and buffer")
	}
	_, err = store.Update(s.UPSEID, s.Revision, func(n *rules.Session) error {
		down.ApplyAction = rules.ActionForward
		down.BARID = 0
		down.OuterHeader = &rules.FTEID{TEID: 555, IP: enb}
		n.FARs[2] = down
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	out, forward := f.prepare(rules.SourceCore, peer, marker, 0)
	h, _, err := gtpu.Parse(out.wire)
	if !forward || err != nil || h.MessageType != gtpu.MessageEndMarker || h.TEID != 555 || out.destination.Addr() != enb || report.reports != 1 {
		t.Fatal("active end marker did not reach the current eNodeB tunnel or triggered paging")
	}
}
