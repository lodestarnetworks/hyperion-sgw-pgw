package pfcpserver

import (
	"net/netip"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/reporting"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// A single synthetic retained packet lets the test control owner and scheduler
// transitions exactly. Separate dataplane tests exercise the actual buffer FIFO.
type retainedPacket struct {
	first time.Time
	next  *reporting.Buffered
}

func (*retainedPacket) SessionChanged(uint64)                          {}
func (*retainedPacket) SessionDeleted(uint64)                          {}
func (*retainedPacket) MinimumBufferHold() time.Duration               { return time.Hour }
func (p *retainedPacket) FirstBufferedPacket(uint64, uint16) time.Time { return p.first }
func (p *retainedPacket) WithFirstBufferedPacket(_ uint64, _ uint16, first time.Time, write func()) {
	if p.first.Equal(first) {
		write()
	}
}
func (*retainedPacket) ReofferBufferedReports(map[uint64]struct{}, bool) {}
func (p *retainedPacket) RememberDeferredReport(r reporting.Buffered) bool {
	if !p.first.Equal(r.First) {
		return false
	}
	p.next = &r
	return true
}
func (p *retainedPacket) ForgetDeferredReport(reporting.Buffered) { p.next = nil }
func (p *retainedPacket) RetryDeferredReport(offer func(reporting.Buffered) bool) bool {
	if p.next == nil {
		return false
	}
	r := *p.next
	p.next = nil
	offer(r)
	return true
}

func TestDeferredAdmissionChecksRetainedPacketAndOwner(t *testing.T) {
	for _, step := range []string{"unchanged", "ordinary-probe", "changed-peer", "new-recovery", "new-packet", "purged", "changed-rule"} {
		t.Run(step, func(t *testing.T) {
			const delay = 250 * time.Millisecond
			worker := netip.MustParseAddr("127.89.6.1")
			peer := netip.MustParseAddrPort("127.89.6.2:8805")
			store := rules.NewStore()
			session, err := store.Create(rules.Session{
				UPSEID: 21, CPSEID: 121,
				PDRs: map[uint16]rules.PDR{2: {ID: 2, SourceInterface: rules.SourceCore, LocalFTEID: rules.FTEID{TEID: 31, IP: worker}, FARID: 2}},
				FARs: map[uint32]rules.FAR{2: {ID: 2, ApplyAction: rules.ActionBuffer | rules.ActionNotifyControlPlane, BARID: 1}},
				BARs: map[uint8]rules.BAR{1: {ID: 1, DownlinkNotificationDelay: delay}},
			})
			if err != nil {
				t.Fatal(err)
			}
			srv, err := New(Config{Listen: netip.AddrPortFrom(worker, 0), Advertise: worker, AccessUserIP: worker, CoreUserIP: worker, AllowedCP: []netip.Addr{peer.Addr()}, ReportQueueSize: 1, Transport: pfcptransport.DefaultConfig()}, store)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			first := time.Now()
			p := &retainedPacket{first: first}
			srv.SetSessionObserver(p)
			srv.sessionOwner[21] = peer
			srv.associations.Setup(peer.Addr(), peer.Addr(), "", first)
			srv.pendingReports.Store(1)
			for i := 0; i < 2; i++ {
				if srv.QueueDownlinkReport(21, 2, 5, 1, delay, first) {
					t.Fatal("exceeded one queued/in-flight job")
				}
			}
			if srv.pendingReports.Load() != 1 || len(srv.scheduled) != 0 || p.next == nil {
				t.Fatal("failed to retain a single bounded retry")
			}
			switch step {
			case "ordinary-probe", "changed-rule":
				err = store.Apply(session.UPSEID, session.Revision, func(s *rules.Session) error {
					if step == "changed-rule" {
						s.FARs[2] = rules.FAR{ID: 2, ApplyAction: rules.ActionDrop}
					}
					return nil
				})
				if err != nil {
					t.Fatal(err)
				}
			case "changed-peer":
				srv.sessionOwner[21] = netip.AddrPortFrom(peer.Addr(), 8806)
			case "new-recovery":
				srv.associations.Setup(peer.Addr(), peer.Addr(), "", first.Add(time.Minute))
			case "new-packet":
				p.first = first.Add(time.Millisecond)
			case "purged":
				p.first = time.Time{}
			}
			srv.mu.Lock()
			srv.pendingReports.Add(-1)
			srv.admitDeferredLocked()
			srv.mu.Unlock()
			if step == "unchanged" || step == "ordinary-probe" {
				if len(srv.scheduled) != 1 || srv.pendingReports.Load() != 1 || srv.scheduled[0].Owner != peer || !srv.scheduled[0].NotBefore.Equal(first.Add(delay)) {
					t.Fatal("lost original deadline, peer or queue bound")
				}
			} else if len(srv.scheduled) != 0 || srv.pendingReports.Load() != 0 {
				t.Fatal("obsolete deferred page admitted")
			}
			if p.next != nil {
				t.Fatal("marker survived consumption")
			}
		})
	}
}
