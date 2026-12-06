package pfcpclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type delayRig struct {
	t                         *testing.T
	ctx                       context.Context
	server                    *pfcpserver.Server
	up                        *dataplane.Forwarder
	cp                        *Client
	ran, pgw                  *net.UDPConn
	access, core, enb, remote netip.Addr
	session                   Session
	plan                      Establishment
}

func newDelayRig(t *testing.T, subnet byte, hold time.Duration) *delayRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
	r := &delayRig{t: t, ctx: ctx}
	addr := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{127, 226, subnet, n}) }
	r.access, r.core, r.enb, r.remote = addr(1), addr(2), addr(3), addr(4)
	listen := func(ip netip.Addr) *net.UDPConn {
		c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 2152)))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	r.ran, r.pgw = listen(r.enb), listen(r.remote)
	store := rules.NewStore()
	var err error
	r.up, err = dataplane.Listen(dataplane.Config{
		Access: netip.AddrPortFrom(r.access, 2152), Core: netip.AddrPortFrom(r.core, 2152), AllowedAccessPeers: []netip.Addr{r.enb}, AllowedCorePeers: []netip.Addr{r.remote},
		BufferClasses: []dataplane.BufferClassConfig{{QCI: 0, MaxPackets: 16, MaxBytes: 65536, MaxPacketsPerBearer: 8, HoldTime: hold}, {QCI: 5, MaxPackets: 8, MaxBytes: 65536, MaxPacketsPerBearer: 8, HoldTime: hold}},
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.up.Close() })
	loop := netip.MustParseAddr("127.0.0.1")
	tx := transport.DefaultConfig()
	tx.RetransmitTimeout = 100 * time.Millisecond
	r.server, err = pfcpserver.New(pfcpserver.Config{Listen: netip.AddrPortFrom(loop, 0), Advertise: loop, AccessUserIP: r.access, CoreUserIP: r.core, AllowedCP: []netip.Addr{loop}, ReportTimeout: time.Second, ReportSuppression: 100 * time.Millisecond, ReportQueueSize: 1, Transport: tx}, store)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.server.Close() })
	r.up.SetDownlinkReporter(r.server)
	r.server.SetSessionObserver(r.up)
	r.serve(r.up.Serve)
	r.serve(r.server.Serve)
	t.Cleanup(cancel)
	r.plan = Establishment{CPSEID: 765, AccessLocal: Tunnel{TEID: 100, IP: r.access}, CoreLocal: Tunnel{TEID: 300, IP: r.core}, CoreRemote: Tunnel{TEID: 200, IP: r.remote}, QCI: 9, ARP: 8}
	return r
}

func (r *delayRig) serve(fn func(context.Context) error) {
	go func() {
		if err := fn(r.ctx); err != nil && !errors.Is(err, net.ErrClosed) && r.ctx.Err() == nil {
			r.t.Errorf("serve: %v", err)
		}
	}()
}

func (r *delayRig) client(delay time.Duration, start int64) *Client {
	return r.clientTo(delay, start, r.server.LocalAddr())
}

func (r *delayRig) clientTo(delay time.Duration, start int64, remote netip.AddrPort) *Client {
	r.t.Helper()
	loop := netip.MustParseAddr("127.0.0.1")
	c, err := New(Config{Listen: netip.AddrPortFrom(loop, 0), Advertise: loop, Remote: remote, StartedAt: time.Unix(start, 0), DownlinkNotificationDelay: delay, Transport: transport.DefaultConfig()})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { c.Close() })
	r.serve(c.Serve)
	return c
}

func (r *delayRig) establish(c *Client) {
	r.t.Helper()
	if err := c.Associate(r.ctx); err != nil {
		r.t.Fatal(err)
	}
	var err error
	r.session, err = c.Establish(r.ctx, r.plan)
	if err != nil {
		r.t.Fatal(err)
	}
	r.cp = c
}

func (r *delayRig) send(payload []byte) time.Time {
	r.t.Helper()
	wire, err := gtpu.Marshal(gtpu.Header{Version: 1, ProtocolType: true, MessageType: gtpu.MessageGPDU, TEID: 300}, payload)
	if err != nil {
		r.t.Fatal(err)
	}
	at := time.Now()
	if _, err = r.pgw.WriteToUDPAddrPort(wire, netip.AddrPortFrom(r.core, 2152)); err != nil {
		r.t.Fatal(err)
	}
	return at
}

func (r *delayRig) report(first time.Time, minimum, maximum time.Duration) time.Duration {
	r.t.Helper()
	deadline := time.NewTimer(time.Until(first.Add(maximum)))
	defer deadline.Stop()
	select {
	case report := <-r.cp.Reports():
		elapsed := time.Since(first)
		if elapsed < minimum || elapsed > maximum || report.CPSEID != r.session.CPSEID || report.PDRID != 2 {
			r.t.Fatalf("report after %s, wanted %s..%s and owning CP-SEID/PDR; got %+v", elapsed, minimum, maximum, report)
		}
		return elapsed
	case <-deadline.C:
		r.t.Fatal("timed out waiting for the PFCP report")
		return 0
	}
}

func (r *delayRig) activate(payloads ...[]byte) {
	r.t.Helper()
	if err := r.cp.ActivateDownlink(r.ctx, &r.session, Tunnel{TEID: 400, IP: r.enb}); err != nil {
		r.t.Fatal(err)
	}
	if err := r.ran.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		r.t.Fatal(err)
	}
	var wire [1024]byte
	for _, want := range payloads {
		n, _, err := r.ran.ReadFromUDPAddrPort(wire[:])
		if err != nil || n < 8 || binary.BigEndian.Uint32(wire[4:8]) != 400 || !bytes.Equal(wire[8:n], want) {
			r.t.Fatalf("GTP-U flush n=%d error=%v want payload %q", n, err, want)
		}
	}
}

func (r *delayRig) updateBAR(delay time.Duration) error {
	bar, _ := pfcp.NewBARIDIE(r.session.BARID)
	ie, err := pfcp.NewDownlinkDataNotificationDelayIE(delay)
	if err != nil {
		return err
	}
	update, err := pfcp.NewGroupedIE(pfcp.IEUpdateBAR, bar, ie)
	if err != nil {
		return err
	}
	return r.cp.modifySession(r.ctx, &r.session, "update notification delay", []pfcp.IE{update})
}

func TestSXADelayRetainsFirstPacketAtWireMaximum(t *testing.T) {
	t.Parallel()
	const delay = 12750 * time.Millisecond
	r := newDelayRig(t, 61, 16*time.Second)
	r.establish(r.client(delay, 1700000000))
	first := []byte("first-and-only-downlink-datagram")
	start := r.send(first)
	elapsed := r.report(start, delay, 15*time.Second)
	r.activate(first)
	if c := r.up.Counters(); c.BufferedPackets != 0 || c.BufferExpired != 0 || c.BufferFlushed != 1 {
		t.Fatalf("unexpected buffer counters after flush: %+v", c)
	}
	t.Logf("wire delay=%s, first GTP-U to accepted Sxa report=%s, original sole packet received on activated S1-U", delay, elapsed)
}

func TestSXADelayRepeatAndResume(t *testing.T) {
	t.Parallel()
	const delay = 850 * time.Millisecond
	r := newDelayRig(t, 62, 4*time.Second)
	r.establish(r.client(delay, 1700000000))
	old := []byte("before-access-restored")
	r.send(old)
	time.Sleep(350 * time.Millisecond)
	r.activate(old)
	if err := r.cp.DeactivateDownlink(r.ctx, &r.session); err != nil {
		t.Fatal(err)
	}
	next, more := []byte("new-idle-first"), []byte("later-idle-data")
	start := r.send(next)
	time.Sleep(350 * time.Millisecond)
	if err := r.cp.Probe(r.ctx, r.session); err != nil {
		t.Fatal(err)
	}
	if err := r.cp.Associate(r.ctx); err != nil {
		t.Fatal(err)
	} // Same recovery timestamp, first timer still belongs to this CP.
	r.send(more)
	r.report(start, delay, delay+275*time.Millisecond)
	r.activate(next, more)
	if c := r.server.Counters(); c.DownlinkReportsDropped != 0 || c.DownlinkReportsQueued != 2 {
		t.Fatalf("one-slot queue or first-packet timer regressed: %+v", c)
	}
}

func TestSXADelayUpdateIncludingZero(t *testing.T) {
	t.Parallel()
	r := newDelayRig(t, 63, 5*time.Second)
	r.establish(r.client(3*time.Second, 1700000000))
	first := []byte("sole-buffered-packet-after-BAR-change")
	start := r.send(first)
	time.Sleep(100 * time.Millisecond)
	if err := r.updateBAR(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := r.updateBAR(0); err != nil {
		t.Fatal(err)
	}
	r.report(start, 190*time.Millisecond, time.Second)
	r.activate(first)
	if c := r.server.Counters(); c.DownlinkReportsDropped != 0 {
		t.Fatalf("one-slot queue could not re-arm: %+v", c)
	}
}

func TestSXADelayReoffersAfterCPRecovery(t *testing.T) {
	t.Parallel()
	const delay = 150 * time.Millisecond
	r := newDelayRig(t, 64, 5*time.Second)
	r.establish(r.client(delay, 1700000000))
	first := []byte("first-packet-survives-CP-recovery")
	start := r.send(first)
	r.report(start, delay, time.Second)
	original := r.session.UPSEID
	r.establish(r.client(delay, 1700000001))
	if r.session.UPSEID != original {
		t.Fatal("replay replaced session")
	}
	if err := r.cp.CompleteReconciliation(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.report(start, delay, 2*time.Second)
	r.activate(first)
}

func TestMMEDelayReoffersSolePacketAfterCPRestartClearsGrant(t *testing.T) {
	t.Parallel()
	r := newDelayRig(t, 72, 5*time.Second)
	r.establish(r.client(0, 1700000000))
	if err := r.cp.SetNotificationDelay(r.ctx, r.session, time.Second); err != nil {
		t.Fatal(err)
	}
	first := []byte("retained-packet-after-controller-restart")
	start := r.send(first)
	deadline := time.Now().Add(time.Second)
	for r.server.Counters().DownlinkReportsQueued == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	original := r.session.UPSEID
	r.establish(r.client(0, 1700000001))
	if r.session.UPSEID != original {
		t.Fatal("PFCP replay replaced the owner")
	}
	if err := r.cp.CompleteReconciliation(r.ctx); err != nil {
		t.Fatal(err)
	}
	r.report(start, 0, 850*time.Millisecond)
	r.activate(first)
}

func TestSXADelayRequiresCapabilityAndRetention(t *testing.T) {
	t.Parallel()
	// No budget remains beyond a full report transaction. Immediate reporting
	// stays interoperable. A positive CP setting refuses this association.
	r := newDelayRig(t, 65, time.Second)
	if err := r.client(50*time.Millisecond, 1700000000).Associate(r.ctx); err == nil {
		t.Fatal("accepted a peer without DDND")
	}
	r.establish(r.client(0, 1700000000))
	if err := r.updateBAR(50 * time.Millisecond); !errors.Is(err, ErrRejected) {
		t.Fatalf("unsafe BAR update returned %v", err)
	}
	first := []byte("legacy-zero-delay")
	start := r.send(first)
	r.report(start, 0, time.Second)
	r.activate(first)
}

func TestSXADelayRejectsOversizeSession(t *testing.T) {
	t.Parallel()
	r := newDelayRig(t, 66, 2*time.Second)
	c := r.client(12750*time.Millisecond, 1700000000)
	if err := c.Associate(r.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Establish(r.ctx, r.plan); !errors.Is(err, ErrRejected) {
		t.Fatalf("oversize BAR establishment returned %v", err)
	}
	if c := r.server.Counters(); c.SessionsEstablished != 0 {
		t.Fatal("rejected establishment published a session")
	}
}

// Lose one real Session Report Response. Confirm the transport retransmits
// the same PFCP request, unless a committed access activation cancels it first.
func TestSXADelayRetransmissionChecksOriginalEpisode(t *testing.T) {
	for i, early := range []bool{false, true} {
		name := "same-sequence-retry"
		if early {
			name = "activate-before-retry"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newDelayRig(t, byte(67+i), 5*time.Second)
			proxy, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
			if err != nil {
				t.Fatal(err)
			}
			stop := make(chan struct{})
			t.Cleanup(func() { proxy.Close(); <-stop })
			const delay = 150 * time.Millisecond
			cp := r.clientTo(delay, 1700000000, proxy.LocalAddr().(*net.UDPAddr).AddrPort())
			var requests atomic.Int64
			var sequence atomic.Uint32
			var changed atomic.Bool
			go func() {
				defer close(stop)
				lost := false
				var wire [65536]byte
				for {
					n, from, err := proxy.ReadFromUDPAddrPort(wire[:])
					if err != nil {
						return
					}
					out := r.server.LocalAddr()
					if from == r.server.LocalAddr() {
						out = cp.LocalAddr()
						if n >= 16 && wire[1] == pfcp.MessageSessionReportRequest {
							seq := binary.BigEndian.Uint32(wire[12:16]) >> 8
							if requests.Add(1) == 1 {
								sequence.Store(seq)
							} else if sequence.Load() != seq {
								changed.Store(true)
							}
						}
					} else if from != cp.LocalAddr() {
						continue
					} else if n >= 16 && wire[1] == pfcp.MessageSessionReportResponse && !lost {
						lost = true
						continue
					}
					if _, err := proxy.WriteToUDPAddrPort(wire[:n], out); err != nil {
						return
					}
				}
			}()
			r.establish(cp)
			first := []byte("one-packet-report-retry")
			start := r.send(first)
			r.report(start, delay, time.Second)
			if early {
				r.activate(first)
			}
			deadline := time.Now().Add(time.Second)
			for {
				stats := r.server.Counters()
				if early && stats.DownlinkReportsSuppressed > 0 || !early && stats.DownlinkReportsSent == 1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("report transaction did not finish: %+v", stats)
				}
				time.Sleep(time.Millisecond)
			}
			want := int64(2)
			if early {
				want = 1
			} else {
				r.activate(first)
			}
			stats := r.server.Counters()
			if stats.DownlinkReportDatagrams != uint64(want) || stats.DownlinkReportsSent != uint64(want-1) {
				t.Fatalf("observed datagrams=%d accepted responses=%d after wire requests=%d", stats.DownlinkReportDatagrams, stats.DownlinkReportsSent, want)
			}
			if requests.Load() != want || changed.Load() {
				t.Fatalf("requests=%d want=%d sequence changed=%v", requests.Load(), want, changed.Load())
			}
			select {
			case duplicate := <-cp.Reports():
				t.Fatalf("duplicate passed to paging consumer: %+v", duplicate)
			default:
			}
		})
	}
}
