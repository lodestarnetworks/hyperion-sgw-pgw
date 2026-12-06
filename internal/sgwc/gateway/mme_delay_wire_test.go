package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Three independent idle UEs, two MMEs, real S11/Sxa/GTP-U sockets. This
// fixture seeds previously admitted PDNs; the exercised procedures begin with
// the first downlink packet to each idle bearer.
func TestMMEDelayWireAcrossUEs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var serving sync.WaitGroup
	serve := func(fn func(context.Context) error) {
		serving.Add(1)
		go func() { defer serving.Done(); _ = fn(ctx) }()
	}
	t.Cleanup(func() { cancel(); serving.Wait() })
	ip := func(n byte) netip.Addr { return netip.AddrFrom4([4]byte{127, 225, 78, n}) }
	port := func(n byte, p uint16) netip.AddrPort { return netip.AddrPortFrom(ip(n), p) }
	listen := func(n byte) *net.UDPConn {
		c, e := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(port(n, 2152)))
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	radio, pgw := listen(4), listen(5)
	upRules := rules.NewStore()
	forward, e := dataplane.Listen(dataplane.Config{Access: port(1, 2152), Core: port(2, 2152), AllowedAccessPeers: []netip.Addr{ip(4)}, AllowedCorePeers: []netip.Addr{ip(5)}, BufferClasses: []dataplane.BufferClassConfig{{QCI: 0, MaxPackets: 32, MaxBytes: 65536, MaxPacketsPerBearer: 8, HoldTime: 4 * time.Second}}}, upRules)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { forward.Close() })
	timer := pt.DefaultConfig()
	u, e := pfcpserver.New(pfcpserver.Config{Listen: port(7, 0), Advertise: ip(7), AccessUserIP: ip(1), CoreUserIP: ip(2), AllowedCP: []netip.Addr{ip(6)}, ReportTimeout: time.Second, ReportQueueSize: 1, ReportSuppression: 20 * time.Millisecond, Transport: timer}, upRules)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.Close() })
	forward.SetDownlinkReporter(u)
	u.SetSessionObserver(forward)
	serve(forward.Serve)
	serve(u.Serve)
	cp, e := pfcpclient.New(pfcpclient.Config{Listen: port(6, 0), Advertise: ip(6), Remote: u.LocalAddr(), StartedAt: time.Now(), MMENotificationDelay: true, Transport: timer})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { cp.Close() })
	serve(cp.Serve)
	if e = cp.Associate(ctx); e != nil {
		t.Fatal(e)
	}
	store := session.NewStore()
	g, e := New(Config{S11Listen: port(11, 0), S11Advertise: ip(11), S5Listen: port(12, 0), S5Advertise: ip(12), PGWControl: port(13, 2123), SGWUAccessIP: ip(1), SGWUCoreIP: ip(2), AllowedMME: []netip.Addr{ip(8), ip(9)}, MMENotificationDelay: true, ProcedureTimeout: time.Second, EchoInterval: -1, SubscriberSalt: []byte("ddn-delay-wire-test"), Transport: gt.DefaultConfig()}, store, cp)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { g.Close() })
	serve(g.Serve)
	serve(func(ctx context.Context) error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case report := <-cp.Reports():
				if err := g.HandleDownlinkReport(ctx, report); err != nil && ctx.Err() == nil {
					t.Errorf("Sxa report: %v", err)
				}
			}
		}
	})
	type notification struct {
		ue uint32
		at time.Time
	}
	pages := make(chan notification, 16)
	var units atomic.Int32
	units.Store(-1)
	mme := func(n byte) *gt.Endpoint {
		c, e := gt.Listen(port(n, 2123), func(ctx context.Context, peer netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
			if m.Header.MessageType != gtpv2.MessageDownlinkDataNotification {
				return nil, nil
			}
			ue := m.Header.TEID - 200
			pages <- notification{ue, time.Now()}
			ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}
			if d := units.Load(); n == 8 && d >= 0 {
				ies = append(ies, gtpv2.IE{Type: gtpv2.IEDelayValue, Value: []byte{byte(d)}})
			}
			return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDownlinkDataNotificationAck, TEID: 100 + ue}, IEs: ies}, nil
		}, gt.DefaultConfig())
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { c.Close() })
		serve(c.Serve)
		return c
	}
	a, b := mme(8), mme(9)
	for i := uint32(1); i <= 3; i++ {
		mmeIP := ip(8)
		if i == 3 {
			mmeIP = ip(9)
		}
		pl := pfcpclient.Establishment{CPSEID: uint64(i), AccessLocal: pfcpclient.Tunnel{TEID: 300 + i, IP: ip(1)}, CoreLocal: pfcpclient.Tunnel{TEID: 400 + i, IP: ip(2)}, CoreRemote: pfcpclient.Tunnel{TEID: 500 + i, IP: ip(5)}, QCI: 9, ARP: 8}
		pf, e := cp.Establish(ctx, pl)
		if e != nil {
			t.Fatal(e)
		}
		s, e := store.Create(session.Session{SubscriberKey: fmt.Sprint("test-ue-", i), APN: "internet", State: session.StateIdle, MMEControl: session.FTEID{TEID: 200 + i, IP: mmeIP}, S11Control: session.FTEID{TEID: 100 + i, IP: ip(11)}, S5Control: session.FTEID{TEID: 600 + i, IP: ip(12)}, PGWControl: session.FTEID{TEID: 700 + i, IP: ip(13)}, PFCPControlSEID: pf.CPSEID, PFCPUserSEID: pf.UPSEID, Bearers: map[uint8]session.Bearer{5: {EBI: 5, Default: true, QCI: 9, ARP: 8, State: session.BearerIdle, SGWUAccess: session.FTEID{TEID: 300 + i, IP: ip(1)}, SGWUCore: session.FTEID{TEID: 400 + i, IP: ip(2)}, PGWUser: session.FTEID{TEID: 500 + i, IP: ip(5)}, Rules: session.RuleIDs{UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1}}}})
		if e != nil {
			t.Fatal(e)
		}
		g.recordRelayed(s.ID, nil)
	}
	// A valid inner IPv4/UDP datagram, checksum included for IPv4.
	send := func(ue uint32, tag byte) (time.Time, []byte) {
		body := []byte{0x45, 0, 0, 29, 0, 0, 0, 0, 64, 17, 0, 0, 198, 18, 0, 1, 10, 0, 0, byte(ue), 0x13, 0x88, 0x13, 0x89, 0, 9, 0, 0, tag}
		var sum uint32
		for i := 0; i < 20; i += 2 {
			sum += uint32(binary.BigEndian.Uint16(body[i:]))
		}
		for sum>>16 != 0 {
			sum = (sum & 65535) + (sum >> 16)
		}
		binary.BigEndian.PutUint16(body[10:], ^uint16(sum))
		w, e := gtpu.Marshal(gtpu.Header{Version: 1, ProtocolType: true, MessageType: gtpu.MessageGPDU, TEID: 400 + ue}, body)
		if e != nil {
			t.Fatal(e)
		}
		now := time.Now()
		if _, e = pgw.WriteToUDPAddrPort(w, port(2, 2152)); e != nil {
			t.Fatal(e)
		}
		return now, body
	}
	page := func(ue uint32, start time.Time, min, max time.Duration) {
		t.Helper()
		select {
		case p := <-pages:
			if dt := p.at.Sub(start); p.ue != ue || dt < min || dt > max {
				t.Fatalf("DDN UE %d after %s, expected UE %d in %s..%s", p.ue, dt, ue, min, max)
			}
		case <-time.After(max):
			t.Fatalf("no DDN for UE %d", ue)
		}
	}
	req := func(peer *gt.Endpoint, m gtpv2.Message) {
		t.Helper()
		op, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		r, e := peer.Do(op, g.S11Addr(), m)
		if e != nil {
			t.Fatal(e)
		}
		cause, e := messageCause(r)
		if e != nil || cause != 16 {
			t.Fatalf("S11 %d cause %d err %v", m.Header.MessageType, cause, e)
		}
	}
	resume := func(ue uint32, peer *gt.Endpoint, clear bool) {
		m := modifyRequest(nil, modifyContext(t, 5, &gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 800 + ue, IPv4: ip(4)}))
		m.Header.TEID = 100 + ue
		if clear {
			m.IEs = append(m.IEs, gtpv2.IE{Type: gtpv2.IEDelayValue, Value: []byte{0}})
		}
		req(peer, m)
	}
	flush := func(ue uint32, body []byte) {
		t.Helper()
		_ = radio.SetReadDeadline(time.Now().Add(time.Second))
		var wire [2000]byte
		n, _, e := radio.ReadFromUDP(wire[:])
		if e != nil || n != 8+len(body) || binary.BigEndian.Uint32(wire[4:]) != 800+ue || !bytes.Equal(wire[8:n], body) {
			t.Fatalf("UE %d retained packet: n=%d err=%v", ue, n, e)
		}
	}
	release := func(ue uint32) {
		req(a, gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageReleaseAccessBearersRequest, TEID: 100 + ue}})
	}
	grantSeen := func(d time.Duration) {
		t.Helper()
		eventually(t, "MME grant", func() bool {
			g.mmeDelay.mu.Lock()
			defer g.mmeDelay.mu.Unlock()
			return g.mmeDelay.peers[ip(8)].delay == d
		})
	}
	units.Store(12)
	start, body1 := send(1, 1)
	page(1, start, 0, 500*time.Millisecond)
	grantSeen(600 * time.Millisecond)
	units.Store(-1)
	start, body2 := send(2, 2)
	time.Sleep(130 * time.Millisecond)
	_, extra := send(2, 3)
	page(2, start, 600*time.Millisecond, 1250*time.Millisecond)
	resume(2, a, false)
	flush(2, body2)
	flush(2, extra)
	start, third := send(3, 4)
	page(3, start, 0, 350*time.Millisecond)
	resume(3, b, false)
	flush(3, third)
	// UE2 is already idle again when UE1 clears this MME's grant through
	// Service Request. Its held sole packet must immediately trigger the DDN.
	release(2)
	start, body2 = send(2, 5)
	time.Sleep(100 * time.Millisecond)
	resume(1, a, true)
	flush(1, body1)
	grantSeen(0)
	page(2, start, 80*time.Millisecond, 500*time.Millisecond)
	resume(2, a, false)
	flush(2, body2)
	// An ordinary resume during a positive delay delivers the sole packet
	// without ever paging the reconnected UE.
	release(1)
	units.Store(12)
	start, body1 = send(1, 6)
	page(1, start, 0, 450*time.Millisecond)
	grantSeen(600 * time.Millisecond)
	units.Store(-1)
	release(2)
	_, body2 = send(2, 7)
	time.Sleep(80 * time.Millisecond)
	resume(2, a, false)
	flush(2, body2)
	select {
	case p := <-pages:
		t.Fatalf("unexpected DDN after early resume for UE %d", p.ue)
	case <-time.After(650 * time.Millisecond):
	}
	resume(1, a, false)
	flush(1, body1)

}
