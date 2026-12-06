package gx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// pgwRig runs a real PGW-C (gateway, session WAL, Gx peer) against a real
// PGW-U, the gxtest fake PCRF and a scripted SGW on S5.
type pgwRig struct {
	t     *testing.T
	ctx   context.Context
	pcrf  *gxtest.PCRF
	cfg   config.GxPeer
	gc    gateway.Config
	peer  *Peer
	store *session.Store
	gw    *gateway.Gateway
	table *rules.Store
	s5    *gt.Endpoint
	sgw   netip.Addr

	mu          sync.Mutex
	bearerReqs  []gtpv2.Message
	bearerReply func(gtpv2.Message) *gtpv2.Message
	nextTEID    uint32
}

// rigNetwork numbers each rig's loopback /24 in 127.163.0.0 to
// 127.210.255.255, where no other test in the repository binds fixed
// addresses. It starts from the process ID so that concurrent test processes
// (another checkout's run) usually take different /24s; newPGWRig skips a
// /24 whose SGW address is already held.
var rigNetwork = func() *atomic.Uint32 {
	var n atomic.Uint32
	n.Store(uint32(os.Getpid()%rigOctets) * 200)
	return &n
}()

const rigOctets = 48 // second octets 163 to 210

// rigAddresses returns the PGW-C, PGW-U and scripted SGW addresses of rig
// network n.
func rigAddresses(n uint32) (cp, up, sgw netip.Addr) {
	b := [4]byte{127, byte(163 + n/200%rigOctets), byte(n%200 + 1), 1}
	cp = netip.AddrFrom4(b)
	b[3] = 2
	up = netip.AddrFrom4(b)
	b[3] = 3
	return cp, up, netip.AddrFrom4(b)
}

type rigOptions struct {
	gx      func(*config.GxPeer)
	gateway func(*gateway.Config)
	pcrf    gxtest.Config
}

func newPGWRig(t *testing.T, opts rigOptions) *pgwRig {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	t.Cleanup(cancel)
	r := &pgwRig{t: t, ctx: ctx, nextTEID: 100}
	// The scripted SGW listens on the one fixed port of the rig (GTPv2-C
	// requests go to port 2123, TS 29.274 clause 4.2.1), so it claims the /24.
	// The rig's other sockets use ephemeral ports.
	var cp, up netip.Addr
	for attempt := 0; ; attempt++ {
		var sgw netip.Addr
		cp, up, sgw = rigAddresses(rigNetwork.Add(1))
		s5, err := gt.Listen(netip.AddrPortFrom(sgw, 2123), r.handleBearer, gt.DefaultConfig())
		if err == nil {
			r.s5, r.sgw = s5, sgw
			break
		}
		if !errors.Is(err, syscall.EADDRINUSE) || attempt == 20 {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { r.s5.Close() })
	pcrfCfg := opts.pcrf
	pcrfCfg.Host, pcrfCfg.Realm, pcrfCfg.PeerHost, pcrfCfg.PeerRealm = "pcrf.test", "test", "pgw.test", "test"
	pcrf, err := gxtest.Start(pcrfCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pcrf.Close)
	cfg := config.GxPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: pcrf.Addr()}
	if opts.gx != nil {
		opts.gx(&cfg)
	}
	dir := t.TempDir()
	owner := []byte("rig")
	peer, err := Open(cfg, filepath.Join(dir, "gx"), 1<<20, 64, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	wal, _, err := session.OpenWAL(filepath.Join(dir, "pgw"), 1<<20, owner, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { wal.Close() })
	if err = wal.Start(); err != nil {
		t.Fatal(err)
	}
	store := session.NewStoreWithPersister(64, wal)
	table := rules.NewStoreWithLimit(64)
	u, err := pfcpserver.New(pfcpserver.Config{Listen: netip.AddrPortFrom(up, 0), Advertise: up, UserIP: up, AllowedCP: []netip.Addr{cp}, Transport: pt.DefaultConfig()}, table)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go u.Serve(ctx)
	c, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(cp, 0), Advertise: cp, Remote: u.LocalAddr(), StartedAt: time.Now(), Transport: pt.DefaultConfig()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go c.Serve(ctx)
	if err = c.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := ipam.New(netip.MustParsePrefix("10.86.1.0/24"), netip.MustParseAddr("10.86.1.1"), 64)
	if err != nil {
		t.Fatal(err)
	}
	gc := gateway.Config{S5Listen: netip.AddrPortFrom(cp, 0), S5Advertise: cp, PGWUUserIP: up, APN: "internet", AllowedSGW: []netip.Addr{r.sgw}, PolicyPeer: peer, SubscriberSalt: []byte("test-salt"), ProcedureTimeout: 3 * time.Second, Transport: gt.DefaultConfig()}
	if opts.gateway != nil {
		opts.gateway(&gc)
	}
	if gc.APN == "" {
		pool = nil
	}
	g, err := gateway.New(gc, store, pool, c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.Close() })
	go g.Serve(ctx)
	r.pcrf, r.cfg, r.gc, r.peer, r.store, r.gw, r.table = pcrf, cfg, gc, peer, store, g, table
	go r.s5.Serve(ctx)
	// A short watchdog lets a reconnected PCRF pass REOPEN (three DWAs) quickly.
	peer.transport.interval = func() time.Duration { return 300 * time.Millisecond }
	peerCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- peer.RunRules(peerCtx, g, Lookup(store)) }()
	t.Cleanup(func() { stop(); <-done; peer.Close() })
	r.wait(peer.Ready)
	return r
}

// handleBearer answers bearer requests from the PGW-C. By default it accepts
// Create, Update and Delete Bearer Requests for every bearer they name.
func (r *pgwRig) handleBearer(_ context.Context, _ netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
	r.mu.Lock()
	r.bearerReqs = append(r.bearerReqs, m)
	reply := r.bearerReply
	r.mu.Unlock()
	if reply != nil {
		return reply(m), nil
	}
	return acceptBearerRequest(m, r.store), nil
}

func acceptBearerRequest(m gtpv2.Message, store *session.Store) *gtpv2.Message {
	var teid uint32
	for _, s := range store.Snapshot() {
		if s.SGWControl.TEID == m.Header.TEID {
			teid = s.PGWControl.TEID
		}
	}
	accepted := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
	out := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: teid}, IEs: []gtpv2.IE{accepted}}
	switch m.Header.MessageType {
	case gtpv2.MessageDeleteBearerRequest:
		out.Header.MessageType = gtpv2.MessageDeleteBearerResponse
		for _, ie := range m.IEs {
			if ie.Type == gtpv2.IEEBI {
				out.IEs = append(out.IEs, ie)
			}
		}
	case gtpv2.MessageUpdateBearerRequest:
		out.Header.MessageType = gtpv2.MessageUpdateBearerResponse
		for _, ie := range m.IEs {
			if ie.Type == gtpv2.IEBearerContext {
				children, _ := ie.Children()
				for _, child := range children {
					if child.Type == gtpv2.IEEBI {
						bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, child, accepted)
						out.IEs = append(out.IEs, bearer)
					}
				}
			}
		}
	case gtpv2.MessageCreateBearerRequest:
		out.Header.MessageType = gtpv2.MessageCreateBearerResponse
		next := uint8(6)
		for _, ie := range m.IEs {
			if ie.Type != gtpv2.IEBearerContext {
				continue
			}
			ebi, _ := gtpv2.NewEBIIE(next, 0)
			next++
			remote, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 900 + uint32(next), IPv4: netip.MustParseAddr("127.0.0.3")})
			bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, accepted, remote)
			out.IEs = append(out.IEs, bearer)
		}
	default:
		return nil
	}
	return &out
}

// bearerRequests returns the requests the PGW-C sent to the SGW.
func (r *pgwRig) bearerRequests() []gtpv2.Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]gtpv2.Message(nil), r.bearerReqs...)
}

func (r *pgwRig) wait(check func() bool) {
	r.t.Helper()
	for !check() {
		if err := r.ctx.Err(); err != nil {
			r.t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// attach sends a Create Session Request for imsi on APN internet and returns
// the response cause and the response.
func (r *pgwRig) attach(imsi string, extra ...gtpv2.IE) (uint8, gtpv2.Message) {
	r.t.Helper()
	r.mu.Lock()
	r.nextTEID += 10
	teid := r.nextTEID
	r.mu.Unlock()
	imsiIE, _ := gtpv2.NewIMSIIE(imsi)
	apn, _ := gtpv2.NewAPNIE("internet")
	pdn, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: teid, IPv4: r.sgw})
	user, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: teid + 1, IPv4: r.sgw})
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 9, 8, 64000, 128000, 0, 0)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos, user)
	ambr, _ := gtpv2.NewAMBRIE(0, 256000, 512000)
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest}, IEs: append([]gtpv2.IE{imsiIE, apn, pdn, sender, bearer, ambr,
		{Type: gtpv2.IERATType, Value: []byte{6}}, {Type: gtpv2.IEServingNetwork, Value: []byte{0x00, 0xf1, 0x10}},
		{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 1}},
	}, extra...)}
	reply, err := r.s5.Do(r.ctx, r.gw.S5Addr(), req)
	if err != nil {
		r.t.Fatal(err)
	}
	ie, ok := reply.Find(gtpv2.IECause, 0)
	if !ok {
		r.t.Fatal("Create Session Response without cause")
	}
	cause, err := ie.Cause()
	if err != nil {
		r.t.Fatal(err)
	}
	return cause.Value, reply
}

// changeNotification sends an S5 Change Notification Request for PDN s with
// an E-UTRAN TAI (TS 29.274 clause 7.3.14) and requires acceptance.
func (r *pgwRig) changeNotification(s session.Session, tac uint16) {
	r.t.Helper()
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: s.PGWControl.TEID}, IEs: []gtpv2.IE{
		{Type: gtpv2.IERATType, Value: []byte{6}},
		{Type: gtpv2.IEULI, Value: []byte{0x08, 0x00, 0xf1, 0x10, byte(tac >> 8), byte(tac)}},
	}}
	reply, err := r.s5.Do(r.ctx, r.gw.S5Addr(), req)
	if err != nil {
		r.t.Fatal(err)
	}
	ie, _ := reply.Find(gtpv2.IECause, 0)
	if cause, err := ie.Cause(); err != nil || cause.Value != gtpv2.CauseRequestAccepted {
		r.t.Fatalf("Change Notification not accepted: %v", cause)
	}
}

// changeNotificationRAT sends a Change Notification Request with RAT type rat
// and no location.
func (r *pgwRig) changeNotificationRAT(s session.Session, rat byte) {
	r.t.Helper()
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: s.PGWControl.TEID}, IEs: []gtpv2.IE{
		{Type: gtpv2.IERATType, Value: []byte{rat}},
	}}
	if _, err := r.s5.Do(r.ctx, r.gw.S5Addr(), req); err != nil {
		r.t.Fatal(err)
	}
}

// session returns the PDN whose Gx session is id.
func (r *pgwRig) session(id string) (session.Session, bool) { return r.store.FindByGxSessionID(id) }

// A rig whose SGW address another process already holds moves to the next
// /24 instead of failing the test.
func TestRigSkipsANetworkHeldElsewhere(t *testing.T) {
	_, _, held := rigAddresses(rigNetwork.Load() + 1)
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(held, 2123)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := newPGWRig(t, rigOptions{}); r.sgw == held || r.sgw.As4()[1] < 163 || r.sgw.As4()[1] > 210 {
		t.Fatalf("rig SGW %s; %s is held, range 127.163-210", r.sgw, held)
	}
}
