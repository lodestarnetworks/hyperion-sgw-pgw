package epc

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	gtpt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcpt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	pg "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	pc "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	ps "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pd "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	pu "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	pr "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	sg "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	sc "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	ss "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	sd "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/dataplane"
	su "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	sr "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpu"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type relocationGx struct{ opened, closed atomic.Uint32 }

func (p *relocationGx) Authorize(_ context.Context, req pg.PolicyRequest) (pg.PolicyGrant, error) {
	p.opened.Add(1)
	return pg.PolicyGrant{SessionID: "g1-fixture-" + req.APN, UplinkBPS: 1_000_000_000, DownlinkBPS: 1_000_000_000}, nil
}
func (p *relocationGx) Release(string) { p.closed.Add(1) }

// Set LSN_G1_WIRE=1 in an isolated root network namespace with only loopback to
// include real GTP-U/SGi packets through Linux TUN and both pairs of CUPS nodes.
func TestInterSGWRelocationKeepsPDNAndTransfersBearers(t *testing.T) {
	t.Run("TAU", func(t *testing.T) { runSGWTransfer(t, false, false, false) })
	t.Run("X2_with_dedicated_bearer", func(t *testing.T) { runSGWTransfer(t, true, false, false) })
	t.Run("lost_S5_confirmation", func(t *testing.T) { runSGWTransfer(t, false, true, false) })
}

func runSGWTransfer(t *testing.T, x2, lostReply, accessOnly bool) {
	wire := os.Getenv("LSN_G1_WIRE") == "1"
	markers := wire && !accessOnly && os.Getenv("LSN_G1_END_MARKER_WIRE") == "1"
	idleTAU := markers && !x2 && !lostReply
	var sourceDP *sd.Forwarder
	if wire {
		ifaces, err := net.Interfaces()
		if err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
			t.Fatal("wire gate requires an isolated network namespace with loopback only")
		}
	}
	// The IPv6 profiles keep MME, S5-C and PFCP on the existing IPv4 network.
	// Allocate IPv6 only for the GTP-U endpoints on the selected leg(s).
	ipv6Endpoints := make(map[byte]netip.Addr)
	profile := os.Getenv("LSN_G1_MARKER_IPV6")
	if profile != "" {
		if !markers || (profile != "s5" && profile != "s1-s5") {
			t.Fatal("choose s5 or s1-s5 with both G1 wire and End Marker gates enabled")
		}
		nodes := []byte{7, 22, 32} // PGW-U and the source and target SGW-U core endpoints
		if profile == "s1-s5" {
			nodes = append(nodes, 9, 10, 21, 31)
		}
		for _, id := range nodes {
			addr := netip.MustParseAddr(fmt.Sprintf("fd22:70::%x", id))
			if err := exec.Command("ip", "-6", "addr", "replace", addr.String()+"/128", "dev", "lo", "nodad").Run(); err != nil {
				t.Fatal(err)
			}
			ipv6Endpoints[id] = addr
		}
	}
	ip := func(i byte) netip.Addr {
		if addr, ok := ipv6Endpoints[i]; ok {
			return addr
		}
		return netip.AddrFrom4([4]byte{127, 223, 70, i})
	}
	ep := func(i byte, p uint16) netip.AddrPort { return netip.AddrPortFrom(ip(i), p) }
	const timeout = time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serve := func(c io.Closer, f func(context.Context) error) {
		t.Cleanup(func() { _ = c.Close() })
		go func() { _ = f(ctx) }()
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	gt := gtpt.DefaultConfig()
	gt.RetransmitTimeout = 50 * time.Millisecond
	pt := pfcpt.DefaultConfig()
	pt.RetransmitTimeout = 50 * time.Millisecond
	policy := &relocationGx{}
	pstore := pr.NewStore()
	var sender pu.EndMarkerSender
	if wire {
		workers := 1
		if markers {
			workers = 2
		}
		f, err := pd.Listen(pd.Config{InterSGWEndMarkers: markers, Workers: workers, S5: ep(7, 2152), AllowedSGWPeers: []netip.Addr{ip(22), ip(32)}, TunnelName: "g1pdn"}, pstore)
		must(err)
		if markers {
			sender = f
			pstore.SetObserver(f)
		}
		serve(f, f.Serve)
	}
	pgu, err := pu.New(pu.Config{EndMarkers: sender, Listen: ep(8, 8805), Advertise: ip(8), UserIP: ip(7), AllowedCP: []netip.Addr{ip(6)}, Transport: pt}, pstore)
	must(err)
	serve(pgu, pgu.Serve)
	pgc, err := pc.New(pc.Config{Listen: ep(6, 8805), Advertise: ip(6), Remote: pgu.LocalAddr(), Transport: pt})
	must(err)
	serve(pgc, pgc.Serve)
	must(pgc.Associate(ctx))
	pool, err := ipam.New(netip.MustParsePrefix("10.234.0.0/24"), netip.MustParseAddr("10.234.0.1"), 20)
	must(err)
	imsPool, err := ipam.New(netip.MustParsePrefix("10.235.0.0/24"), netip.MustParseAddr("10.235.0.1"), 20)
	must(err)
	profiles := []pg.APNProfile{{APN: "internet", Pool: pool, APNAMBRUplinkBPS: 1_000_000_000, APNAMBRDownlinkBPS: 1_000_000_000}, {APN: "ims", Pool: imsPool, APNAMBRUplinkBPS: 1_000_000_000, APNAMBRDownlinkBPS: 1_000_000_000}}
	profiles[0].InterSGWEndMarkers = markers
	for i, pool := range []string{"2001:db8:234::/56", "2001:db8:235::/56"} {
		profiles[i].PrefixPool, err = ipam.NewPrefixPool(netip.MustParsePrefix(pool), 20)
		must(err)
	}
	pgStore := ps.NewStore()
	if markers {
		dir := t.TempDir()
		must(os.Chmod(dir, 0700))
		w, rows, err := ps.OpenWAL(filepath.Join(dir, "pgwc.wal"), 2<<20, []byte("g1 fixture"), 1)
		must(err)
		pgStore = ps.NewStoreWithPersister(20, w)
		must(pgStore.Restore(rows))
		must(w.Start())
		t.Cleanup(func() { w.Close() })
	}
	pgw, err := pg.New(pg.Config{APNProfiles: profiles, S5Listen: ep(5, 2123), S5Advertise: ip(5), PGWUUserIP: ip(7), AllowedSGW: []netip.Addr{ip(25), ip(35)}, APN: "internet", APNAMBRUplinkBPS: 1_000_000_000, APNAMBRDownlinkBPS: 1_000_000_000,
		PolicyPeer: policy, ProcedureTimeout: timeout, EchoInterval: -1, SubscriberSalt: []byte("isolated-g1"), Transport: gt}, pgStore, nil, pgc)
	must(err)
	serve(pgw, pgw.Serve)
	targetPGW := pgw.S5Addr()
	var dropReply, forwarded atomic.Bool
	if lostReply {
		// A private relay preserves the target SGW's source address at the real
		// PGW. Lose its first confirmation after the PGW has moved the PDN.
		out, err := gtpt.Listen(ep(35, 0), nil, gt)
		must(err)
		serve(out, out.Serve)
		dropReply.Store(true)
		proxy, err := gtpt.Listen(ep(5, 2124), func(ctx context.Context, _ netip.AddrPort, r gtpv2.Message) (*gtpv2.Message, error) {
			drop := r.Header.MessageType == gtpv2.MessageModifyBearerRequest && dropReply.Load()
			if drop && !forwarded.CompareAndSwap(false, true) {
				return nil, nil
			}
			response, err := out.Do(ctx, pgw.S5Addr(), r)
			if err != nil || drop {
				return nil, err
			}
			return &response, nil
		}, gt)
		must(err)
		serve(proxy, proxy.Serve)
		targetPGW = proxy.LocalAddr()
	}
	var restartTarget func() *sg.Gateway
	startSGW := func(base byte, enabled bool) (*sg.Gateway, *sr.Store) {
		t.Helper()
		store := sr.NewStore()
		u, err := su.New(su.Config{Listen: ep(base+3, 8805), Advertise: ip(base + 3), AccessUserIP: ip(base + 1), CoreUserIP: ip(base + 2), AllowedCP: []netip.Addr{ip(base + 6)}, ReportTimeout: time.Second, Transport: pt}, store)
		must(err)
		serve(u, u.Serve)
		p, err := sc.New(sc.Config{Listen: ep(base+6, 8805), Advertise: ip(base + 6), Remote: u.LocalAddr(), MMENotificationDelay: wire && accessOnly && !enabled, Transport: pt})
		must(err)
		serve(p, p.Serve)
		if wire {
			var buffers []sd.BufferClassConfig
			if (accessOnly || idleTAU) && !enabled {
				buffers = []sd.BufferClassConfig{{QCI: 0, MaxPackets: 32, MaxBytes: 65536, MaxPacketsPerBearer: 8, HoldTime: 5 * time.Second}}
			}
			f, err := sd.Listen(sd.Config{BufferClasses: buffers, Access: ep(base+1, 2152), Core: ep(base+2, 2152), AllowedAccessPeers: []netip.Addr{ip(9), ip(10)}, AllowedCorePeers: []netip.Addr{ip(7)}}, store)
			must(err)
			if (accessOnly || idleTAU) && !enabled {
				sourceDP = f
				f.SetDownlinkReporter(u)
				u.SetSessionObserver(f)
			}
			serve(f, f.Serve)
		}
		must(p.Associate(ctx))
		route := pgw.S5Addr()
		if enabled {
			route = targetPGW
		}
		config := sg.Config{S11Listen: ep(base+4, 2123), S11Advertise: ip(base + 4), S5Listen: ep(base+5, 2123), S5Advertise: ip(base + 5), PGWControl: route, SGWUAccessIP: ip(base + 1), SGWUCoreIP: ip(base + 2), AllowedMME: []netip.Addr{ip(1)}, SGWRelocation: enabled, ModifyAccessBearers: accessOnly && !enabled, MMENotificationDelay: wire && accessOnly && !enabled,
			ProcedureTimeout: timeout, EchoInterval: -1, SubscriberSalt: []byte("isolated-g1"), Transport: gt}
		newCP := func(control *ss.Store) *sg.Gateway {
			g, err := sg.New(config, control, p)
			must(err)
			serve(g, g.Serve)
			return g
		}
		if lostReply && enabled {
			dir := t.TempDir()
			must(os.Chmod(dir, 0700))
			path := filepath.Join(dir, "sgwc.wal")
			open := func() (*sg.Gateway, *ss.WAL) {
				wal, rows, err := ss.OpenWAL(path, 1<<20, []byte("synthetic target"), 1)
				must(err)
				sessions := ss.NewStoreWithPersister(10, wal)
				must(sessions.Restore(rows))
				must(wal.Start())
				return newCP(sessions), wal
			}
			g, wal := open()
			restartTarget = func() *sg.Gateway {
				must(g.Close())
				must(wal.Close())
				recovered, wal := open()
				t.Cleanup(func() { _ = wal.Close() })
				return recovered
			}
			return g, store
		}
		return newCP(ss.NewStore()), store
	}
	old, oldRules := startSGW(20, false)
	target, targetRules := startSGW(30, true)
	mmeHandler := &cupsMME{enodebIP: ip(9)}
	mmeTransport := gt
	mmeTransport.RetransmitTimeout = 600 * time.Millisecond
	mme, err := gtpt.Listen(ep(1, 2123), mmeHandler.handle, mmeTransport)
	must(err)
	serve(mme, mme.Serve)
	lab := Config{MMEControl: mme.LocalAddr(), ENBUser: ep(9, 2152), IMSI: "001010000000001", APN: "internet", EBI: 5}
	doReq := func(g *sg.Gateway, r gtpv2.Message) gtpv2.Message {
		t.Helper()
		resp, err := do(ctx, 2*timeout, mme, g.S11Addr(), r)
		must(err)
		must(accepted(resp))
		return resp
	}
	expectCause := func(g *sg.Gateway, r gtpv2.Message, expected uint8) {
		t.Helper()
		resp, err := do(ctx, 2*timeout, mme, g.S11Addr(), r)
		must(err)
		ie, ok := resp.Find(gtpv2.IECause, 0)
		cause, err := ie.Cause()
		if !ok || err != nil || cause.Value != expected {
			t.Fatalf("expected S11 cause %d, got %d (%v)", expected, cause.Value, err)
		}
	}
	csr, err := createRequest(lab, 100)
	must(err)
	requestDualStack := func(r *gtpv2.Message) {
		family, err := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4v6)
		must(err)
		r.Upsert(family)
		r.Upsert(gtpv2.IE{Type: gtpv2.IEIndication, Value: []byte{0x80}})
		r.Upsert(gtpv2.IE{Type: gtpv2.IEPAA, Value: append([]byte{gtpv2.PDNTypeIPv4v6}, make([]byte, 21)...)})
	}
	requestDualStack(&csr)
	grant := doReq(old, csr)
	oldC, err := findFTEID(grant.IEs, 0)
	must(err)
	mmeHandler.setSGWControlTEID(oldC.TEID)
	oldUGroup, err := bearerChildren(grant)
	must(err)
	oldU, err := findFTEID(oldUGroup, 0)
	must(err)
	mbr, err := modifyRequest(lab, oldC.TEID, 901)
	must(err)
	doReq(old, mbr)
	if len(pgw.Sessions()) != 1 {
		t.Fatal("initial PGW session unavailable")
	}
	initial := pgw.Sessions()[0]
	if initial.GxSessionID != "g1-fixture-internet" || initial.EffectiveChargingID() == 0 || !initial.UEIPv4.Is4() {
		t.Fatal("incomplete initial PDN, Gx or charging ID")
	}
	if x2 {
		tft := gtpv2.TrafficFlowTemplate{Operation: gtpv2.TFTOperationCreate, Filters: []gtpv2.PacketFilter{{
			ID: 1, Direction: gtpv2.TFTDirectionBidirectional, Precedence: 10, Components: []gtpv2.PacketFilterComponent{
				{Type: gtpv2.TFTComponentProtocol, Value: []byte{17}},
				{Type: gtpv2.TFTComponentSingleLocalPort, Value: []byte{0x13, 0xc4}},
				{Type: gtpv2.TFTComponentSingleRemotePort, Value: []byte{0x13, 0xc5}},
			},
		}}}
		_, err := pgw.CreateDedicatedBearer(ctx, initial.ID, pg.DedicatedBearerPlan{
			EBI: 6, QCI: 1, ARP: 2, UplinkMBR: 8_000_000, DownlinkMBR: 12_000_000,
			UplinkGBR: 3_000_000, DownlinkGBR: 4_000_000, TFT: tft,
		})
		must(err)
		initial = pgw.Sessions()[0]
	}
	pdns := 1
	var imsGrant gtpv2.Message
	var initialIMS ps.Session
	pgwSession := func(apn string) ps.Session {
		for _, v := range pgw.Sessions() {
			if v.APN == apn {
				return v
			}
		}
		t.Fatalf("missing PGW session for APN %s", apn)
		return ps.Session{}
	}
	imsLab := lab
	imsLab.APN, imsLab.EBI = "ims", 7
	if x2 {
		add, err := createPDNRequest(imsLab, 100, oldC.TEID, "ims", 7, 5)
		must(err)
		requestDualStack(&add)
		imsGrant = doReq(old, add)
		bind, err := modifyRequest(imsLab, oldC.TEID, 903)
		must(err)
		doReq(old, bind)
		initialIMS = pgwSession("ims")
		if initialIMS.UEIPv4 == initial.UEIPv4 || initialIMS.GxSessionID == initial.GxSessionID || initialIMS.EffectiveChargingID() == initial.EffectiveChargingID() {
			t.Fatal("PDN grants not distinct")
		}
		pdns++
	}
	// Use the addresses from the MME's wire grant for all IPv6 traffic, including after source cleanup.
	ipv6For := make(map[netip.Addr]netip.Addr)
	verifyGrant := func(reply gtpv2.Message, pdn ps.Session) {
		t.Helper()
		ie, ok := reply.Find(gtpv2.IEPAA, 0)
		v4, v6, err := gtpv2.ParsePAA(ie)
		if !ok || err != nil || v4 != pdn.UEIPv4 || v6.Bits() != 64 || v6.Masked() != pdn.UEIPv6Prefix.Masked() || v6.Addr() == v6.Masked().Addr() {
			t.Fatalf("PDN wire address and /64 differ from the active anchor: %v", err)
		}
		ipv6For[v4] = v6.Addr()
	}
	verifyGrant(grant, initial)
	if x2 {
		verifyGrant(imsGrant, initialIMS)
		if initial.UEIPv6Prefix.Masked() == initialIMS.UEIPv6Prefix.Masked() {
			t.Fatal("APNs share the same prefix")
		}
	}
	var external, voiceExternal, external6, voiceExternal6, oldENB, newENB *net.UDPConn
	if wire {
		runIP := func(args ...string) {
			t.Helper()
			if b, e := exec.Command("ip", args...).CombinedOutput(); e != nil {
				t.Fatalf("ip: %s: %v", b, e)
			}
		}
		runIP("link", "set", "g1pdn", "up")
		runIP("addr", "replace", "198.18.100.2/32", "dev", "lo")
		runIP("route", "add", "10.234.0.0/24", "dev", "g1pdn")
		runIP("-6", "addr", "replace", "2001:db8:ff::22/128", "dev", "lo", "nodad")
		runIP("-6", "route", "add", initial.UEIPv6Prefix.Masked().String(), "dev", "g1pdn")
		if x2 {
			runIP("route", "add", "10.235.0.0/24", "dev", "g1pdn")
			runIP("-6", "route", "add", initialIMS.UEIPv6Prefix.Masked().String(), "dev", "g1pdn")
		}
		listen := func(address netip.AddrPort) *net.UDPConn {
			network := "udp4"
			if address.Addr().Is6() {
				network = "udp6"
			}
			c, err := net.ListenUDP(network, net.UDPAddrFromAddrPort(address))
			must(err)
			t.Cleanup(func() { _ = c.Close() })
			return c
		}
		external = listen(netip.MustParseAddrPort("198.18.100.2:40001"))
		external6 = listen(netip.MustParseAddrPort("[2001:db8:ff::22]:40001"))
		if x2 {
			voiceExternal6 = listen(netip.MustParseAddrPort("[2001:db8:ff::22]:5061"))
			voiceExternal = listen(netip.MustParseAddrPort("198.18.100.2:5061"))
		}
		oldENB, newENB = listen(ep(9, 2152)), listen(ep(10, 2152))
	}
	checkPackets := func(stage string, ueIP netip.Addr, enb *net.UDPConn, sgwU gtpv2.FTEID, enbTEID uint32, dedicated bool) {
		t.Helper()
		if !wire {
			return
		}
		localPort, remotePort, endpoint := uint16(serviceUplinkPort), uint16(40001), external
		if dedicated {
			localPort, remotePort, endpoint = 5060, 5061, voiceExternal
		}
		data := []byte("g1-" + stage + "-up")
		packet, err := buildIPv4UDP(ueIP, netip.MustParseAddr("198.18.100.2"), localPort, remotePort, data)
		must(err)
		must(sendGPDU(enb, netip.AddrPortFrom(sgwU.UserAddress(), 2152), sgwU.TEID, packet))
		must(receiveExternalUDP(endpoint, ueIP, localPort, data, timeout))
		down := []byte("g1-" + stage + "-down")
		_, err = endpoint.WriteToUDPAddrPort(down, netip.AddrPortFrom(ueIP, localPort))
		must(err)
		must(receiveServiceDownlink(enb, enbTEID, netip.MustParseAddr("198.18.100.2"), ueIP, remotePort, localPort, down, timeout))
		endpoint = external6
		if dedicated {
			endpoint = voiceExternal6
		}
		checkRelocatedIPv6UDP(t, stage, ipv6For[ueIP], localPort, endpoint, enb, sgwU, enbTEID)
	}
	checkPackets("source", initial.UEIPv4, oldENB, oldU, 901, false)
	wantOld := map[uint32]bool{901: true}

	if x2 {
		imsChildren, err := bearerChildren(imsGrant)
		must(err)
		u, err := findFTEID(imsChildren, 0)
		must(err)
		checkPackets("source-ims", initialIMS.UEIPv4, oldENB, u, 903, false)
		b := old.Sessions()[0].Bearers[6]
		wantOld[b.ENBUser.TEID] = true
		checkPackets("source-dedicated", initial.UEIPv4, oldENB, gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, b.SGWUAccess.TEID, b.SGWUAccess.IP), b.ENBUser.TEID, true)
	}

	if accessOnly {
		accessCases(t, ctx, mme, old, target, pgw, oldC, ip(10), oldRules, wire)
		for _, pdn := range old.Sessions() {
			for ebi, b := range pdn.Bearers {
				u := gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, b.SGWUAccess.TEID, b.SGWUAccess.IP)
				ue := initial.UEIPv4
				if ebi == 7 {
					ue = initialIMS.UEIPv4
				}
				checkPackets("resumed-"+pdn.APN, ue, newENB, u, 1100+uint32(ebi), ebi == 6)
			}
		}
		for _, id := range []uint8{5, 7} {
			ebi, _ := gtpv2.NewEBIIE(id, 0)
			doReq(old, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageDeleteSessionRequest, HasTEID: true, TEID: oldC.TEID}, IEs: []gtpv2.IE{ebi, {Type: gtpv2.IEIndication, Value: []byte{8}}}})
		}
		if len(old.Sessions()) != 0 || len(oldRules.Snapshot()) != 0 || len(pgw.Sessions()) != 0 || len(pstore.Snapshot()) != 0 || policy.closed.Load() != 2 {
			t.Fatal("G3 cleanup left owned state")
		}
		t.Logf("three retained bearers across internet and IMS PDNs, tagged bidirectional S1-U/SGi traffic checked=%t", wire)
		return
	}

	// The MME transfers the existing PGW-C F-TEID, PGW-U F-TEID and linked
	// bearer, without requesting a new PAA or supplying an initial-attach PAA.
	nextLab := lab
	nextLab.ENBUser = ep(10, 2152)
	makeTransfer := func(grant gtpv2.Message, cfg Config, sgwC uint32, qci uint8, enbTEID uint32) gtpv2.Message {
		t.Helper()
		transfer, err := createPDNRequest(cfg, 101, sgwC, cfg.APN, cfg.EBI, qci)
		must(err)
		prevC, err := findFTEID(grant.IEs, 1)
		must(err)
		anchor, err := gtpv2.NewFTEIDIE(1, prevC)
		must(err)
		prevBearer, err := bearerChildren(grant)
		must(err)
		prevU, err := findFTEID(prevBearer, 2)
		must(err)
		pgwUser, err := gtpv2.NewFTEIDIE(3, prevU)
		must(err)
		bearer, err := bearerChildren(transfer)
		must(err)
		bearer = append(bearer, pgwUser)
		if enbTEID != 0 {
			enb, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1UENodeBGTPU, enbTEID, ip(10)))
			must(err)
			bearer = append(bearer, enb)
		}
		group, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bearer...)
		must(err)
		linked, _ := gtpv2.NewEBIIE(cfg.EBI, 0)
		transfer.Upsert(group)
		transfer.Upsert(anchor)
		transfer.Upsert(linked)
		family, err := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4v6)
		must(err)
		transfer.Upsert(family)
		transfer.Upsert(gtpv2.IE{Type: gtpv2.IEIndication, Value: []byte{0x88}})
		return transfer
	}
	var enbTEID uint32
	if x2 {
		enbTEID = 1001
	}
	transfer := makeTransfer(grant, nextLab, 0, 9, enbTEID)
	linked, _ := gtpv2.NewEBIIE(5, 0)
	if x2 {
		b := initial.DedicatedBearers[6]
		tunnel, err := gtpv2.NewFTEIDIE(3, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8PGWGTPU, b.PGWUser.TEID, b.PGWUser.IP))
		must(err)
		ebi, err := gtpv2.NewEBIIE(6, 0)
		must(err)
		qos, err := gtpv2.NewBearerQoSIEWithBitrates(0, b.QCI, b.ARP, b.UplinkMBR, b.DownlinkMBR, b.UplinkGBR, b.DownlinkGBR)
		must(err)
		enb, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1UENodeBGTPU, 1002, ip(10)))
		must(err)
		ded, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos, tunnel, enb)
		must(err)
		// The first bearer is dedicated. The explicit linked EBI determines which is default.
		transfer.IEs = append([]gtpv2.IE{ded}, transfer.IEs...)
	}
	// OI=0 requests preparation for a later S1 path switch. Until supported,
	// both this case and a disabled target leave the live source intact.
	deferred := transfer.Clone()
	deferred.Upsert(gtpv2.IE{Type: gtpv2.IEIndication, Value: []byte{0}})
	expectCause(target, deferred, gtpv2.CauseServiceNotSupported)
	expectCause(old, transfer, gtpv2.CauseServiceNotSupported)
	if len(target.Sessions()) != 0 || len(targetRules.Snapshot()) != 0 || pgw.Counters().ModifyRequests != 0 || len(old.Sessions()) != pdns {
		t.Fatal("declined handoff changed either data path")
	}
	var rxBefore uint64
	if idleTAU {
		doReq(old, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, TEID: oldC.TEID, MessageType: gtpv2.MessageReleaseAccessBearersRequest}})
		_, far, ok := oldRules.Lookup(sr.SourceCore, initial.SGWUser.TEID)
		if !ok || far.ApplyAction&sr.ActionBuffer == 0 || sourceDP == nil {
			t.Fatal("source downlink did not enter idle buffering")
		}
		rxBefore = sourceDP.Counters().DownlinkRXPackets
	}
	wantModifies := uint64(1)
	if lostReply {
		expectCause(target, transfer, gtpv2.CauseRemotePeerNotResponding)
		prepared := target.Sessions()
		if len(prepared) != 1 || prepared[0].Relocation != ss.RelocationPrepared || !forwarded.Load() || pgw.Sessions()[0].SGWControl.IP != ip(35) {
			t.Fatal("missing durable prepared handoff after lost committed PGW reply")
		}
		target = restartTarget()
		recovered := target.Sessions()
		if len(recovered) != 1 || recovered[0].Relocation != ss.RelocationPrepared || recovered[0].S5Control != prepared[0].S5Control || recovered[0].S11Control != prepared[0].S11Control || recovered[0].Bearers[5] != prepared[0].Bearers[5] {
			t.Fatal("restart changed pending bearer or CP tunnels")
		}
		dropReply.Store(false)
		wantModifies++
	}
	transferReply := doReq(target, transfer)
	if idleTAU {
		for deadline := time.Now().Add(timeout); sourceDP.Counters().DownlinkRXPackets == rxBefore && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		must(expectNoPacket(oldENB, 30*time.Millisecond))
		rx := sourceDP.Counters()
		if rx.DownlinkRXPackets != rxBefore+1 || rx.BufferedPackets != 0 || rx.DownlinkReports != 0 || old.Counters().DDNRequests != 0 || pgu.Counters().EndMarkersSent != 1 {
			t.Fatal("idle old SGW did not consume the marker without buffering or paging")
		}
		t.Log("source with idle buffering received the sole old-path marker, zero queued packets, Sxa reports or S11 DDNs")
	} else if markers {
		count := len(wantOld)
		must(oldENB.SetReadDeadline(time.Now().Add(timeout)))
		for len(wantOld) > 0 {
			var buf [1500]byte
			n, peer, err := oldENB.ReadFromUDPAddrPort(buf[:])
			must(err)
			h, p, err := gtpu.Parse(buf[:n])
			must(err)
			if peer != ep(21, 2152) || n != 8 || buf[0] != 0x30 || h.MessageType != gtpu.MessageEndMarker || len(p) != 0 || !wantOld[h.TEID] {
				t.Fatalf("unexpected old S1-U datagram: type %d, TEID %d, source %v", h.MessageType, h.TEID, peer)
			}
			delete(wantOld, h.TEID)
		}
		if pgu.Counters().EndMarkersSent != uint64(count) || pgu.Counters().EndMarkerSendErrors != 0 {
			t.Fatal("unexpected PGW-U origination counters")
		}
		t.Logf("%d old eNB bearer End Markers, including the default; lost S5 confirmation=%t", count, lostReply)
	}
	if pgw.Counters().CreateRequests != uint64(pdns) || len(pgw.Sessions()) != pdns {
		t.Fatal("relocation created a new PGW session")
	}
	newC, err := findFTEID(transferReply.IEs, 0)
	must(err)
	granted := map[uint8]gtpv2.FTEID{}
	for _, group := range gtpv2.FindAllIEs(transferReply.IEs, gtpv2.IEBearerContext, 0) {
		children, err := group.Children()
		must(err)
		id, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		ebi, err := id.EBI()
		must(err)
		granted[ebi], err = findFTEID(children, 0)
		must(err)
	}
	newU := granted[5]
	mmeHandler.setSGWControlTEID(newC.TEID)
	again := doReq(target, transfer)
	againC, err := findFTEID(again.IEs, 0)
	must(err)
	if againC != newC || pgw.Counters().ModifyRequests != wantModifies {
		t.Fatal("retry repeated handoff or changed tunnel")
	}
	if !x2 {
		mbr, err = modifyRequest(nextLab, newC.TEID, 1001)
		must(err)
		doReq(target, mbr)
	}
	current := pgwSession("internet")
	if current.ID != initial.ID || current.UEIPv4 != initial.UEIPv4 || current.UEIPv6Prefix != initial.UEIPv6Prefix || current.PGWUser != initial.PGWUser || current.PGWControl != initial.PGWControl || current.EffectiveChargingID() != initial.EffectiveChargingID() || current.GxSessionID != initial.GxSessionID || current.PFCPUserSEID != initial.PFCPUserSEID || current.SGWControl.IP != ip(35) || current.SGWUser.IP != ip(32) || policy.opened.Load() != uint32(pdns) || policy.closed.Load() != 0 {
		t.Fatal("PGW address, charging, Gx, PFCP or transferred tunnels incorrect")
	}
	checkPackets("target", initial.UEIPv4, newENB, newU, 1001, false)
	if x2 {
		old, now := initial.DedicatedBearers[6], current.DedicatedBearers[6]
		if old.PGWUser != now.PGWUser || now.SGWUser.IP != ip(32) || old.EffectiveChargingID() != now.EffectiveChargingID() || old.Rules.QER != now.Rules.QER || now.QCI != 1 || len(target.Sessions()[0].Bearers) != 2 {
			t.Fatal("dedicated bearer ownership, rules or charging changed")
		}
		checkPackets("target-dedicated", initial.UEIPv4, newENB, granted[6], 1002, true)
	}
	var newIMS gtpv2.FTEID
	if x2 {
		second := makeTransfer(imsGrant, imsLab, newC.TEID, 5, 1003)
		response := doReq(target, second)
		c, err := findFTEID(response.IEs, 0)
		must(err)
		if c != newC {
			t.Fatal("second PDN did not share S11 context")
		}
		children, err := bearerChildren(response)
		must(err)
		newIMS, err = findFTEID(children, 0)
		must(err)
		now := pgwSession("ims")
		if now.ID != initialIMS.ID || now.UEIPv4 != initialIMS.UEIPv4 || now.UEIPv6Prefix != initialIMS.UEIPv6Prefix || now.PGWControl != initialIMS.PGWControl || now.PGWUser != initialIMS.PGWUser || now.EffectiveChargingID() != initialIMS.EffectiveChargingID() || now.GxSessionID != initialIMS.GxSessionID || now.SGWUser.IP != ip(32) {
			t.Fatal("second PDN anchor or tunnel changed")
		}
		wantModifies++
		if pgw.Counters().ModifyRequests != wantModifies {
			t.Fatal("additional PDN did not perform exactly one PGW transfer")
		}
		checkPackets("target-ims", now.UEIPv4, newENB, newIMS, 1003, false)
	}
	// Source receives SI=1/OI=0 after target path switch.
	sourceDelete := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: oldC.TEID}, IEs: []gtpv2.IE{{Type: gtpv2.IEIndication, Value: []byte{0, 2}}}}
	doReq(old, sourceDelete)
	if len(old.Sessions()) != 0 || len(oldRules.Snapshot()) != 0 || len(pgw.Sessions()) != pdns || len(targetRules.Snapshot()) != pdns || policy.closed.Load() != 0 {
		t.Fatal("source cleanup reached retained PGW or left source state")
	}
	checkPackets("source-released", initial.UEIPv4, newENB, newU, 1001, false)
	if x2 {
		checkPackets("source-released-ims", initialIMS.UEIPv4, newENB, newIMS, 1003, false)
		checkPackets("source-released-dedicated", initial.UEIPv4, newENB, granted[6], 1002, true)
	}
	if wire {
		must(expectNoPacket(oldENB, 20*time.Millisecond))
		if markers && x2 {
			if pgu.Counters().EndMarkersSent != 2 || pgu.Counters().EndMarkerSendErrors != 0 {
				t.Fatal("extra marker from S5 retry or unmarked IMS APN")
			}
			t.Log("mixed profile: old internet default and QCI1 eNB TEIDs each received one End Marker, IMS stayed unmarked, no further old packets")
		}
	}
	finalDelete := sourceDelete.Clone()
	finalDelete.Header.TEID = newC.TEID
	finalDelete.IEs = []gtpv2.IE{linked, {Type: gtpv2.IEIndication, Value: []byte{8}}}
	doReq(target, finalDelete)
	if x2 {
		if len(pgw.Sessions()) != 1 || pgwSession("ims").ID != initialIMS.ID {
			t.Fatal("deleting internet affected IMS")
		}
		imsLinked, _ := gtpv2.NewEBIIE(7, 0)
		finalDelete.Upsert(imsLinked)
		doReq(target, finalDelete)
	}
	if len(target.Sessions()) != 0 || len(targetRules.Snapshot()) != 0 || len(pgw.Sessions()) != 0 || len(pstore.Snapshot()) != 0 || policy.closed.Load() != uint32(pdns) {
		t.Fatal("final PDN deletion did not release all state once")
	}
	// The same legitimate transfer now names a PGW context released by its
	// current owner. The target must release its provisional Sxa state.
	expectCause(target, transfer, gtpv2.CauseContextNotFound)
	if len(target.Sessions()) != 0 || len(targetRules.Snapshot()) != 0 || pgw.Counters().CreateRequests != uint64(pdns) || policy.closed.Load() != uint32(pdns) {
		t.Fatal("absent anchor left target state or triggered a fresh PGW Create")
	}
	t.Logf("transfer passed with stable PGW PAA, charging ID and Gx session, two SGWs, %d original PDNs and Creates, %d transfer Modify before cleanup, source-only cleanup; tagged bidirectional IPv4 and IPv6 GTP-U/SGi=%t, immediate X2 path with dedicated QCI1=%t", pdns, wantModifies, wire, x2)
}
