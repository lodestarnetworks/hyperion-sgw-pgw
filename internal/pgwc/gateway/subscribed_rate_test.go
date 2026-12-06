package gateway

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestSubscribedRateS5SxbAndWarmReplay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	sgwIP := netip.MustParseAddr("127.217.8.1")
	pgwIP := netip.MustParseAddr("127.217.8.2")
	userIP := netip.MustParseAddr("127.217.8.3")
	graph := rules.NewStoreWithLimit(8)
	pfc := pfcptransport.DefaultConfig()
	server, err := pfcpserver.New(pfcpserver.Config{Listen: netip.AddrPortFrom(userIP, 0), Advertise: userIP, UserIP: userIP, AllowedCP: []netip.Addr{pgwIP}, EnterpriseID: 65000, Transport: pfc}, graph)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go server.Serve(ctx)
	client, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(pgwIP, 0), Advertise: pgwIP, Remote: server.LocalAddr(), EnterpriseID: 65000, Transport: pfc})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go client.Serve(ctx)
	if err := client.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	walPath := filepath.Join(dir, "pgwc.wal")
	caps := APNRate{256000, 512000}
	gtp := gtptransport.DefaultConfig()
	gtp.RetransmitTimeout = 100 * time.Millisecond
	cfg := Config{HSSSubscribedAPNAMBR: true, S5Listen: netip.AddrPortFrom(pgwIP, 2123), S5Advertise: pgwIP, PGWUUserIP: userIP, AllowedSGW: []netip.Addr{sgwIP}, APN: "lodestartest", APNAMBRUplinkBPS: caps.Uplink, APNAMBRDownlinkBPS: caps.Downlink, ProcedureTimeout: time.Second, SubscriberSalt: []byte("synthetic"), Transport: gtp}
	open := func() (*Gateway, func()) {
		t.Helper()
		w, live, err := session.OpenWAL(walPath, 8<<20, []byte("rate-wire"), 1)
		if err != nil {
			t.Fatal(err)
		}
		if err = w.Start(); err != nil {
			t.Fatal(err)
		}
		st := session.NewStoreWithPersister(8, w)
		if err = st.Restore(live); err != nil {
			t.Fatal(err)
		}
		prefix := netip.MustParsePrefix("10.217.8.0/24")
		pool, err := ipam.New(prefix, prefix.Addr().Next(), 8)
		if err != nil {
			t.Fatal(err)
		}
		g, err := New(cfg, st, pool, client)
		if err != nil {
			t.Fatal(err)
		}
		run, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); g.Serve(run) }()
		return g, func() {
			stop()
			<-done
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
	g, stop := open()
	defer func() { stop() }()
	var pgwTEID, replaySeq atomic.Uint32
	var restores, removals atomic.Uint32
	answer := func(seq uint32, cause uint8) gtpv2.Message {
		ebi, _ := gtpv2.NewEBIIE(5, 0)
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(cause, 0))
		return gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: 98, HasTEID: true, TEID: pgwTEID.Load(), SequenceNumber: seq}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(cause, 0), group}}
	}
	gtp.MatchModifyCommands = true
	gtp.ReplayModifyTrigger = func(_ context.Context, peer netip.AddrPort, r gtpv2.Message) (*gtpv2.Message, error) {
		if peer != cfg.S5Listen || r.Header.TEID != 0x2001 || replaySeq.Load() != r.Header.SequenceNumber {
			return nil, nil
		}
		restores.Add(1)
		m := answer(r.Header.SequenceNumber, 16)
		return &m, nil
	}
	peer, err := gtptransport.Listen(netip.AddrPortFrom(sgwIP, 2123), func(_ context.Context, p netip.AddrPort, r gtpv2.Message) (*gtpv2.Message, error) {
		if r.Header.MessageType != 99 || r.Header.TEID != 0x2001 || p != cfg.S5Listen {
			return nil, nil
		}
		id, ok := r.Find(gtpv2.IEEBI, 0)
		ebi, err := id.EBI()
		if !ok || err != nil || ebi != 5 {
			return nil, nil
		}
		removals.Add(1)
		return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: pgwTEID.Load(), MessageType: 100}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(16, 0), id}}, nil
	}, gtp)
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	go peer.Serve(ctx)
	create := makeCreateRequest(t, sgwIP)
	result, err := peer.Do(ctx, cfg.S5Listen, create)
	if err != nil || responseCause(t, result) != 16 {
		t.Fatal("create failed", err)
	}
	rows := g.Sessions()
	if len(rows) != 1 {
		t.Fatal("expected one PDN")
	}
	s := rows[0]
	pgwTEID.Store(s.PGWControl.TEID)
	if s.SGWCommandSender.TEID != s.SGWControl.TEID || SessionAPNRate(s) != caps {
		t.Fatal("fresh S5 did not record its offer and rates")
	}
	command := func(want APNRate) gtpv2.Message {
		req := commandFor(s, s.EBI)
		req.Header.MessageType = 64
		rate, _ := gtpv2.NewAMBRIE(0, want.Uplink, want.Downlink)
		req.IEs = append(req.IEs, rate)
		return req
	}
	// The same trusted SGW can still present an obsolete control endpoint.
	// A genuine QCI/ARP-bearing HSS update exceeds the aggregate-only profile.
	refused := func(req gtpv2.Message, cause uint8, teid uint32) {
		t.Helper()
		ack, err := peer.ExchangeModifyBearerCommand(ctx, cfg.S5Listen, req)
		if err != nil || ack.Header.MessageType != 65 || ack.Header.TEID != teid || responseCause(t, ack) != cause {
			t.Fatal("unexpected Modify Bearer failure", err, cause)
		}
		if current, _ := g.store.Find(s.ID); current.Revision != s.Revision || current.RateCommand != nil {
			t.Fatal("refused command mutated retained PDN")
		}
	}
	stale := command(caps)
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s.SGWControl.TEID+1, s.SGWControl.IP))
	stale.IEs[1] = sender
	refused(stale, 64, 0)
	qosChange := command(caps)
	ebi, _ := gtpv2.NewEBIIE(s.EBI, 0)
	qos, err := gtpv2.NewBearerQoSIE(0, 9, 5)
	if err != nil {
		t.Fatal(err)
	}
	qosChange.IEs[0], _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos)
	refused(qosChange, 68, s.SGWControl.TEID)
	trigger := func(request, expected APNRate) gtpv2.Message {
		t.Helper()
		r, err := peer.ExchangeModifyBearerCommand(ctx, cfg.S5Listen, command(request))
		if err != nil {
			t.Fatal(err)
		}
		if r.Header.MessageType != 97 || r.Header.SequenceNumber&0x800000 == 0 || r.Header.TEID != s.SGWControl.TEID {
			t.Fatal("missing correlated S5 update", r.Header.MessageType)
		}
		a, _ := r.Find(gtpv2.IEAMBR, 0)
		u, d, err := a.AMBR()
		gr, _ := r.Find(gtpv2.IEBearerContext, 0)
		children, _ := gr.Children()
		if err != nil || u != expected.Uplink || d != expected.Downlink || len(children) != 1 || children[0].Type != gtpv2.IEEBI {
			t.Fatal("wrong grant or non-default EBI")
		}
		return r
	}
	check := func(expected APNRate) {
		t.Helper()
		for ctx.Err() == nil {
			st, ok := g.store.Find(s.ID)
			enforced, exists := graph.FindByCPSEID(s.PFCPControlSEID)
			if ok && exists && st.RateCommand == nil && SessionAPNRate(st) == expected && enforced.APNAMBR.UplinkBPS == expected.Uplink && enforced.APNAMBR.DownlinkBPS == expected.Downlink {
				if st.SGWControl != s.SGWControl || st.UEIPv4 != s.UEIPv4 || st.PGWUser != s.PGWUser || st.UplinkMBR != s.UplinkMBR {
					t.Fatal("changed retained PDN or individual bearer")
				}
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("subscribed rate did not converge at PGW-C and PGW-U")
	}
	next := APNRate{128000, 256000}
	r := trigger(next, next)
	first := answer(r.Header.SequenceNumber, 16)
	if err := peer.ReplyUpdateTrigger(cfg.S5Listen, r, first); err != nil {
		t.Fatal(err)
	}
	check(next)
	// A fresh command exceeding just the static UL ceiling is clipped in that direction.
	want := APNRate{1000000, 64000}
	applied := APNRate{caps.Uplink, 64000}
	r = trigger(want, applied)
	stop()
	// Restore the PGW from its actual WAL between 97 and 98; keep the original peer,
	// UE address and PGW-U session. The synthetic SGW retains the exact accepted 98.
	replaySeq.Store(r.Header.SequenceNumber)
	g, stop = open()
	check(applied)
	if restores.Load() != 1 {
		t.Fatal("expected one recovered S5 transaction")
	}
	declined := trigger(next, next)
	no := answer(declined.Header.SequenceNumber, 88)
	if err := peer.ReplyUpdateTrigger(cfg.S5Listen, declined, no); err != nil {
		t.Fatal(err)
	}
	for ctx.Err() == nil {
		_, exists := graph.FindByCPSEID(s.PFCPControlSEID)
		if !exists && g.store.Count() == 0 && removals.Load() == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("linked default bearer release did not drain both roles")
}
