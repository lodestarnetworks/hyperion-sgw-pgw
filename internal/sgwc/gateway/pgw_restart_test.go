package gateway

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func serveRestartPeer(t *testing.T, addr netip.AddrPort, handler gtptransport.Handler) *gtptransport.Endpoint {
	t.Helper()
	config := gtptransport.DefaultConfig()
	config.RetransmitTimeout = 50 * time.Millisecond
	config.MaxRetransmits = 1
	peer, err := gtptransport.Listen(addr, handler, config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = peer.Serve(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	return peer
}

func exchangeRestartFeatures(t *testing.T, peer *gtptransport.Endpoint, g *Gateway, counter, features uint8) {
	t.Helper()
	ies := []gtpv2.IE{gtpv2.NewRecoveryIE(counter)}
	if features != 0 {
		ies = append(ies, gtpv2.IE{Type: gtpv2.IENodeFeatures, Value: []byte{features}})
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	msg, err := peer.Do(ctx, g.s11.LocalAddr(), gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoRequest}, IEs: ies})
	if err != nil {
		t.Fatal(err)
	}
	got, ok := msg.Find(gtpv2.IENodeFeatures, 0)
	if !ok || len(got.Value) != 1 || got.Value[0] != gtpv2.NodeFeaturePRN|gtpv2.NodeFeatureMABR {
		t.Fatalf("returned node features %v", got.Value)
	}
}
func validRestartWire(m gtpv2.Message, pgw, sgw netip.Addr) error {
	if m.Header.MessageType != gtpv2.MessagePGWRestartNotification || !m.Header.HasTEID || m.Header.TEID != 0 || len(m.IEs) != 2 {
		return errors.New("unexpected restart header or IE count")
	}
	for i, ip := range []netip.Addr{pgw, sgw} {
		ie, ok := m.Find(gtpv2.IEIPAddress, uint8(i))
		if !ok || !slices.Equal(ie.Value, ip.AsSlice()) {
			return fmt.Errorf("wrong IP Address IE instance %d", i)
		}
	}
	return nil
}
func TestPGWRestartNegotiatedMixedMMEsAndPGWs(t *testing.T) {
	pgw := netip.MustParseAddr("127.86.0.2")
	sgw := netip.MustParseAddr("127.86.0.1")
	legacy := netip.MustParseAddrPort("127.86.0.10:2123")
	h := configuredDeleteHarness(t, 16, func(c *Config) {
		c.S11Listen = netip.MustParseAddrPort("127.86.0.1:2123")
		c.ModifyAccessBearers, c.PGWRestartNotification, c.OrderedPeerRecovery = true, true, true
		c.CommitRestartIntent = func(recoverystate.Notification) error { return nil }
		c.AllowedMME = append(c.AllowedMME, legacy.Addr())
	}, "internet", "ims", "legacy", "other-pgw")
	for _, s := range h.store.Snapshot() {
		switch s.APN {
		case "legacy":
			s.MMEControl.IP = legacy.Addr()
			s.MMEControl.TEID = 0x1900
			s.S11Control.TEID = 0x1901
			s.SubscriberKey = "test-legacy"
		case "other-pgw":
			s.PGWControl.IP = netip.MustParseAddr("127.86.0.99")
		default:
			continue
		}
		if err := h.store.Delete(s.ID, s.Revision); err != nil {
			t.Fatal(err)
		}
		s.ID = 0
		s.Revision = 0
		if _, err := h.store.Create(s); err != nil {
			t.Fatal(err)
		}
	}
	var bulk, individual atomic.Int32
	mme := serveRestartPeer(t, h.mme, func(_ context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
		if err := validRestartWire(req, pgw, sgw); err != nil {
			return nil, err
		}
		bulk.Add(1)
		return successResponse(gtpv2.MessagePGWRestartNotificationAck, 0, 0), nil
	})
	old := serveRestartPeer(t, legacy, func(_ context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
		c, _ := messageCause(req)
		ebi, _ := req.Find(gtpv2.IEEBI, 0)
		id, _ := ebi.EBI()
		if req.Header.MessageType != gtpv2.MessageDeleteBearerRequest || req.Header.TEID != 0x1900 || c != 8 || id != 7 {
			return nil, errors.New("legacy cause8 wrong owner or bearer")
		}
		individual.Add(1)
		return successResponse(gtpv2.MessageDeleteBearerResponse, 0x1901, 0), nil
	})
	exchangeRestartFeatures(t, mme, h.gateway, 7, gtpv2.NodeFeaturePRN)
	exchangeRestartFeatures(t, old, h.gateway, 8, gtpv2.NodeFeatureMABR)
	for _, counter := range []uint8{4, 5, 5, 4} {
		if err := h.gateway.observeRecovery(context.Background(), 1, netip.AddrPortFrom(pgw, 2123), recoveryRequest(counter)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "legacy per-PDN recovery", func() bool { return h.gateway.Counters().RestartNotifications == 3 })
	if bulk.Load() != 1 || individual.Load() != 1 || h.store.Count() != 1 || h.store.Snapshot()[0].APN != "other-pgw" || h.up.deletes != 3 {
		t.Fatalf("bulk=%d individual=%d survivors=%d UP deletes=%d", bulk.Load(), individual.Load(), h.store.Count(), h.up.deletes)
	}
	t.Log("RESTART_WIRE mixed peers: two PDNs -> one 179/180; third PDN -> one linked 99/100 cause8; fourth PDN at a separate PGW remained active")
}

func TestPGWRestartUnconfirmedDurableReplay(t *testing.T) {
	pgw := netip.MustParseAddr("127.86.0.2")
	peer := netip.AddrPortFrom(pgw, 2123)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	q := filepath.Join(dir, "notification.wal")
	open := func() *recoverystate.Notifications {
		store, err := recoverystate.OpenNotifications(q, 1<<20, []byte("lab"))
		if err != nil {
			t.Fatal(err)
		}
		if err := store.Start(); err != nil {
			t.Fatal(err)
		}
		return store
	}
	ledger := open()
	initial := map[string]uint8{(peerKey{1, pgw}).String(): 4}
	configure := func(c *Config) {
		c.S11Listen = netip.MustParseAddrPort("127.86.0.1:2123")
		c.ModifyAccessBearers, c.PGWRestartNotification, c.OrderedPeerRecovery = true, true, true
		c.RestartIntents, c.CommitRestartIntent = ledger.Snapshot(), ledger.Commit
		c.PeerRecovery = maps.Clone(initial)
	}
	h := configuredDeleteHarness(t, 16, configure, "internet", "ims")
	var reachable, replacementAtMME atomic.Bool
	var mu sync.Mutex
	sequences := map[uint32]bool{}
	mme := serveRestartPeer(t, h.mme, func(_ context.Context, _ netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
		if err := validRestartWire(m, pgw, netip.MustParseAddr("127.86.0.1")); err != nil {
			return nil, err
		}
		mu.Lock()
		sequences[m.Header.SequenceNumber] = true
		mu.Unlock()
		replacementAtMME.Store(false)
		if !reachable.Load() {
			return nil, nil
		}
		return successResponse(gtpv2.MessagePGWRestartNotificationAck, 0, 0), nil
	})
	exchangeRestartFeatures(t, mme, h.gateway, 7, gtpv2.NodeFeaturePRN)
	ctx := context.Background()
	if err := h.gateway.observeRecovery(ctx, 1, peer, recoveryRequest(5)); err == nil {
		t.Fatal("lost acknowledgement finalized epoch")
	}
	if h.store.Count() != 0 || h.up.deletes != 2 || len(ledger.Snapshot()) != 1 || len(ledger.Snapshot()[0].MMEs) != 1 || h.gateway.Counters().PeerRestarts != 0 {
		t.Fatal("failed acknowledgement lost durable recipients or preserved stale SGW resources")
	}
	if a, ok := h.gateway.enterPGW(pgw); ok {
		a.leave()
		t.Fatal("affected PGW admitted before acknowledgement")
	}
	if a, ok := h.gateway.enterPGW(netip.MustParseAddr("127.86.0.99")); !ok {
		t.Fatal("separate PGW blocked")
	} else {
		a.leave()
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	originalBytes, err := os.ReadFile(q)
	if err != nil {
		t.Fatal(err)
	}
	if err := recoverystate.CheckNotificationRollback(q, 1<<20, []byte("lab")); err == nil {
		t.Fatal("pending receiver journal passed rollback check")
	}
	afterRead, err := os.ReadFile(q)
	if err != nil || !slices.Equal(originalBytes, afterRead) {
		t.Fatal("strict pending rollback check changed WAL")
	}
	_ = h.gateway.Close()
	ledger = open()
	defer ledger.Close()
	initial[(peerKey{0, h.mme.Addr()}).String()] = 7
	fresh := configuredDeleteHarness(t, 16, configure)
	if !slices.Contains(fresh.gateway.s11EchoPeers(), h.mme) {
		t.Fatal("warm restart lost peer for re-negotiation after local purge")
	}
	if err := fresh.gateway.observeRecovery(ctx, 1, peer, recoveryRequest(5)); err == nil {
		t.Fatal("warm start sent PRN before re-negotiation")
	}
	if a, ok := fresh.gateway.enterPGW(pgw); ok {
		a.leave()
		t.Fatal("cold admission reopened without remote confirmation")
	}
	reachable.Store(true)
	exchangeRestartFeatures(t, mme, fresh.gateway, 7, gtpv2.NodeFeaturePRN)
	if err := fresh.gateway.observeRecovery(ctx, 1, peer, recoveryRequest(5)); err != nil {
		t.Fatal(err)
	}
	if err := fresh.gateway.observeRecovery(ctx, 1, peer, recoveryRequest(5)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	attempts := len(sequences)
	var originalSequence uint32
	for seq := range sequences {
		originalSequence = seq
	}
	mu.Unlock()
	if len(ledger.Snapshot()) != 0 || fresh.gateway.Counters().RestartNotifications != 2 || attempts != 1 {
		t.Fatal("acknowledged replay retained debt or wrong notified PDN count")
	}
	if a, ok := fresh.gateway.enterPGW(pgw); !ok {
		t.Fatal("confirmed epoch kept admissions blocked")
	} else {
		a.leave()
	}
	// Deliver the original 179 again after an unrelated replacement PDN is
	// admitted. The receiver's still-live duplicate cache must replay the
	// previous 180 without invoking a second node cleanup.
	reply, err := mme.Do(ctx, fresh.gateway.s11.LocalAddr(), recoveryCreateRequest(mme.LocalAddr().Addr()))
	if err != nil {
		t.Fatal(err)
	}
	if cause, err := messageCause(reply); err != nil || cause != 16 || fresh.store.Count() != 1 {
		t.Fatal("replacement PDN failed after restart confirmation")
	}
	replacementAtMME.Store(true)
	before := mme.Counters().CacheHits
	if _, err := fresh.gateway.s11.ReserveSequence(h.mme, originalSequence); err != nil {
		t.Fatal(err)
	}
	if err := fresh.gateway.notifyMMEPGWRestart(ctx, h.mme.Addr(), pgw, originalSequence); err != nil {
		t.Fatal(err)
	}
	fresh.gateway.s11.ReleaseSequence(h.mme, originalSequence)
	if mme.Counters().CacheHits != before+1 || !replacementAtMME.Load() || fresh.store.Count() != 1 {
		t.Fatal("late original notification executed again inside the receiver cache lifetime")
	}
	if err := ledger.Close(); err != nil {
		t.Fatal(err)
	}
	if err := recoverystate.CheckNotificationRollback(q, 1<<20, []byte("lab")); err != nil {
		t.Fatalf("confirmed stopped journal failed rollback check: %v", err)
	}
	t.Log("RESTART_REPLAY two local PDNs removed during MME outage; pending recipient survived real journal reopen with zero local sessions; unchanged MME acknowledged the same sequence then accepted a real replacement CSR; original late 179 hit duplicate cache and kept new PDN; stopped rollback check passed")
}

func TestPGWRestartInCreateResponseWaitsForMMEAck(t *testing.T) {
	pgw := netip.MustParseAddr("127.86.0.2")
	h := configuredDeleteHarness(t, 16, func(c *Config) {
		c.S11Listen = netip.MustParseAddrPort("127.86.0.1:2123")
		c.ModifyAccessBearers, c.PGWRestartNotification, c.OrderedPeerRecovery = true, true, true
		c.CommitRestartIntent = func(recoverystate.Notification) error { return nil }
		c.PeerRecovery = map[string]uint8{(peerKey{1, pgw}).String(): 5}
	}, "internet", "ims")
	h.pgw.mu.Lock()
	h.pgw.recovery = 6
	h.pgw.mu.Unlock()
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	mme := serveRestartPeer(t, h.mme, func(ctx context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
		if err := validRestartWire(req, pgw, h.gateway.config.S11Advertise); err != nil {
			return nil, err
		}
		once.Do(func() { close(started) })
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return successResponse(gtpv2.MessagePGWRestartNotificationAck, 0, 0), nil
	})
	exchangeRestartFeatures(t, mme, h.gateway, 7, gtpv2.NodeFeaturePRN)
	res := make(chan *gtpv2.Message, 1)
	request := recoveryCreateRequest(h.mme.Addr())
	go func() { res <- h.gateway.createSession(context.Background(), h.mme, request) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("restart was never reported")
	}
	if h.store.Count() != 0 {
		t.Fatal("old local PDN survived through acknowledgement wait")
	}
	select {
	case <-res:
		t.Fatal("new CSR was released before restart acknowledgement")
	default:
	}
	close(release)
	select {
	case reply := <-res:
		if cause, err := messageCause(*reply); err != nil || cause != 16 {
			t.Fatalf("new post-restart admission failed: cause %d error %v", cause, err)
		}
	case <-time.After(time.Second):
		t.Fatal("new Create Session blocked behind its own restart")
	}
	if err := h.gateway.observeRecovery(context.Background(), 1, netip.AddrPortFrom(pgw, 2123), recoveryRequest(6)); err != nil {
		t.Fatal(err)
	}
	if h.store.Count() != 1 || h.gateway.Counters().RestartNotifications != 2 {
		t.Fatal("repeat epoch removed the replacement PDN")
	}
	t.Log("RESTART_CSR old two PDNs cleared; new CSR waited for 180, then returned cause 16 and survived same-counter Echo")
}

func TestPGWRestartFeatureWithdrawalAndPeerIncarnation(t *testing.T) {
	pgw := netip.MustParseAddr("127.86.0.2")
	mmeAddr := netip.MustParseAddr("127.86.0.9")
	n := recoverystate.Notification{PGW: pgw, Counter: 5, Active: true, MMEs: map[netip.Addr]recoverystate.Recipient{mmeAddr: {Recovery: 9, PDNs: 2, Sequence: 14}}}
	h := configuredDeleteHarness(t, 16, func(c *Config) {
		c.S11Listen = netip.MustParseAddrPort("127.86.0.1:2123")
		c.ModifyAccessBearers, c.PGWRestartNotification, c.OrderedPeerRecovery = true, true, true
		c.CommitRestartIntent = func(recoverystate.Notification) error { return nil }
		c.RestartIntents = []recoverystate.Notification{n}
		c.PeerRecovery = map[string]uint8{(peerKey{1, pgw}).String(): 4, (peerKey{0, mmeAddr}).String(): 9}
	})
	var received atomic.Int32
	mme := serveRestartPeer(t, h.mme, func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error) {
		received.Add(1)
		return successResponse(gtpv2.MessagePGWRestartNotificationAck, 0, 0), nil
	})
	exchangeRestartFeatures(t, mme, h.gateway, 9, 0)
	if err := h.gateway.observeRecovery(context.Background(), 1, netip.AddrPortFrom(pgw, 2123), recoveryRequest(5)); err == nil {
		t.Fatal("capability withdrawal completed uncertain old operation")
	}
	exchangeRestartFeatures(t, mme, h.gateway, 10, gtpv2.NodeFeaturePRN)
	if err := h.gateway.observeRecovery(context.Background(), 1, netip.AddrPortFrom(pgw, 2123), recoveryRequest(5)); err != nil {
		t.Fatal(err)
	}
	if received.Load() != 0 || h.gateway.admission.blocked(pgw) {
		t.Fatal("old restart sent to replacement MME or fence never released")
	}
	t.Log("RESTART_OWNER withdrawn capability retained debt; separately observed new MME recovery retired old obligation without a bulk notification to its new incarnation")
}
