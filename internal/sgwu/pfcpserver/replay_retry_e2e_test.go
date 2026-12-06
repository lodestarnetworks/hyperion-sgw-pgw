package pfcpserver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/replay"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/gateway"
	sgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// These tests run the SGW-C heartbeat loop (replay.Loop with the SGW-C
// gateway and PFCP client) against a real SGW-U over loopback. A proxy between
// them can drop all traffic, and can reject chosen Session Establishments
// once, as a briefly overloaded or restarting SGW-U would.

var (
	replayLoopback = netip.MustParseAddr("127.0.0.1")
	replayAccessIP = netip.MustParseAddr("127.10.0.1")
	replayCoreIP   = netip.MustParseAddr("127.20.0.1")
)

// TestSGWURestartReplayRetriesRejectedSessionsBeforeAssociationUpdate is the
// reported gap: after an SGW-U restart some replays fail, the next heartbeat
// succeeds, and those sessions used to stay missing. Now the round stays
// pending, only the failed sessions are replayed again, and the Association
// Update follows the last replay.
func TestSGWURestartReplayRetriesRejectedSessionsBeforeAssociationUpdate(t *testing.T) {
	lab := newReplayLab(t, 6)
	lab.restartSGWU(t)
	rejected := []uint64{lab.sessions[1].PFCPControlSEID, lab.sessions[4].PFCPControlSEID}
	lab.proxy.rejectOnce(pfcp.CauseSystemFailure, rejected...)

	lab.tick() // heartbeat sees the new Recovery Time Stamp; replay
	lab.expectReports(t, replay.HeartbeatFailed, replay.Reassociated, replay.ReplayIncomplete)
	if !lab.reports[0].Restart || lab.reports[2].RetryIn != time.Second {
		t.Fatalf("reports = %+v", lab.reports)
	}
	if got := len(lab.store.Snapshot()); got != 4 {
		t.Fatalf("restarted SGW-U holds %d sessions after the first pass, want 4", got)
	}
	if updates := lab.proxy.forwardedCount(pfcp.MessageAssociationUpdateRequest); updates != 0 {
		t.Fatalf("Association Update sent with %d sessions missing", len(rejected))
	}

	lab.tick() // the heartbeat succeeds; the round must stay pending
	if !lab.loop.Pending() || len(lab.reports) != 3 {
		t.Fatalf("heartbeat changed the round: pending=%v reports=%d", lab.loop.Pending(), len(lab.reports))
	}

	lab.advanceLoop(time.Second)
	lab.tick() // the retry replays only the two rejected sessions
	lab.expectReports(t, replay.HeartbeatFailed, replay.Reassociated, replay.ReplayIncomplete, replay.Reconciled)
	if last := lab.reports[3]; last.Replayed != 6 || last.Present != 0 || !last.Restart {
		t.Fatalf("final report = %+v", last)
	}
	lab.expectSessionsInstalled(t)
	// Four replays accepted in the first pass, then only the two rejected ones.
	if establishments := lab.proxy.forwardedCount(pfcp.MessageSessionEstablishmentRequest); establishments != 6 {
		t.Fatalf("restarted SGW-U received %d establishments, want 6", establishments)
	}
	if updates := lab.proxy.forwardedCount(pfcp.MessageAssociationUpdateRequest); updates != 1 {
		t.Fatalf("Association Updates after the restart = %d, want 1", updates)
	}
	if last := lab.proxy.lastForwarded(); last != pfcp.MessageAssociationUpdateRequest {
		t.Fatalf("last request = %d, want the Association Update after every replay", last)
	}
}

// TestGraceReconnectKeepsUnreplayedSessionsUntilReplayed covers the outage the
// SGW-U noticed: it entered grace and reconciles on reconnect. The Association
// Update would delete every session not replayed, so it waits for the retry.
func TestGraceReconnectKeepsUnreplayedSessionsUntilReplayed(t *testing.T) {
	lab := newReplayLab(t, 4)
	before := lab.store.Snapshot()
	lab.outage(t)
	lab.sgwuClock.advance(16 * time.Second)
	lab.server.sweepAssociations()
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateGrace {
		t.Fatalf("SGW-U state = %s, want grace", state)
	}

	lab.proxy.setBlackhole(false)
	lab.proxy.rejectOnce(pfcp.CauseSystemFailure, lab.sessions[2].PFCPControlSEID)
	lab.tick()
	lab.expectReports(t, replay.HeartbeatFailed, replay.AssociateFailed, replay.Reassociated, replay.ReplayIncomplete)
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateReconciling {
		t.Fatalf("SGW-U state = %s, want reconciling", state)
	}
	if got := len(lab.store.Snapshot()); got != 4 {
		t.Fatalf("SGW-U holds %d sessions while reconciling, want 4", got)
	}

	lab.tick()
	lab.advanceLoop(time.Second)
	lab.tick()
	lab.expectReports(t, replay.HeartbeatFailed, replay.AssociateFailed, replay.Reassociated, replay.ReplayIncomplete, replay.Reconciled)
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateAssociated {
		t.Fatalf("SGW-U state = %s, want associated", state)
	}
	counters := lab.server.Counters()
	if counters.Reconciliations != 1 || counters.StaleSessionsPurged != 0 || counters.GraceExpirations != 0 {
		t.Fatalf("SGW-U counters = %+v", counters)
	}
	lab.expectSessionsInstalled(t)
	for _, previous := range before {
		current, ok := lab.store.FindByCPSEID(previous.CPSEID)
		if !ok || current.UPSEID != previous.UPSEID {
			t.Fatalf("session %d not reconciled in place: %+v", previous.CPSEID, current)
		}
	}
}

// TestShortOutageFindsSessionsPresent covers an outage that failed an SGW-C
// heartbeat but was too short for the SGW-U to notice (on the pilot, 2 s to
// 15 s). The SGW-U stayed associated and rejects every replay as a duplicate.
// The probe finds each session still there, so the round completes at once
// instead of retrying forever.
func TestShortOutageFindsSessionsPresent(t *testing.T) {
	lab := newReplayLab(t, 3)
	before := lab.store.Snapshot()
	lab.outage(t)
	lab.proxy.setBlackhole(false)
	lab.tick()
	lab.expectReports(t, replay.HeartbeatFailed, replay.AssociateFailed, replay.Reassociated, replay.Reconciled)
	if last := lab.reports[3]; last.Present != 3 || last.Replayed != 0 || last.Restart {
		t.Fatalf("final report = %+v", last)
	}
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateAssociated {
		t.Fatalf("SGW-U state = %s", state)
	}
	if probes := lab.proxy.forwardedCount(pfcp.MessageSessionModificationRequest); probes != 3 {
		t.Fatalf("probes = %d, want 3", probes)
	}
	lab.expectSessionsInstalled(t)
	if after := lab.store.Snapshot(); len(after) != len(before) {
		t.Fatalf("SGW-U sessions %d -> %d", len(before), len(after))
	}
}

// TestReplayAfterGraceExpiryRestoresPurgedSessions covers an outage longer
// than the SGW-U grace window: it deleted every session. Its reconciliation
// then rejects each replay with "No established PFCP Association". Nothing is
// left to delete, so the Association Update goes first and the sessions are
// established again after it. Before this change the SGW-C stopped there and
// the SGW-U fell back to unavailable when its new grace window ran out.
func TestReplayAfterGraceExpiryRestoresPurgedSessions(t *testing.T) {
	lab := newReplayLab(t, 3)
	lab.outage(t)
	lab.sgwuClock.advance(16 * time.Second)
	lab.server.sweepAssociations()
	lab.sgwuClock.advance(121 * time.Second)
	lab.server.sweepAssociations()
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateUnavailable || len(lab.store.Snapshot()) != 0 {
		t.Fatalf("SGW-U state = %s sessions = %d", state, len(lab.store.Snapshot()))
	}

	lab.proxy.setBlackhole(false)
	lab.tick()
	lab.expectReports(t, replay.HeartbeatFailed, replay.AssociateFailed, replay.Reassociated, replay.Reconciled)
	if last := lab.reports[3]; last.Replayed != 3 {
		t.Fatalf("final report = %+v", last)
	}
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateAssociated {
		t.Fatalf("SGW-U state = %s", state)
	}
	lab.expectSessionsInstalled(t)
}

// TestSGWUProbeConfirmsHeldSessionWithoutChangingIt checks the probe the
// SGW-C sends after a duplicate rejection: an empty Session Modification.
func TestSGWUProbeConfirmsHeldSessionWithoutChangingIt(t *testing.T) {
	lab := newReplayLab(t, 1)
	held := lab.sessions[0]
	before, ok := lab.store.FindByCPSEID(held.PFCPControlSEID)
	if !ok {
		t.Fatal("session not installed")
	}
	operation, stop := context.WithTimeout(lab.ctx, 2*time.Second)
	defer stop()
	if err := lab.client.Probe(operation, sgwclient.Session{CPSEID: held.PFCPControlSEID, UPSEID: held.PFCPUserSEID}); err != nil {
		t.Fatalf("probe of a held session = %v", err)
	}
	after, _ := lab.store.FindByCPSEID(held.PFCPControlSEID)
	after.Revision = before.Revision
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("probe changed rules:\n before %#v\n after  %#v", before, after)
	}
	err := lab.client.Probe(operation, sgwclient.Session{CPSEID: held.PFCPControlSEID, UPSEID: held.PFCPUserSEID + 1})
	if cause, ok := replay.Cause(err); !ok || cause != pfcp.CauseSessionNotFound {
		t.Fatalf("probe of an unknown UP-SEID = %v", err)
	}
	// A duplicate replay is rejected with No resources available.
	_, err = lab.client.Establish(operation, graceTestPlan(9000))
	if err != nil {
		t.Fatal(err)
	}
	_, err = lab.client.Establish(operation, graceTestPlan(9000))
	if cause, ok := replay.Cause(err); !ok || cause != pfcp.CauseNoResources {
		t.Fatalf("duplicate establishment = %v", err)
	}
}

type replayLab struct {
	allowedCoreDestinations []netip.Addr

	ctx       context.Context
	server    *Server
	store     *rules.Store
	sgwuClock *manualClock
	proxy     *faultProxy
	client    *sgwclient.Client
	control   *gateway.Gateway
	sessions  []session.Session
	loop      *replay.Loop
	loopNow   time.Time
	reports   []replay.Report
	started   time.Time
	serveDone chan struct{}
}

func newReplayLab(t *testing.T, sessions int, allowedCoreDestinations ...netip.Addr) *replayLab {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	lab := &replayLab{
		allowedCoreDestinations: allowedCoreDestinations,

		ctx: ctx, sgwuClock: &manualClock{now: time.Unix(1_900_000_000, 0)},
		loopNow: time.Unix(1_900_000_000, 0), started: time.Now().UTC().Truncate(time.Second),
	}
	transport := replayTransport()
	lab.startSGWU(t, netip.AddrPortFrom(replayLoopback, 0), lab.started)
	proxy, err := newFaultProxy(lab.server.LocalAddr())
	if err != nil {
		t.Fatal(err)
	}
	lab.proxy = proxy
	client, err := sgwclient.New(sgwclient.Config{
		Listen: netip.AddrPortFrom(replayLoopback, 0), Advertise: replayLoopback,
		Remote: proxy.addr(), StartedAt: lab.started, Transport: transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	lab.client = client
	go func() { _ = client.Serve(ctx) }()

	store := session.NewStore()
	for index := 0; index < sessions; index++ {
		lab.sessions = append(lab.sessions, replayLabSession(t, store, index))
	}
	control, err := gateway.New(gateway.Config{
		S11Listen: netip.AddrPortFrom(replayLoopback, 0), S11Advertise: replayLoopback,
		S5Listen: netip.AddrPortFrom(replayLoopback, 0), S5Advertise: replayLoopback,
		PGWControl:   netip.AddrPortFrom(replayLoopback, 2123),
		SGWUAccessIP: replayAccessIP, SGWUCoreIP: replayCoreIP, AllowedMME: []netip.Addr{replayLoopback},
		ProcedureTimeout: time.Second, ReconcileWorkers: 4, Transport: gtptransport.DefaultConfig(),
	}, store, client)
	if err != nil {
		t.Fatal(err)
	}
	lab.control = control
	t.Cleanup(func() {
		cancel()
		_ = control.Close()
		_ = client.Close()
		_ = lab.server.Close()
		_ = proxy.close()
		<-lab.serveDone
	})

	// SGW-C start-up: associate, replay, complete.
	operation, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatal(err)
	}
	if replayed, err := control.ReconcileAll(operation); err != nil || replayed != sessions {
		t.Fatalf("initial replay = %d, %v", replayed, err)
	}
	if err := client.CompleteReconciliation(operation); err != nil {
		t.Fatal(err)
	}
	for index, current := range lab.sessions {
		lab.sessions[index], _ = store.Find(current.ID)
	}
	lab.expectSessionsInstalled(t)
	proxy.resetLog()

	loop, err := replay.NewLoop(replay.Config{
		Peer: client, Sessions: control, Name: "SGW-U",
		Interval: time.Second, Timeout: time.Second,
		PeerRestarted: func(err error) bool { return errors.Is(err, sgwclient.ErrPeerRestarted) },
		OnReport:      func(report replay.Report) { lab.reports = append(lab.reports, report) },
		Now:           func() time.Time { return lab.loopNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	lab.loop = loop
	return lab
}

func replayTransport() pfcptransport.Config {
	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	return transport
}

// startSGWU starts an SGW-U whose association grace machine runs on the lab's
// manual clock (production timeouts: 15 s, then 120 s of grace).
func (lab *replayLab) startSGWU(t *testing.T, listen netip.AddrPort, started time.Time) {
	t.Helper()
	store := rules.NewStoreWithLimit(64)
	server, err := New(Config{
		Listen: listen, Advertise: replayLoopback, AccessUserIP: replayAccessIP, CoreUserIP: replayCoreIP,
		AllowedCP: []netip.Addr{replayLoopback}, AllowedCoreDestinations: lab.allowedCoreDestinations,
		StartedAt: started, Transport: replayTransport(),
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	associations, err := pfcpassociation.New(pfcpassociation.Config{
		Timeout: 15 * time.Second, GraceWindow: 120 * time.Second, Now: lab.sgwuClock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	server.associations = associations
	lab.server, lab.store = server, store
	done := make(chan struct{})
	lab.serveDone = done
	go func() {
		defer close(done)
		_ = server.Serve(lab.ctx)
	}()
}

// restartSGWU replaces the SGW-U with a new process on the same address: an
// empty rule store and a later Recovery Time Stamp.
func (lab *replayLab) restartSGWU(t *testing.T) {
	t.Helper()
	listen := lab.server.LocalAddr()
	if err := lab.server.Close(); err != nil {
		t.Fatal(err)
	}
	<-lab.serveDone
	lab.startSGWU(t, listen, lab.started.Add(10*time.Second))
}

// outage drops all traffic, so one tick fails its heartbeat and its
// Association Setup.
func (lab *replayLab) outage(t *testing.T) {
	t.Helper()
	lab.proxy.setBlackhole(true)
	lab.tick()
	lab.expectReports(t, replay.HeartbeatFailed, replay.AssociateFailed)
}

func (lab *replayLab) tick()                        { lab.loop.Tick(lab.ctx) }
func (lab *replayLab) advanceLoop(by time.Duration) { lab.loopNow = lab.loopNow.Add(by) }

func (lab *replayLab) expectReports(t *testing.T, kinds ...replay.Kind) {
	t.Helper()
	got := make([]replay.Kind, 0, len(lab.reports))
	for _, report := range lab.reports {
		got = append(got, report.Kind)
	}
	if fmt.Sprint(got) != fmt.Sprint(kinds) {
		t.Fatalf("reports = %v, want %v (%+v)", got, kinds, lab.reports)
	}
}

// expectSessionsInstalled checks that the SGW-U holds every SGW-C session
// under the UP-SEID the SGW-C recorded, and nothing else.
func (lab *replayLab) expectSessionsInstalled(t *testing.T) {
	t.Helper()
	sessions := lab.control.Sessions()
	if got := len(lab.store.Snapshot()); got != len(sessions) {
		t.Fatalf("SGW-U holds %d sessions, SGW-C %d", got, len(sessions))
	}
	for _, current := range sessions {
		installed, ok := lab.store.FindByCPSEID(current.PFCPControlSEID)
		if !ok || installed.UPSEID != current.PFCPUserSEID {
			t.Fatalf("CP-SEID %d: SGW-U has %+v (found %v), SGW-C recorded UP-SEID %d", current.PFCPControlSEID, installed.UPSEID, ok, current.PFCPUserSEID)
		}
		bearer := current.Bearers[5]
		if _, _, ok := lab.store.Lookup(rules.SourceAccess, bearer.SGWUAccess.TEID); !ok {
			t.Fatalf("CP-SEID %d uplink tunnel %d not forwarding", current.PFCPControlSEID, bearer.SGWUAccess.TEID)
		}
	}
	if status := lab.control.ReconciliationStatus(); status.Pending != 0 {
		t.Fatalf("reconciliation status = %+v", status)
	}
}

func replayLabSession(t *testing.T, store *session.Store, index int) session.Session {
	t.Helper()
	base := uint32(100 * (index + 1))
	current, err := store.Create(session.Session{
		SubscriberKey: fmt.Sprintf("replay-e2e-%d", index), APN: "internet", State: session.StateActive,
		MMEControl:      session.FTEID{TEID: base + 1, IP: replayLoopback},
		S11Control:      session.FTEID{TEID: base + 2, IP: replayLoopback},
		S5Control:       session.FTEID{TEID: base + 3, IP: replayLoopback},
		PGWControl:      session.FTEID{TEID: base + 4, IP: replayLoopback},
		PFCPControlSEID: uint64(base) + 5, PFCPUserSEID: uint64(base) + 6,
		Bearers: map[uint8]session.Bearer{5: {
			EBI: 5, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
			UplinkMBR: 10_000_000, DownlinkMBR: 20_000_000,
			ENBUser:    session.FTEID{TEID: base + 7, IP: netip.MustParseAddr("127.10.0.2")},
			SGWUAccess: session.FTEID{TEID: base + 8, IP: replayAccessIP},
			SGWUCore:   session.FTEID{TEID: base + 9, IP: replayCoreIP},
			PGWUser:    session.FTEID{TEID: base + 10, IP: netip.MustParseAddr("127.20.0.2")},
			Rules:      session.RuleIDs{UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return current
}

type manualClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *manualClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *manualClock) advance(by time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(by)
	c.mu.Unlock()
}

// faultProxy relays PFCP between one SGW-C and one SGW-U. The SGW-U sees the
// proxy's upstream socket, on the SGW-C's address, as its peer.
type faultProxy struct {
	down, up *net.UDPConn
	server   netip.AddrPort
	wg       sync.WaitGroup

	mu        sync.Mutex
	client    netip.AddrPort
	blackhole bool
	// reject maps a CP-SEID to the cause of its one pending rejection;
	// rejected maps the sequence numbers already rejected, so a
	// retransmission gets the same answer and never reaches the SGW-U.
	reject    map[uint64]uint8
	rejected  map[uint32][]byte
	forwarded []uint8
}

func newFaultProxy(server netip.AddrPort) (*faultProxy, error) {
	down, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(replayLoopback, 0)))
	if err != nil {
		return nil, err
	}
	up, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(replayLoopback, 0)))
	if err != nil {
		_ = down.Close()
		return nil, err
	}
	proxy := &faultProxy{down: down, up: up, server: server, reject: map[uint64]uint8{}, rejected: map[uint32][]byte{}}
	proxy.wg.Add(2)
	go proxy.fromClient()
	go proxy.fromServer()
	return proxy, nil
}

func (p *faultProxy) addr() netip.AddrPort {
	return p.down.LocalAddr().(*net.UDPAddr).AddrPort()
}

func (p *faultProxy) close() error {
	err := errors.Join(p.down.Close(), p.up.Close())
	p.wg.Wait()
	return err
}

func (p *faultProxy) setBlackhole(on bool) {
	p.mu.Lock()
	p.blackhole = on
	p.mu.Unlock()
}

func (p *faultProxy) rejectOnce(cause uint8, cpSEIDs ...uint64) {
	p.mu.Lock()
	for _, seid := range cpSEIDs {
		p.reject[seid] = cause
	}
	p.mu.Unlock()
}

func (p *faultProxy) resetLog() {
	p.mu.Lock()
	p.forwarded = nil
	p.mu.Unlock()
}

func (p *faultProxy) forwardedCount(messageType uint8) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, forwarded := range p.forwarded {
		if forwarded == messageType {
			count++
		}
	}
	return count
}

func (p *faultProxy) lastForwarded() uint8 {
	p.mu.Lock()
	defer p.mu.Unlock()
	for index := len(p.forwarded) - 1; index >= 0; index-- {
		if p.forwarded[index] != pfcp.MessageHeartbeatRequest {
			return p.forwarded[index]
		}
	}
	return 0
}

func (p *faultProxy) fromClient() {
	defer p.wg.Done()
	buffer := make([]byte, 65535)
	for {
		size, source, err := p.down.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		packet := append([]byte(nil), buffer[:size]...)
		answer, forward := p.inspect(source, packet)
		if answer != nil {
			_, _ = p.down.WriteToUDPAddrPort(answer, source)
		}
		if forward {
			_, _ = p.up.WriteToUDPAddrPort(packet, p.server)
		}
	}
}

func (p *faultProxy) inspect(source netip.AddrPort, packet []byte) (answer []byte, forward bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.client = source
	if p.blackhole {
		return nil, false
	}
	message, err := pfcp.ParseMessage(packet)
	if err != nil {
		return nil, true
	}
	sequence := message.Header.SequenceNumber
	if answer, ok := p.rejected[sequence]; ok {
		return answer, false
	}
	if message.Header.MessageType == pfcp.MessageSessionEstablishmentRequest {
		if fseidIE, ok := message.Find(pfcp.IEFSEID); ok {
			if fseid, err := fseidIE.FSEID(); err == nil {
				if cause, ok := p.reject[fseid.SEID]; ok {
					delete(p.reject, fseid.SEID)
					nodeID, _ := pfcp.NewNodeIDIE(replayLoopback, "")
					answer, _ = (pfcp.Message{
						Header: pfcp.Header{
							Version: pfcp.Version, HasSEID: true, MessageType: pfcp.MessageSessionEstablishmentResponse,
							SEID: fseid.SEID, SequenceNumber: sequence,
						},
						IEs: []pfcp.IE{nodeID, pfcp.NewCauseIE(cause)},
					}).MarshalBinary()
					p.rejected[sequence] = answer
					return answer, false
				}
			}
		}
	}
	if _, request := pfcptransport.ExpectedResponseType(message.Header.MessageType); request {
		p.forwarded = append(p.forwarded, message.Header.MessageType)
	}
	return nil, true
}

func (p *faultProxy) fromServer() {
	defer p.wg.Done()
	buffer := make([]byte, 65535)
	for {
		size, _, err := p.up.ReadFromUDPAddrPort(buffer)
		if err != nil {
			return
		}
		p.mu.Lock()
		client, drop := p.client, p.blackhole
		p.mu.Unlock()
		if drop || !client.IsValid() {
			continue
		}
		_, _ = p.down.WriteToUDPAddrPort(buffer[:size], client)
	}
}
