package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/peerstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pgwupfcp "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func restartMessage(counter uint8) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoRequest}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(counter)}}
}

type restartTestJournal struct {
	states map[netip.Addr]peerstate.Epoch
	fail   bool
}

func (j *restartTestJournal) Snapshot() map[netip.Addr]peerstate.Epoch { return j.states }
func (j *restartTestJournal) Commit(addr netip.Addr, e peerstate.Epoch) error {
	if j.fail {
		return errors.New("peer journal temporarily unavailable")
	}
	j.states[addr] = e
	return nil
}
func TestFailedRestartMarkFencesOrdinaryAdmission(t *testing.T) {
	g, _, live := replayPGWC(t, 1)
	node := live[0].SGWControl.IP
	j := &restartTestJournal{states: map[netip.Addr]peerstate.Epoch{}}
	g.config.PeerRecovery = j
	peer := netip.AddrPortFrom(node, 2123)
	ctx := context.Background()
	if _, err := g.handleS5(ctx, peer, restartMessage(21)); err != nil {
		t.Fatal(err)
	}
	j.fail = true
	if _, err := g.handleS5(ctx, peer, restartMessage(22)); err == nil {
		t.Fatal("accepted unjournalled restart")
	}
	if _, err := g.handleS5(ctx, peer, gtpv2.Message{}); err == nil {
		t.Fatal("admitted a counterless message after a failed epoch write")
	}
	if s, _ := g.store.Find(live[0].ID); s.State != session.StateActive {
		t.Fatal("worker changed before durable restart intent")
	}
	j.fail = false
	if _, err := g.handleS5(ctx, peer, gtpv2.Message{}); err != nil {
		t.Fatal(err)
	}
	if s, _ := g.store.Find(live[0].ID); s.State != session.StateDeleting || j.states[node] != (peerstate.Epoch{Counter: 22}) {
		t.Fatal("pending evidence was lost")
	}
}
func TestInterruptedMarkResumesFromBothJournals(t *testing.T) {
	g, _, live := replayPGWC(t, 2)
	identity := []byte("separate S5 restart epoch fixture")
	dir := t.TempDir()
	file := filepath.Join(dir, "owner.wal")
	peerFile := file + ".s5-peers"
	peer := live[0].SGWControl.IP
	open := func() (*session.WAL, *session.Store, *peerstate.Store) {
		w, rows, e := session.OpenWAL(file, 1<<20, identity, 42)
		if e != nil {
			t.Fatal(e)
		}
		s := session.NewStoreWithPersister(16, w)
		if err := s.Restore(rows); err != nil {
			t.Fatal(err)
		}
		j, e := peerstate.Open(peerFile, 1<<20, peerstate.Identity(identity))
		if e != nil {
			t.Fatal(e)
		}
		if e = w.Start(); e != nil {
			t.Fatal(e)
		}
		if e = j.Start(); e != nil {
			t.Fatal(e)
		}
		return w, s, j
	}
	w, s, j := open()
	for i := range live {
		var err error
		live[i], err = s.Create(live[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range []peerstate.Epoch{{Counter: 255}, {Counter: 0, Marking: true}} {
		if err := j.Commit(peer, e); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Update(live[0].ID, live[0].Revision, func(s *session.Session) error { s.State = session.StateDeleting; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		return session.WithRestartWithdrawalsDrained(file, 1<<20, identity, 42, func() error { return peerstate.CheckDrained(peerFile, 1<<20, peerstate.Identity(identity)) })
	}
	if check() == nil {
		t.Fatal("allowed older owner to reopen marked state")
	}
	w, s, j = open()
	g.store = s
	g.config.PeerRecovery = j
	if err := g.initPeerRecovery(); err != nil {
		t.Fatal(err)
	}
	if err := g.FinishPeerRecovery(); err != nil {
		t.Fatal(err)
	}
	for _, r := range s.Snapshot() {
		if r.State != session.StateDeleting {
			t.Fatal("unfinished mark not completed before PFCP replay")
		}
	}
	if n, err := g.ReconcileAll(context.Background()); err != nil || n != 0 || s.Count() != 0 {
		t.Fatal(n, err, s.Count())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := j.Close(); err != nil {
		t.Fatal(err)
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
}

type interruptedConfirmation struct {
	*pfcpclient.Client
	lose atomic.Bool
}

func (p *interruptedConfirmation) DeleteIfPresent(ctx context.Context, s pfcpclient.Session) error {
	if err := p.Client.DeleteIfPresent(ctx, s); err != nil {
		return err
	}
	if p.lose.CompareAndSwap(true, false) {
		return errors.New("PGW-C interrupted after first remote confirmation")
	}
	return nil
}
func TestConfirmedSGWRestartWithdrawsOverS5AndSxb(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cpip := netip.MustParseAddr("127.211.48.1")
	upip := netip.MustParseAddr("127.211.48.2")
	p := netip.MustParseAddr("127.211.48.3")
	sibling := netip.MustParseAddr("127.211.48.4")
	pc := pfcptransport.DefaultConfig()
	pc.RetransmitTimeout = 80 * time.Millisecond
	data := rules.NewStore()
	user, err := pgwupfcp.New(pgwupfcp.Config{Listen: netip.AddrPortFrom(upip, 0), Advertise: upip, UserIP: upip, AllowedCP: []netip.Addr{cpip}, EnterpriseID: 55555, Transport: pc}, data)
	if err != nil {
		t.Fatal(err)
	}
	defer user.Close()
	go user.Serve(ctx)
	client, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(cpip, 0), Advertise: cpip, Remote: user.LocalAddr(), StartedAt: time.Now().Add(-time.Minute), EnterpriseID: 55555, Transport: pc})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	go client.Serve(ctx)
	if err = client.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	if err = client.CompleteReconciliation(ctx); err != nil {
		t.Fatal(err)
	}
	plane := &interruptedConfirmation{Client: client}
	pool, err := ipam.New(netip.MustParsePrefix("10.211.48.0/24"), netip.MustParseAddr("10.211.48.1"), 16)
	if err != nil {
		t.Fatal(err)
	}
	gc := gtptransport.DefaultConfig()
	gc.RetransmitTimeout = 80 * time.Millisecond
	ready := atomic.Bool{}
	ready.Store(true)
	worker := Worker{UserIP: upip, Plane: plane, Pool: pool, Admit: func() (func(), bool) { return func() {}, ready.Load() }}
	store := session.NewStore()
	g, err := New(Config{S5Listen: netip.AddrPortFrom(cpip, 0), S5Advertise: cpip, PGWUUserIP: upip, APN: "test", AllowedSGW: []netip.Addr{p, sibling}, Workers: []Worker{worker}, ProcedureTimeout: 500 * time.Millisecond, EchoInterval: -1, OrderedPeerRecovery: true, SubscriberSalt: []byte("local-test"), Transport: gc}, store, pool, plane)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	// Only S5 here so the test can exercise each confirmation boundary explicitly.
	go g.s5.Serve(ctx)
	sgw := func(ip netip.Addr) *gtptransport.Endpoint {
		e, err := gtptransport.Listen(netip.AddrPortFrom(ip, 2123), nil, gc)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { e.Close() })
		go e.Serve(ctx)
		return e
	}
	a, b := sgw(p), sgw(sibling)
	send := func(e *gtptransport.Endpoint, msg gtpv2.Message) gtpv2.Message {
		t.Helper()
		rsp, err := e.Do(ctx, g.S5Addr(), msg)
		if err != nil {
			t.Fatal(err)
		}
		return rsp
	}
	create := func(e *gtptransport.Endpoint, n int, rec uint8) session.Session {
		t.Helper()
		msg := makeCreateRequestForAPN(t, e.LocalAddr().Addr(), "test", 5, uint32(500+n), uint32(600+n))
		imsi := fmt.Sprintf("00101000000%04d", n)
		ie, _ := gtpv2.NewIMSIIE(imsi)
		msg.IEs = gtpv2.UpsertIE(gtpv2.UpsertIE(msg.IEs, ie), gtpv2.NewRecoveryIE(rec))
		if rsp := send(e, msg); responseCause(t, rsp) != 16 {
			t.Fatal("create failed", rsp)
		}
		s, ok := store.FindByOwner(g.subscriberKey(imsi), "test")
		if !ok {
			t.Fatal("missing PDN")
		}
		return s
	}
	old := create(a, 1, 7)
	other := create(b, 2, 31)
	ready.Store(false)
	send(a, restartMessage(8))
	if s, _ := store.Find(old.ID); s.State != session.StateDeleting {
		t.Fatal("SGW restart did not mark its unavailable worker")
	}
	if err := g.withdrawMarked(ctx, old.ID, upip, false); err == nil || data.Count() != 2 {
		t.Fatal("lost reservations before owner returned")
	}
	if s, _ := store.Find(other.ID); s.State != session.StateActive {
		t.Fatal("independent SGW was marked")
	}
	ready.Store(true)
	newer := create(a, 3, 8)
	plane.lose.Store(true)
	if err := g.withdrawMarked(ctx, old.ID, upip, false); err == nil {
		t.Fatal("unconfirmed CP completion")
	}
	if data.Count() != 2 || store.Count() != 3 {
		t.Fatal("expected lost local confirmation after remote deletion")
	}
	if n, err := g.ReconcileWorker(ctx, upip); err != nil || n != 2 {
		t.Fatal("worker replay", n, err)
	}
	for _, s := range []session.Session{other, newer} {
		if actual, ok := data.FindByCPSEID(s.PFCPControlSEID); !ok || actual.UPSEID != s.PFCPUserSEID {
			t.Fatal("sibling or new generation PDN changed")
		}
	}
	if _, ok := data.FindByCPSEID(old.PFCPControlSEID); ok || store.Count() != 2 || user.Counters().SessionsDeleted != 1 {
		t.Fatal("withdrawal replay created a stale PDN")
	}
	send(a, restartMessage(8))
	if store.Count() != 2 {
		t.Fatal("repeat observation removed new PDN")
	}
	t.Log("S5 counter 7→8 marked only its old PDN with owner unavailable; one real Sxb deletion, local confirmation interrupted, repeated Sxb deletion accepted as missing; original sibling and new PDN survived worker replay.")
}

type blockingWithdrawalPlane struct {
	*scriptedReplayPlane
	start, finish chan struct{}
}

func (p *blockingWithdrawalPlane) DeleteIfPresent(ctx context.Context, s pfcpclient.Session) error {
	close(p.start)
	select {
	case <-p.finish:
		return p.Delete(ctx, s)
	case <-ctx.Done():
		return ctx.Err()
	}
}
func TestRestartWithdrawalDropsStripedLocksAndScopesRelocation(t *testing.T) {
	g, base, live := replayPGWC(t, 2)
	plane := &blockingWithdrawalPlane{base, make(chan struct{}), make(chan struct{})}
	g.up = plane
	peer := netip.AddrPortFrom(live[0].SGWControl.IP, 2123)
	move := netip.MustParseAddr("127.211.79.2")
	g.peers[move] = &peerGate{}
	nowClosed := false
	defer func() {
		if !nowClosed {
			close(plane.finish)
		}
	}()
	// The old SGW's restart must not revoke a PDN already relocated to another SGW.
	relocated, err := g.store.Update(live[1].ID, live[1].Revision, func(next *session.Session) error { next.SGWControl.IP = move; return nil })
	if err != nil {
		t.Fatal(err)
	}
	g.observeRecovery(context.Background(), peer, restartMessage(101))
	before := g.requestGeneration(peer, restartMessage(101))
	expected := g.requestGeneration(peer, restartMessage(102))
	g.observeRecovery(context.Background(), peer, restartMessage(102))
	if g.requestGeneration(peer, restartMessage(102)) != expected || before == expected {
		t.Fatal("restart request cache generation did not advance once")
	}
	done := make(chan error, 1)
	go func() { done <- g.withdrawMarked(context.Background(), live[0].ID, live[0].PGWUser.IP, false) }()
	<-plane.start
	locksFree := make(chan struct{})
	go func() { h := g.holdState(live[0]); h.unlock(); close(locksFree) }()
	select {
	case <-locksFree:
	case <-time.After(250 * time.Millisecond):
		t.Fatal("Sxb withdrawal held a striped lock")
	}
	if s, _ := g.store.Find(relocated.ID); s.State != session.StateActive {
		t.Fatal("previous SGW claimed already-relocated PDN")
	}
	close(plane.finish)
	nowClosed = true
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
