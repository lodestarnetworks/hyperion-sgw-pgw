package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/peerstate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// The low byte contains the wire Recovery counter, with a presence bit
// above it. Higher bits identify distinct local cache generations across wrap.
const (
	recoveryPresent uint64 = 1 << 8
	generationShift        = 9
)

// One gate per configured SGW. A restart excludes admission from this SGW
// only while the old ownership is marked. The exclusive gate never waits on Sxb.
type peerGate struct {
	sync.RWMutex
	epoch       peerstate.Epoch
	seen        bool
	view        atomic.Uint64
	unfinished  atomic.Bool
	failedWrite *peerstate.Epoch
}

// PeerRecoveryJournal persists the SGW restart fence independently of worker availability.
type PeerRecoveryJournal interface {
	Snapshot() map[netip.Addr]peerstate.Epoch
	Commit(netip.Addr, peerstate.Epoch) error
}

func (g *Gateway) initPeerRecovery() error {
	// Every SGW, ePDG and TWAN gets a gate: TS 23.007 restoration applies to
	// each GTP-C access peer (clauses 16 and 18).
	g.peers = make(map[netip.Addr]*peerGate, len(g.accessPeers()))
	g.withdrawals = map[netip.Addr]*sync.Map{}
	if len(g.byUserIP) == 0 {
		g.withdrawals[g.config.PGWUUserIP] = new(sync.Map)
	} else {
		for addr := range g.byUserIP {
			g.withdrawals[addr] = new(sync.Map)
		}
	}
	for _, addr := range g.accessPeers() {
		g.peers[addr] = &peerGate{}
	}
	if j := g.config.PeerRecovery; j != nil {
		for addr, e := range j.Snapshot() {
			gate := g.peers[addr]
			if gate == nil {
				if e.Marking {
					return fmt.Errorf("pgwc: unfinished restart for removed S5 peer %s", addr)
				}
				continue
			}
			gate.epoch = e
			gate.unfinished.Store(e.Marking)
			gate.seen = true
			gate.view.Store(recoveryPresent | uint64(e.Counter))
		}
	}
	for _, s := range g.store.Snapshot() {
		if s.State == session.StateDeleting {
			g.withdrawals[s.PGWUser.IP].Store(s.ID, struct{}{})
		}
	}
	return nil
}
func (g *Gateway) commitEpoch(peer netip.Addr, gate *peerGate, e peerstate.Epoch) error {
	if g.config.PeerRecovery != nil {
		if err := g.config.PeerRecovery.Commit(peer, e); err != nil {
			gate.unfinished.Store(true)
			gate.failedWrite = &e
			return err
		}
	}
	gate.unfinished.Store(e.Marking)
	gate.failedWrite = nil
	version := gate.view.Load() >> generationShift
	if gate.seen && e.Counter != gate.epoch.Counter {
		version++
	}
	gate.view.Store(version<<generationShift | recoveryPresent | uint64(e.Counter))
	gate.epoch = e
	gate.seen = true
	return nil
}

// FinishPeerRecovery is called after both WALs start and before policy,
// PFCP session replay or S5 admission can act on restored state.
func (g *Gateway) FinishPeerRecovery() error {
	for addr, gate := range g.peers {
		gate.Lock()
		err := g.finishMark(addr, gate)
		gate.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}
func (g *Gateway) finishMark(peer netip.Addr, gate *peerGate) error {
	if !gate.epoch.Marking {
		return nil
	}
	for _, id := range g.store.IDsForSGW(peer) {
		unlock := g.locks.lock(id)
		live, ok := g.store.Find(id)
		var err error
		if ok && (live.SGWControl.IP == peer || live.Switch != nil && live.Switch.Control.IP == peer) {
			if live.State != session.StateDeleting {
				_, err = g.store.Update(live.ID, live.Revision, func(n *session.Session) error { n.State = session.StateDeleting; return nil })
			}
			if err == nil {
				g.withdrawals[live.PGWUser.IP].Store(live.ID, struct{}{})
			}
		}
		unlock()
		if err != nil {
			return fmt.Errorf("mark SGW restart withdrawal: %w", err)
		}
	}
	return g.commitEpoch(peer, gate, peerstate.Epoch{Counter: gate.epoch.Counter})
}
func servingRecovery(peer netip.AddrPort, request gtpv2.Message) (uint8, bool) {
	var counter uint8
	var have bool
	if ie, ok := request.Find(gtpv2.IERecovery, 0); ok && (request.Header.MessageType != gtpv2.MessageEchoRequest || peer.Port() == 2123) {
		var err error
		counter, err = ie.Recovery()
		have = err == nil
	}
	return counter, have
}

// Use the prospective generation for the request which first reports a
// restart so its own retransmission still receives the same response.
func (g *Gateway) requestGeneration(peer netip.AddrPort, m gtpv2.Message) uint64 {
	epoch := g.restartGeneration(peer, m)
	if g.config.HSSSubscribedAPNAMBR && m.Header.MessageType == gtpv2.MessageModifyBearerCommand {
		s, _ := g.store.FindByControlTEID(m.Header.TEID)
		return subscribedRateGeneration(m, s, epoch)
	}
	return epoch
}

func (g *Gateway) restartGeneration(peer netip.AddrPort, m gtpv2.Message) uint64 {
	gate := g.peers[peer.Addr().Unmap()]
	if gate == nil {
		return 0
	}
	view := gate.view.Load()
	generation := view >> generationShift
	if counter, have := servingRecovery(peer, m); have {
		previous := uint8(view)
		if view&recoveryPresent != 0 && previous != counter && (!g.config.OrderedPeerRecovery || gtpv2.NewerRecovery(previous, counter)) {
			generation++
		}
		return generation<<generationShift | recoveryPresent | uint64(counter)
	}
	return generation << generationShift
}
func (g *Gateway) acceptPeer(peer netip.AddrPort, request gtpv2.Message) (func(), error) {
	addr := peer.Addr().Unmap()
	gate := g.peers[addr]
	if gate == nil {
		return nil, errors.New("unknown SGW-C")
	}
	counter, have := servingRecovery(peer, request)
	for {
		gate.RLock()
		changed := have && (!gate.seen || counter != gate.epoch.Counter)
		if changed && gate.seen && g.config.OrderedPeerRecovery && !gtpv2.NewerRecovery(gate.epoch.Counter, counter) {
			changed = false
			if request.Header.MessageType != gtpv2.MessageEchoRequest && request.Header.MessageType != gtpv2.MessageEchoResponse {
				gate.RUnlock()
				return nil, errors.New("stale S5 peer recovery counter")
			}
		}
		if gate.failedWrite == nil && !gate.epoch.Marking && !changed {
			return gate.RUnlock, nil
		}
		gate.RUnlock()
		gate.Lock()
		var err error
		if gate.failedWrite != nil {
			intent := *gate.failedWrite
			err = g.commitEpoch(addr, gate, intent)
			if err == nil && intent.Marking {
				g.counters.peerRestarts.Add(1)
			}
		}
		if err == nil {
			err = g.finishMark(addr, gate)
		}
		if err == nil && have && (!gate.seen || gate.epoch.Counter != counter && (!g.config.OrderedPeerRecovery || gtpv2.NewerRecovery(gate.epoch.Counter, counter))) {
			restart := gate.seen
			err = g.commitEpoch(addr, gate, peerstate.Epoch{Counter: counter, Marking: restart})
			if err == nil && restart {
				g.counters.peerRestarts.Add(1)
				access, _ := g.accessOf(addr)
				g.emit(Event{Severity: "warning", Procedure: "recovery", Peer: peer, Message: access.String() + " peer restarted; withdrawing its previous PDNs"})
				err = g.finishMark(addr, gate)
			}
		}
		gate.Unlock()
		if err != nil {
			g.emit(Event{Severity: "error", Procedure: "recovery", Peer: peer, Message: err.Error()})
			return nil, err
		}
	}
}
func (g *Gateway) observeRecovery(_ context.Context, peer netip.AddrPort, request gtpv2.Message) {
	release, err := g.acceptPeer(peer, request)
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "recovery", Peer: peer, Message: err.Error()})
		return
	}
	release()
}

// withdrawMarked takes the same exact-PDN locks as Gx and never holds a
// striped lock during Sxb. Reconciliation itself owns the worker when replay=true.
func (g *Gateway) withdrawMarked(ctx context.Context, id uint64, worker netip.Addr, replay bool) error {
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok || s.State != session.StateDeleting || s.PGWUser.IP != worker {
		g.withdrawals[worker].Delete(id)
		return nil
	}
	if !replay {
		release, ready := g.admitOwner(s)
		if !ready {
			return errors.New("withdrawal owner unavailable")
		}
		defer release()
	}
	deleteState := s
	if s.Switch != nil && s.Switch.Restore == session.SwitchRestoreClosed {
		// A previous closed Establish can have taken effect with a lost reply.
		// Recover its assigned UP-SEID with the same closed plan. Even a fresh
		// allocation cannot forward. Hold PAA until the actual SEID is removed.
		recovered, err := g.establishClosedTarget(ctx, s)
		if err != nil {
			return err
		}
		deleteState.PFCPUserSEID = recovered.UPSEID
	}
	if err := g.removePolicyPlane(ctx, deleteState); err != nil {
		return err
	}
	hold := g.holdState(s)
	defer hold.unlock()
	live, ok := hold.refresh()
	if !ok {
		g.withdrawals[worker].Delete(id)
		return nil
	}
	if live.State != session.StateDeleting || live.PFCPUserSEID != s.PFCPUserSEID || live.SGWControl != s.SGWControl {
		return errors.New("withdrawal ownership changed")
	}
	if err := g.store.Delete(id, live.Revision); err != nil {
		return err
	}
	g.releaseResources(live)
	g.withdrawals[worker].Delete(id)
	return nil
}
func (g *Gateway) runWithdrawals(ctx context.Context, worker netip.Addr, queue *sync.Map) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		queue.Range(func(k, v any) bool {
			if ctx.Err() != nil {
				return false
			}
			_ = g.withdrawMarked(ctx, k.(uint64), worker, false)
			return true
		})
	}
}

func (g *Gateway) unfinishedRestartPeers() uint64 {
	var count uint64
	for _, gate := range g.peers {
		if gate.unfinished.Load() {
			count++
		}
	}
	return count
}
