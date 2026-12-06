package gateway

import (
	"context"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/recoverystate"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A node-scoped notification cannot distinguish a replacement PDN from a lost
// PDN. Drain operations publishing ownership for this PGW before contacting
// the MME and keep admissions fenced through the durable recovery checkpoint.
type restartAdmissions struct {
	mu     sync.Mutex
	routes map[netip.Addr]*restartRoute
}

type restartRoute struct {
	pending recoverystate.Notification
	active  int
	epoch   uint64
	counter uint8
	blocked bool
	drained chan struct{}
}

func (a *restartAdmissions) route(ip netip.Addr) *restartRoute {
	if a.routes == nil {
		a.routes = make(map[netip.Addr]*restartRoute)
	}
	if r := a.routes[ip]; r != nil {
		return r
	}
	r := &restartRoute{}
	a.routes[ip] = r
	return r
}

type restartAdmission struct {
	admissions *restartAdmissions
	route      *restartRoute
	epoch      uint64
	active     bool
}

func (g *Gateway) enterPGW(ip netip.Addr) (*restartAdmission, bool) {
	if !g.config.PGWRestartNotification {
		return nil, true
	}
	a := &g.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.route(ip.Unmap())
	if r.blocked {
		return nil, false
	}
	r.active++
	return &restartAdmission{a, r, r.epoch, true}, true
}

func (t *restartAdmission) leave() {
	if t == nil || !t.active {
		return
	}
	a := t.admissions
	a.mu.Lock()
	defer a.mu.Unlock()
	t.active = false
	t.route.active--
	if t.route.blocked && t.route.active == 0 {
		close(t.route.drained)
	}
}

// The S5 Create Session Response itself may reveal a restart. The request
// yields its admission before restart detection, then reacquires it before
// publishing the new session. It cannot wait for its own in-flight operation.
func (t *restartAdmission) currentResponse(response gtpv2.Message) bool {
	if t.epoch == t.route.epoch {
		return true
	}
	ie, ok := response.Find(gtpv2.IERecovery, 0)
	if !ok {
		return false
	}
	counter, err := ie.Recovery()
	return err == nil && counter == t.route.counter
}

// A late answer from the previous incarnation does not prove ownership of a
// newly reused remote control TEID. Do not send a compensating Delete Session.
func (t *restartAdmission) safeToDelete(response gtpv2.Message) bool {
	if t == nil {
		return true
	}
	t.admissions.mu.Lock()
	defer t.admissions.mu.Unlock()
	return t.currentResponse(response)
}
func (t *restartAdmission) resume(response gtpv2.Message) bool {
	if t == nil {
		return true
	}
	a := t.admissions
	a.mu.Lock()
	defer a.mu.Unlock()
	if t.route.blocked || !t.currentResponse(response) {
		return false
	}
	t.route.active++
	t.active = true
	return true
}

func (a *restartAdmissions) block(ip netip.Addr, counter uint8) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.route(ip)
	if !r.blocked || r.counter != counter {
		r.epoch++
		r.counter = counter
	}
	if !r.blocked {
		r.blocked = true
		r.drained = make(chan struct{})
		if r.active == 0 {
			close(r.drained)
		}
	}
	return r.drained
}
func (a *restartAdmissions) blocked(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := a.routes[ip]
	return r != nil && r.blocked
}
func (a *restartAdmissions) finish(ip netip.Addr) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.routes[ip]; r != nil {
		r.blocked = false
	}
}
func (g *Gateway) getRestartIntent(ip netip.Addr) recoverystate.Notification {
	a := &g.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	if r := a.routes[ip]; r != nil {
		return r.pending.Clone()
	}
	return recoverystate.Notification{}
}

func (g *Gateway) saveRestartIntent(n recoverystate.Notification) error {
	if err := g.config.CommitRestartIntent(n); err != nil {
		return err
	}
	a := &g.admission
	a.mu.Lock()
	a.route(n.PGW).pending = n.Clone()
	a.mu.Unlock()
	return nil
}

func (g *Gateway) finishPGWRestart(key peerKey, counter uint8) error {
	if key.side != 1 || !g.config.PGWRestartNotification {
		return nil
	}
	n := g.getRestartIntent(key.node)
	if !n.Active || n.Counter != counter || len(n.MMEs) != 0 {
		return nil
	}
	n.Active = false
	if err := g.saveRestartIntent(n); err != nil {
		return err
	}
	g.admission.finish(key.node)
	return nil
}

func (g *Gateway) pendingPGWRestarts() uint64 {
	a := &g.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	var n uint64
	for _, route := range a.routes {
		if route.blocked {
			n++
		}
	}
	return n
}

func (g *Gateway) s11NodeFeatures() uint8 {
	var flags uint8
	if g.config.ModifyAccessBearers {
		flags |= gtpv2.NodeFeatureMABR
	}
	if g.config.PGWRestartNotification {
		flags |= gtpv2.NodeFeaturePRN
	}
	return flags
}

func (g *Gateway) restoreRestartIntents() error {
	if g.config.PGWRestartNotification && (g.config.S11Listen.Port() != gtpControlPort || g.config.S11Listen.Addr().Unmap() != g.config.S11Advertise) {
		return errors.New("sgwc: PGW Restart Notification requires a stable S11 listen address matching the advertised address on port 2123")
	}
	if g.config.PGWRestartNotification && (!g.config.OrderedPeerRecovery || g.config.CommitRestartIntent == nil) {
		return errors.New("sgwc: PGW Restart Notification requires ordered peer recovery and a durable SGW-C state file")
	}
	for _, n := range g.config.RestartIntents {
		if !n.Active || g.config.CommitRestartIntent == nil {
			return errors.New("invalid PGW restart journal input")
		}
		key := peerKey{1, n.PGW}
		if old, ok := g.recovery[key]; ok && old == n.Counter {
			if len(n.MMEs) != 0 {
				return errors.New("PGW recovery checkpoint conflicts with pending notification recipients")
			}
			n.Active = false
			if err := g.config.CommitRestartIntent(n); err != nil {
				return err
			}
			continue
		}
		if !g.config.PGWRestartNotification {
			return errors.New("sgwc: unresolved PGW restart notification requires its enabled recovery profile")
		}
		g.admission.block(n.PGW, n.Counter)
		g.admission.route(n.PGW).pending = n.Clone() // startup, before publication
	}
	return nil
}

func (g *Gateway) pgwRestartRecipients(pgw netip.Addr) map[netip.Addr]recoverystate.Recipient {
	recipients := make(map[netip.Addr]recoverystate.Recipient)
	for _, pdn := range g.store.Snapshot() {
		if pdn.PGWControl.IP.Unmap() != pgw || pdn.S11Control.IP.Unmap() != g.config.S11Advertise {
			continue
		}
		mme := pdn.MMEControl.IP.Unmap()
		counter, ok := g.prnPeers.Load(mme)
		if !ok {
			continue
		}
		r := recipients[mme]
		r.Recovery = counter.(uint8)
		r.PDNs++
		recipients[mme] = r
	}
	return recipients
}

// Record the negotiated recipients before any local deletion. On a retry
// the session inventory may be empty. The journal still identifies every
// MME incarnation awaiting an acknowledgement.
func (g *Gateway) preparePGWRestart(ctx context.Context, key peerKey, counter uint8) (recoverystate.Notification, error) {
	var empty recoverystate.Notification
	if key.side != 1 || !g.config.PGWRestartNotification {
		return empty, nil
	}
	n := g.getRestartIntent(key.node)
	if !n.Active && !g.admission.blocked(key.node) && len(g.pgwRestartRecipients(key.node)) == 0 {
		return empty, nil
	}
	select {
	case <-g.admission.block(key.node, counter):
	case <-ctx.Done():
		return empty, ctx.Err()
	}
	newEpisode := !n.Active
	if newEpisode {
		n = recoverystate.Notification{PGW: key.node, Active: true, MMEs: g.pgwRestartRecipients(key.node)}
		for mme, r := range n.MMEs {
			seq, err := g.s11.ReserveSequence(netip.AddrPortFrom(mme, gtpControlPort), 0)
			if err != nil {
				g.releaseRestartSequences(n)
				return empty, err
			}
			r.Sequence = seq
			n.MMEs[mme] = r
		}
	}
	n.Counter = counter
	if err := g.saveRestartIntent(n); err != nil {
		if newEpisode {
			g.releaseRestartSequences(n)
		}
		return empty, err
	}
	return n, nil
}

func (g *Gateway) releaseRestartSequences(n recoverystate.Notification) {
	for mme, r := range n.MMEs {
		if r.Sequence != 0 {
			g.s11.ReleaseSequence(netip.AddrPortFrom(mme, gtpControlPort), r.Sequence)
		}
	}
}

// Before the endpoint starts accepting traffic, rebuild the sender's reservations
// so no other outbound transaction can take an outstanding notification's number.
func (g *Gateway) restoreRestartSequences() error {
	for _, route := range g.admission.routes {
		for mme, r := range route.pending.MMEs {
			if r.Sequence == 0 {
				return errors.New("missing stored PGW restart sequence")
			}
			if _, err := g.s11.ReserveSequence(netip.AddrPortFrom(mme, gtpControlPort), r.Sequence); err != nil {
				return err
			}
		}
	}
	return nil
}

// A successful acknowledgement identifies the affected SGW/PGW pair, with
// no session TEID. Persist completion per MME. A restarted MME has already
// lost its previous incarnation's contexts. Do not notify its replacement.
func (g *Gateway) confirmPGWRestart(ctx context.Context, n recoverystate.Notification) error {
	if !n.Active {
		return nil
	}
	var failures error
	for mme, recipient := range n.MMEs {
		g.recoveryMu.Lock()
		latest, known := g.recovery[peerKey{0, mme}]
		g.recoveryMu.Unlock()
		peerRestarted := known && latest != recipient.Recovery
		if !peerRestarted {
			feature, ok := g.prnPeers.Load(mme)
			if !ok || feature.(uint8) != recipient.Recovery {
				failures = errors.Join(failures, fmt.Errorf("waiting for negotiated S11 peer %s", mme))
				continue
			}
			if err := g.notifyMMEPGWRestart(ctx, mme, n.PGW, recipient.Sequence); err != nil {
				failures = errors.Join(failures, err)
				continue
			}
		}
		delete(n.MMEs, mme)
		if err := g.saveRestartIntent(n); err != nil {
			return err
		}
		g.s11.ReleaseSequence(netip.AddrPortFrom(mme, gtpControlPort), recipient.Sequence)
		if !peerRestarted {
			g.counters.restartNotifications.Add(recipient.PDNs)
		}
	}
	return failures
}

func (g *Gateway) notifyMMEPGWRestart(ctx context.Context, mme, pgw netip.Addr, seq uint32) error {
	if !g.allowedMME(mme) || !pfcp.EndpointAddress(pgw) || !pfcp.SameEndpointFamily(g.config.S11Advertise, mme) {
		return errors.New("invalid PGW Restart Notification endpoints")
	}
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessagePGWRestartNotification},
		IEs: []gtpv2.IE{
			{Type: gtpv2.IEIPAddress, Value: pgw.AsSlice()},
			{Type: gtpv2.IEIPAddress, Instance: 1, Value: g.config.S11Advertise.AsSlice()},
		},
	}
	op, cancel := g.operationContext(ctx)
	defer cancel()
	reply, err := g.s11.DoReserved(op, netip.AddrPortFrom(mme, gtpControlPort), request, seq)
	if err != nil {
		return fmt.Errorf("PGW Restart Notification: %w", err)
	}
	cause, err := messageCause(reply)
	if !reply.Header.HasTEID || reply.Header.TEID != 0 || err != nil || cause < gtpv2.CauseRequestAccepted || cause >= gtpv2.CauseContextNotFound {
		return fmt.Errorf("PGW Restart Notification has unconfirmed acknowledgement (cause %d)", cause)
	}
	return nil
}

// Only a change of MME can assign the matching pair to another recipient.
// Register every PGW on the UE's shared S11 tunnel before that owner changes.
func (g *Gateway) enterRelocatingPGWs(sessions []session.Session) (func(), bool) {
	var tickets []*restartAdmission
	release := func() {
		for _, ticket := range tickets {
			ticket.leave()
		}
	}
	if !g.config.PGWRestartNotification {
		return release, true
	}
	seen := make(map[netip.Addr]bool)
	for _, pdn := range sessions {
		ip := pdn.PGWControl.IP.Unmap()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		ticket, ok := g.enterPGW(ip)
		if !ok {
			release()
			return nil, false
		}
		tickets = append(tickets, ticket)
	}
	return release, true
}
