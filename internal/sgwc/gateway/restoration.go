package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// subscriberSessions returns every PDN connection this SGW holds for a
// subscriber. A UE has at most eleven EPS bearer identities (5 to 15), and the
// [IMSI, EBI] index names the PDN that owns each, so this needs no extra index.
func (g *Gateway) subscriberSessions(subscriber string) []session.Session {
	seen := make(map[uint64]struct{}, 2)
	out := make([]session.Session, 0, 2)
	for ebi := uint8(5); ebi <= 15; ebi++ {
		current, ok := g.store.FindBySubscriberAndEBI(subscriber, ebi)
		if !ok {
			continue
		}
		if _, duplicate := seen[current.ID]; duplicate {
			continue
		}
		seen[current.ID] = struct{}{}
		out = append(out, current)
	}
	return out
}

// purgeForInitialAttach implements the TEID-zero case of TS 29.274 clause
// 7.2.1: a Create Session Request with a zero header TEID starts a new UE
// context, so every PDN connection still held for that IMSI is stale (the old
// MME lost it without a Delete Session). Each one is deleted at its PGW as
// well as locally; otherwise the PGW keeps the UE's address and Gx session.
// The caller holds the subscriber lock.
func (g *Gateway) purgeForInitialAttach(parent context.Context, peer netip.AddrPort, subscriber string) error {
	var purgeErr error
	for _, stale := range g.subscriberSessions(subscriber) {
		unlock := g.locks.lock(stale.ID)
		current, ok := g.store.Find(stale.ID)
		if !ok || current.SubscriberKey != subscriber {
			unlock()
			continue
		}
		if current.Relocation == session.RelocationPrepared {
			unlock()
			return errors.New("SGW transfer awaiting PGW confirmation")
		}
		if err := g.deletePDNAtPGW(parent, current); err != nil {
			g.counters.deletePGWFailures.Add(1)
			g.emit(Event{Severity: "warning", Procedure: "create-session", Peer: peer, Subscriber: subscriber,
				Message: "stale PDN could not be deleted at the PGW: " + err.Error()})
		}
		if err := g.releasePDN(parent, current); err != nil {
			purgeErr = errors.Join(purgeErr, err)
			unlock()
			continue
		}
		unlock()
		g.counters.createReplacements.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "create-session", Peer: peer, Subscriber: subscriber,
			Message: fmt.Sprintf("initial attach replaced stale PDN connection for APN %q", current.APN)})
	}
	return purgeErr
}

// deletePDNAtPGW sends an SGW-originated Delete Session Request for one PDN
// connection over S5/S8. A PGW that no longer knows the PDN (#64) counts as
// success.
func (g *Gateway) deletePDNAtPGW(parent context.Context, current session.Session) error {
	if g.config.PGWRestartNotification && g.admission.blocked(current.PGWControl.IP.Unmap()) {
		// The PGW lost the previous incarnation's tunnel. Sending its old
		// TEID to the restarted PGW could delete a new assignment.
		return nil
	}
	if current.PGWControl.TEID == 0 || !current.PGWControl.IP.IsValid() {
		return errors.New("PDN has no PGW control tunnel")
	}
	sender, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, current.S5Control.TEID, current.S5Control.IP))
	if err != nil {
		return err
	}
	ies := []gtpv2.IE{sender}
	if linked, err := gtpv2.NewEBIIE(defaultBearer(current).EBI, 0); err == nil {
		ies = append(ies, linked)
	}
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: current.PGWControl.TEID},
		IEs:    ies,
	}
	opCtx, cancel := g.operationContext(parent)
	response, err := g.s5.Do(opCtx, g.pgwControlForAPN(current.APN), request)
	cancel()
	if err != nil {
		return fmt.Errorf("PGW transaction failed: %w", err)
	}
	cause, err := messageCause(response)
	switch {
	case err != nil:
		return errors.New("PGW response has no valid cause")
	case cause == gtpv2.CauseRequestAccepted, cause == gtpv2.CauseContextNotFound:
		return nil
	default:
		return fmt.Errorf("PGW rejected request with cause %d", cause)
	}
}

// restartNotifyWorkers bounds the concurrent S5 or S11 transactions used to
// tell the surviving peer about PDNs lost in a peer restart.
const restartNotifyWorkers = 16

// notifyAfterPeerRestart runs in the background after the SGW has purged the
// PDNs of a restarted peer. After an MME restart (side 0) each PGW is sent a
// Delete Session Request so it releases the UE address and Gx session. After a
// PGW restart (side 1) each MME is sent a Delete Bearer Request for the PDN's
// default bearer with cause "Reactivation requested", so the UE re-establishes
// the PDN instead of keeping one that no longer carries traffic.
func (g *Gateway) notifyAfterPeerRestart(ctx context.Context, side uint8, purged []session.Session) {
	g.notifyAfterPeerLoss(ctx, side, purged, "a peer restart")
}

// notifyAfterPeerLoss tells the surviving peer about PDN connections this SGW
// released because the peer on side lost them, in a restart or behind a
// failed path; loss names the cause in events.
func (g *Gateway) notifyAfterPeerLoss(ctx context.Context, side uint8, purged []session.Session, loss string) {
	if len(purged) == 0 || g.s5 == nil || g.s11 == nil {
		return
	}
	peerName, notify := "PGW", g.deletePDNAtPGW
	if side == 1 {
		peerName, notify = "MME", g.deletePDNAtMME
	}
	go func() {
		slots := make(chan struct{}, restartNotifyWorkers)
		var wg sync.WaitGroup
		defer wg.Wait()
		for _, current := range purged {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			wg.Add(1)
			go func(current session.Session) {
				defer wg.Done()
				defer func() { <-slots }()
				if err := notify(ctx, current); err != nil {
					g.counters.restartNotifyFailures.Add(1)
					g.emit(Event{Severity: "warning", Procedure: "recovery", Subscriber: current.SubscriberKey,
						Message: fmt.Sprintf("%s was not told about a PDN lost in %s: %v", peerName, loss, err)})
					return
				}
				g.counters.restartNotifications.Add(1)
			}(current)
		}
	}()
}

// deletePDNAtMME asks the MME to release one PDN connection whose PGW has
// restarted, by deleting its default bearer (TS 23.007 and TS 29.274 clause
// 7.2.9.2). PGW Restart Notification would need feature negotiation with the
// MME; Delete Bearer Request works with every MME.
func (g *Gateway) deletePDNAtMME(parent context.Context, current session.Session) error {
	if current.MMEControl.TEID == 0 || !pfcp.EndpointAddress(current.MMEControl.IP) {
		return errors.New("PDN has no MME control tunnel")
	}
	linked, err := gtpv2.NewEBIIE(defaultBearer(current).EBI, 0)
	if err != nil {
		return err
	}
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: current.MMEControl.TEID},
		IEs:    []gtpv2.IE{linked, gtpv2.NewCauseIE(gtpv2.CauseReactivationRequested, 0)},
	}
	mme := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	opCtx, cancel := g.bearerOperationContext(parent)
	response, err := g.s11.DoPatient(opCtx, mme, request)
	cancel()
	if err != nil {
		return fmt.Errorf("MME transaction failed: %w", err)
	}
	if _, err := g.acceptMMEResponseTEID(response, current, "recovery", mme); err != nil {
		return err
	}
	cause, err := messageCause(response)
	switch {
	case err != nil:
		return errors.New("MME response has no valid cause")
	case cause == gtpv2.CauseRequestAccepted, cause == gtpv2.CauseContextNotFound:
		return nil
	default:
		return fmt.Errorf("MME rejected request with cause %d", cause)
	}
}

// PathStates returns the latest completed Echo observations on both GTP-C interfaces.
func (g *Gateway) PathStates() []pathmgmt.PathState {
	return append(g.s11Echo.Paths("S11"), g.s5Echo.Paths("S5")...)
}

// newPathProbers builds the S11 and S5 path management. Echo Responses feed
// the same Recovery IE restart detection as requests do, so a restarted peer
// is noticed within one echo interval even when it sends this SGW nothing.
func (g *Gateway) newPathProbers() (*pathmgmt.Prober, *pathmgmt.Prober) {
	pathChange := func(name string, side uint8) func(netip.AddrPort, bool) {
		return func(peer netip.AddrPort, up bool) {
			g.paths.Changed(peerKey{side: side, node: peer.Addr().Unmap()}, up)
			if up {
				g.emit(Event{Severity: "info", Procedure: "path", Peer: peer, Message: name + " path restored"})
				return
			}
			g.emit(Event{Severity: "warning", Procedure: "path", Peer: peer, Message: name + " path failure: Echo Request unanswered after retransmissions"})
		}
	}
	observe := func(side uint8) func(context.Context, netip.AddrPort, gtpv2.Message) {
		return func(ctx context.Context, peer netip.AddrPort, response gtpv2.Message) {
			if err := g.observeRecovery(ctx, side, peer, response); err != nil {
				g.emit(Event{Severity: "error", Procedure: "recovery", Peer: peer, Message: "peer restart purge incomplete: " + err.Error()})
				return
			}
			if side == 0 {
				g.observeMMEFeatures(peer, response)
			}
		}
	}
	features := g.s11NodeFeatures()
	s11 := pathmgmt.New(pathmgmt.Config{
		NodeFeatures: features,
		Transport:    g.s11, Interval: g.config.EchoInterval, Recovery: g.config.RecoveryCounter,
		Peers:      g.s11EchoPeers,
		OnResponse: observe(0), OnPathChange: pathChange("S11", 0),
	})
	s5 := pathmgmt.New(pathmgmt.Config{
		Transport: g.s5, Interval: g.config.EchoInterval, Recovery: g.config.RecoveryCounter,
		Peers: func() []netip.AddrPort {
			seen := map[netip.AddrPort]struct{}{g.config.PGWControl: {}}
			peers := []netip.AddrPort{g.config.PGWControl}
			for _, route := range g.config.PGWRoutes {
				if _, duplicate := seen[route]; !duplicate {
					seen[route] = struct{}{}
					peers = append(peers, route)
				}
			}
			return peers
		},
		OnResponse: observe(1), OnPathChange: pathChange("S5", 1),
	})
	return s11, s5
}

// s11EchoPeers returns the MMEs that currently own sessions on this SGW. An
// allowlisted MME with no UEs here (a spare or retired test peer) must not
// raise path alarms.
func (g *Gateway) s11EchoPeers() []netip.AddrPort {
	seen := make(map[netip.Addr]struct{})
	peers := make([]netip.AddrPort, 0, len(g.config.AllowedMME))
	for _, current := range g.store.Snapshot() {
		mme := current.MMEControl.IP.Unmap()
		if _, duplicate := seen[mme]; duplicate || !mme.IsValid() || !g.allowedMME(mme) {
			continue
		}
		seen[mme] = struct{}{}
		peers = append(peers, netip.AddrPortFrom(mme, gtpControlPort))
	}
	g.admission.mu.Lock()
	for _, r := range g.admission.routes {
		for mme := range r.pending.MMEs {
			if _, ok := seen[mme]; !ok && g.allowedMME(mme) {
				seen[mme] = struct{}{}
				peers = append(peers, netip.AddrPortFrom(mme, gtpControlPort))
			}
		}
	}
	g.admission.mu.Unlock()
	return peers
}
