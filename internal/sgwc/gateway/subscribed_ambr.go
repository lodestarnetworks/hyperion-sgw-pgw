package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.274 tables 7.2.14.1-1/-2: exactly one default EBI and an APN-AMBR
// identify the rate-only form. A QCI/ARP change is a separate policy decision.
func subscribedFields(m gtpv2.Message) (ebi uint8, ul, dl uint64, cause uint8) {
	rates := gtpv2.FindAllIEs(m.IEs, gtpv2.IEAMBR, 0)
	if len(rates) == 0 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(rates) != 1 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	ul, dl, err := rates[0].AMBR()
	if err != nil || ul == 0 || dl == 0 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	groups := gtpv2.FindAllIEs(m.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) == 0 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(groups) != 1 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	children, err := groups[0].Children()
	if err != nil {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	ids := gtpv2.FindAllIEs(children, gtpv2.IEEBI, 0)
	if len(ids) == 0 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEMissing
	}
	if len(ids) != 1 {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	ebi, err = ids[0].EBI()
	if err != nil {
		return 0, 0, 0, gtpv2.CauseMandatoryIEIncorrect
	}
	if len(children) != 1 {
		return 0, 0, 0, gtpv2.CauseServiceNotSupported
	}
	// Acknowledge only operations this rate-only profile can carry in full.
	if m.Header.MessageType == gtpv2.MessageUpdateBearerRequest {
		for _, ie := range m.IEs {
			switch ie.Type {
			case gtpv2.IEAMBR, gtpv2.IEBearerContext:
				if ie.Instance != 0 {
					return 0, 0, 0, gtpv2.CauseServiceNotSupported
				}
			case gtpv2.IEPrivateExtension, gtpv2.IEOverloadControlInformation, gtpv2.IELoadControlInformation:
			default:
				return 0, 0, 0, gtpv2.CauseServiceNotSupported
			}
		}
	}
	return ebi, ul, dl, 0
}

func subscribedFailure(teid uint32, cause uint8) *gtpv2.Message {
	return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: teid, MessageType: gtpv2.MessageModifyBearerFailureIndication}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}}
}

func storedSubscribedMessage(wire []byte) *gtpv2.Message {
	ms, err := gtpv2.ParseMessages(wire)
	if err != nil || len(ms) != 1 {
		return nil
	}
	return &ms[0]
}

func subscribedHash(m gtpv2.Message) [32]byte {
	m.Header.Piggybacked = false // Retransmission may arrive in a different datagram.
	wire, _ := m.MarshalBinary()
	return sha256.Sum256(wire)
}

// The volatile GTP response cache must not override the durable command
// receipt after a TEID has been recycled or the request body has changed.
func (g *Gateway) g5RequestGeneration(s11 bool, previous func(netip.AddrPort, gtpv2.Message) uint64) func(netip.AddrPort, gtpv2.Message) uint64 {
	return func(peer netip.AddrPort, m gtpv2.Message) uint64 {
		var prior uint64
		if previous != nil {
			prior = previous(peer, m)
		}
		if (s11 && m.Header.MessageType != gtpv2.MessageModifyBearerCommand) || (!s11 && (m.Header.MessageType != gtpv2.MessageUpdateBearerRequest || m.Header.SequenceNumber < 1<<23)) {
			return prior
		}
		var owner session.Session
		if s11 {
			ebi, _, _, cause := subscribedFields(m)
			if cause == 0 {
				owner, _ = g.store.FindByS11TEIDAndEBI(m.Header.TEID, ebi)
			}
		} else {
			owner, _ = g.store.FindByS5TEID(m.Header.TEID)
		}
		digest := subscribedHash(m)
		// Include both owners even when the same PDN survives a change
		// of control TEID. An old 65/98 must not escape a new MME or PGW.
		var identity [8 + 8 + 4*(16+4)]byte
		binary.BigEndian.PutUint64(identity[:8], owner.ID)
		binary.BigEndian.PutUint64(identity[8:16], uint64(owner.CreatedAt.UnixNano()))
		offset := 16
		for _, ep := range [...]session.FTEID{owner.MMEControl, owner.S11Control, owner.S5Control, owner.PGWControl} {
			ip := ep.IP.As16()
			copy(identity[offset:], ip[:])
			binary.BigEndian.PutUint32(identity[offset+16:], ep.TEID)
			offset += 20
		}
		generation := sha256.Sum256(identity[:])
		return prior ^ binary.BigEndian.Uint64(digest[:8]) ^ binary.BigEndian.Uint64(generation[:8])
	}
}

func (g *Gateway) subscribedAMBRCommand(ctx context.Context, peer netip.AddrPort, m gtpv2.Message) *gtpv2.Message {
	_, mme, found := g.store.S11Owner(m.Header.TEID)
	if !m.Header.HasTEID || !found || mme.IP.Unmap() != peer.Addr().Unmap() {
		return subscribedFailure(0, gtpv2.CauseContextNotFound)
	}
	if m.Header.SequenceNumber < 1<<23 {
		return subscribedFailure(mme.TEID, gtpv2.CauseMandatoryIEIncorrect)
	}
	ebi, ul, dl, problem := subscribedFields(m)
	if problem != 0 {
		return subscribedFailure(mme.TEID, problem)
	}
	s, ok := g.store.FindByS11TEIDAndEBI(m.Header.TEID, ebi)
	if !ok || s.MMEControl != mme || !s.Bearers[ebi].Default {
		return subscribedFailure(mme.TEID, gtpv2.CauseContextNotFound)
	}
	select {
	case g.g5Slots <- struct{}{}:
		defer func() { <-g.g5Slots }()
	default:
		// A retry may already have a durable accepted outcome.
		return nil
	}
	g.g5Life.RLock()
	defer g.g5Life.RUnlock()
	if g.g5Closed {
		return nil
	}
	defer g.bearerProcedures.Lock(s.ID)()
	defer g.mmeOwnership.RLock(uint64(s.S11Control.TEID))()
	owner := g5Owner(s, ebi)
	current, ok := g.store.Find(s.ID)
	if !ok || g5Owner(current, ebi) != owner || !current.Bearers[ebi].Default {
		return subscribedFailure(0, gtpv2.CauseContextNotFound)
	}
	key := commandKey{Peer: peer, Seq: m.Header.SequenceNumber}
	digest := subscribedHash(m)
	r, found := g.g5.byS11(key)
	if found {
		if r.CommandHash != digest || r.Binding != owner || (r.Phase != g5Terminal && !recentSubscribedCommand(r)) {
			return nil
		}
	} else {
		pgw := g.pgwControlForAPN(current.APN)
		if !g.ownsPGWPeer(current, pgw) {
			return subscribedFailure(mme.TEID, gtpv2.CauseContextNotFound)
		}
		var err error
		r, err = g.claimSubscribed(g5Receipt{Binding: owner, S11Key: key, S5Key: commandKey{Peer: pgw}, CommandHash: digest, UplinkBPS: ul, DownlinkBPS: dl, HasPriority: m.Header.HasPriority, Priority: m.Header.MessagePriority})
		if err != nil {
			if errors.Is(err, errG5Conflict) {
				return nil
			}
			if errors.Is(err, errG5PDNBusy) {
				return subscribedFailure(mme.TEID, gtpv2.CauseRequestRejected)
			}
			return subscribedFailure(mme.TEID, gtpv2.CauseNoResourcesAvailable)
		}
	}
	return g.resumeSubscribed(ctx, r)
}

func (g *Gateway) claimSubscribed(template g5Receipt) (g5Receipt, error) {
	// Keep past S5 numbers protected for the lifetime of their durable
	// receipts, even when random sequence allocation restarts at a new seed.
	for tries := 0; tries < 128; tries++ {
		n, err := g.s5.ReserveModifySequence(template.S5Key.Peer, 0)
		if err != nil {
			return g5Receipt{}, err
		}
		template.S5Key.Seq = n
		r, fresh, err := g.g5.claim(template)
		if !fresh || err != nil {
			g.s5.ReleaseSequence(template.S5Key.Peer, n)
		}
		if !errors.Is(err, errG5SequenceHeld) {
			return r, err
		}
	}
	return g5Receipt{}, gtptransport.ErrTransactionCollision
}

func subscribedRateIEs(ebi uint8, ul, dl uint64) []gtpv2.IE {
	ambr, _ := gtpv2.NewAMBRIE(0, ul, dl)
	id, _ := gtpv2.NewEBIIE(ebi, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id)
	return []gtpv2.IE{ambr, group}
}

func (g *Gateway) resumeSubscribed(ctx context.Context, r g5Receipt) *gtpv2.Message {
	switch r.Phase {
	case g5Terminal:
		if m := storedSubscribedMessage(r.Result); m != nil && m.Header.MessageType == gtpv2.MessageModifyBearerFailureIndication {
			return m
		}
		return nil
	case g5Triggered:
		g.applySubscribedAccess(ctx, r)
		return nil
	case g5Pending:
	default:
		return nil
	}
	b := r.Binding
	sender, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, b.S5.TEID, b.S5.IP))
	if err != nil {
		return nil
	}
	command := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: b.PGW.TEID, MessageType: gtpv2.MessageModifyBearerCommand, HasPriority: r.HasPriority, MessagePriority: r.Priority}, IEs: append(subscribedRateIEs(b.EBI, r.UplinkBPS, r.DownlinkBPS), sender)}
	op, cancel := context.WithDeadline(ctx, time.Unix(r.StartedAt, 0).Add(gtptransport.DefaultRateS5Window))
	reply, err := g.s5.ExchangeModifyBearerCommandAt(op, r.S5Key.Peer, command, r.S5Key.Seq)
	cancel()
	if err != nil {
		return nil
	} // The PGW may already have committed its decision.
	if reply.Header.MessageType == gtpv2.MessageModifyBearerFailureIndication {
		cause, err := messageCause(reply)
		validTEID := reply.Header.HasTEID && (reply.Header.TEID == b.S5.TEID || (cause == gtpv2.CauseContextNotFound && reply.Header.TEID == 0))
		if err != nil || cause < 64 || !validTEID {
			return nil
		}
		return g.finishSubscribedFailure(r, cause)
	}
	return g.acceptSubscribedGrant(ctx, r, reply)
}

func (g *Gateway) finishSubscribedFailure(r g5Receipt, cause uint8) *gtpv2.Message {
	f := subscribedFailure(r.Binding.MME.TEID, cause)
	f.Header.SequenceNumber = r.S11Key.Seq
	f.Header.HasPriority, f.Header.MessagePriority = r.HasPriority, r.Priority
	wire, err := f.MarshalBinary()
	if err != nil || g.g5.finish(r.S11Key, wire) != nil {
		return nil
	}
	g.s5.ReleaseSequence(r.S5Key.Peer, r.S5Key.Seq)
	return f
}

func (g *Gateway) acceptSubscribedGrant(ctx context.Context, r g5Receipt, trigger gtpv2.Message) *gtpv2.Message {
	b := r.Binding
	if trigger.Header.MessageType != gtpv2.MessageUpdateBearerRequest || !trigger.Header.HasTEID || trigger.Header.TEID != b.S5.TEID || trigger.Header.SequenceNumber != r.S5Key.Seq {
		return nil
	}
	ebi, ul, dl, cause := subscribedFields(trigger)
	if cause != 0 || ebi != b.EBI {
		// This scoped command cannot apply another EBI or a TFT/QCI change.
		return g.rejectSubscribedGrant(r, trigger, gtpv2.CauseInvalidReplyFromPeer, gtpv2.CauseRequestRejected)
	}
	budget, cancel, ok := gtptransport.DefaultRateS11Context(ctx, time.Unix(r.StartedAt, 0))
	if !ok {
		if ctx.Err() != nil {
			return nil
		}
		// No S11 grant was committed or emitted. Both peers can receive a
		// definite local refusal before an MME begins paging.
		return g.rejectSubscribedGrant(r, trigger, gtpv2.CauseNoResourcesAvailable, gtpv2.CauseNoResourcesAvailable)
	}
	defer cancel()
	grant := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: b.MME.TEID, MessageType: gtpv2.MessageUpdateBearerRequest, SequenceNumber: r.S11Key.Seq, HasPriority: r.HasPriority, MessagePriority: r.Priority}, IEs: subscribedRateIEs(ebi, ul, dl)}
	if trigger.Header.HasPriority {
		grant.Header.HasPriority, grant.Header.MessagePriority = true, trigger.Header.MessagePriority
	}
	wire, err := grant.MarshalBinary()
	digest := subscribedHash(trigger)
	if err != nil || g.g5.trigger(r.S11Key, digest, wire) != nil {
		return nil
	}
	r.Grant, r.TriggerHash, r.Phase = wire, digest, g5Triggered
	g.sendSubscribedAccess(budget, r, grant)
	return nil
}

func (g *Gateway) rejectSubscribedGrant(r g5Receipt, trigger gtpv2.Message, failureCause, rejectCause uint8) *gtpv2.Message {
	f := subscribedFailure(r.Binding.MME.TEID, failureCause)
	f.Header.SequenceNumber = r.S11Key.Seq
	f.Header.HasPriority, f.Header.MessagePriority = r.HasPriority, r.Priority
	reject := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, r.Binding.PGW.TEID, rejectCause, r.Binding.EBI)
	reject.Header.SequenceNumber = r.S5Key.Seq
	reject.Header.HasPriority, reject.Header.MessagePriority = trigger.Header.HasPriority, trigger.Header.MessagePriority
	wire65, err65 := f.MarshalBinary()
	wire98, err98 := reject.MarshalBinary()
	if err65 != nil || err98 != nil || g.g5.rejectTrigger(r.S11Key, subscribedHash(trigger), wire65, wire98) != nil {
		return nil
	}
	g.s5.ReleaseSequence(r.S5Key.Peer, r.S5Key.Seq)
	_ = g.s5.SendModifyOutcome(r.S5Key.Peer, *reject)
	return f
}

// An uncertain radio answer is not a rejection. Persist 98 before emitting it
// on S5, so a lost datagram or process restart can replay that exact outcome.
func (g *Gateway) applySubscribedAccess(ctx context.Context, r g5Receipt) {
	grant := storedSubscribedMessage(r.Grant)
	if grant == nil {
		return
	}
	op, cancel, ok := gtptransport.DefaultRateS11Context(ctx, time.Unix(r.StartedAt, 0))
	if !ok {
		return
	}
	defer cancel()
	g.sendSubscribedAccess(op, r, *grant)
}
func (g *Gateway) sendSubscribedAccess(ctx context.Context, r g5Receipt, grant gtpv2.Message) {
	reply, err := g.s11.DoTriggeredUpdateBearer(ctx, r.S11Key.Peer, r.S11Key.Seq, grant)
	if err != nil {
		return
	}
	g.completeSubscribedAccess(r, grant, reply)
}

func (g *Gateway) completeSubscribedAccess(r g5Receipt, grant, reply gtpv2.Message) {
	now, ok := g.store.Find(r.Binding.PDN)
	if !ok || g5Owner(now, r.Binding.EBI) != r.Binding || !now.Bearers[r.Binding.EBI].Default {
		return
	}
	cause, err := messageCause(reply)
	if err != nil || !reply.Header.HasTEID {
		return
	}
	if reply.Header.TEID != r.Binding.S11.TEID && !(cause == gtpv2.CauseContextNotFound && reply.Header.TEID == 0) {
		return
	}
	bearerCause, valid := subscribedAccessOutcome(reply, r.Binding.EBI, cause)
	if !valid {
		return
	}
	out := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, r.Binding.PGW.TEID, cause, r.Binding.EBI)
	if bearerCause != cause {
		id, _ := gtpv2.NewEBIIE(r.Binding.EBI, 0)
		out.IEs[1], _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, gtpv2.NewCauseIE(bearerCause, 0))
	}
	out.Header.SequenceNumber = r.S5Key.Seq
	out.Header.HasPriority, out.Header.MessagePriority = grant.Header.HasPriority, grant.Header.MessagePriority
	if reply.Header.HasPriority {
		out.Header.HasPriority, out.Header.MessagePriority = true, reply.Header.MessagePriority
	}
	wire, err := out.MarshalBinary()
	if err != nil || g.g5.finish(r.S11Key, wire) != nil {
		return
	}
	g.s5.ReleaseSequence(r.S5Key.Peer, r.S5Key.Seq)
	if err := g.s5.SendModifyOutcome(r.S5Key.Peer, *out); err != nil {
		g.reject("subscribed-apn-ambr", r.S5Key.Peer, "durable access outcome awaiting PGW retry")
	}
}

// TS 29.274 §7.6 ties a triggered response to its original command's
// socket and sequence. A restarted SGW can still receive the MME's
// outstanding response without re-issuing NAS beyond its dispatch budget.
func (g *Gateway) recoveredSubscribedOutcome(peer netip.AddrPort, reply gtpv2.Message) {
	if !g.allowedMME(peer.Addr()) {
		return
	}
	g.g5Life.RLock()
	defer g.g5Life.RUnlock()
	if g.g5Closed {
		return
	}
	key := commandKey{Peer: peer, Seq: reply.Header.SequenceNumber}
	r, ok := g.g5.byS11(key)
	if !ok || r.Phase != g5Triggered || !recentSubscribedCommand(r) {
		return
	}
	defer g.bearerProcedures.Lock(r.Binding.PDN)()
	defer g.mmeOwnership.RLock(uint64(r.Binding.S11.TEID))()
	r, ok = g.g5.byS11(key)
	if !ok || r.Phase != g5Triggered || !recentSubscribedCommand(r) {
		return
	}
	grant := storedSubscribedMessage(r.Grant)
	if grant != nil {
		g.completeSubscribedAccess(r, *grant, reply)
	}
}

// A positive or negative bearer context must refer to this same default
// bearer. A malformed response leaves the command recoverable.
func subscribedAccessOutcome(m gtpv2.Message, ebi, top uint8) (uint8, bool) {
	if len(gtpv2.FindAllIEs(m.IEs, gtpv2.IECause, 0)) != 1 || (top != gtpv2.CauseRequestAccepted && top < 64) {
		return 0, false
	}
	groups := gtpv2.FindAllIEs(m.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) == 0 {
		return top, top >= 64
	}
	if len(groups) != 1 {
		return 0, false
	}
	children, err := groups[0].Children()
	if err != nil {
		return 0, false
	}
	ids := gtpv2.FindAllIEs(children, gtpv2.IEEBI, 0)
	causes := gtpv2.FindAllIEs(children, gtpv2.IECause, 0)
	if len(ids) != 1 || len(causes) != 1 {
		return 0, false
	}
	got, err := ids[0].EBI()
	c, causeErr := causes[0].Cause()
	return c.Value, err == nil && got == ebi && causeErr == nil && (c.Value == top || (top >= 64 && c.Value >= 64))
}

func (g *Gateway) replaySubscribedTrigger(ctx context.Context, peer netip.AddrPort, m gtpv2.Message) (*gtpv2.Message, error) {
	if g.g5 == nil || !g.config.HSSSubscribedAPNAMBR {
		return nil, nil
	}
	g.g5Life.RLock()
	defer g.g5Life.RUnlock()
	if g.g5Closed {
		return nil, nil
	}
	r, ok := g.g5.byS5(commandKey{Peer: peer, Seq: m.Header.SequenceNumber})
	if !ok || r.Binding.S5.TEID != m.Header.TEID || !m.Header.HasTEID {
		return nil, nil
	}
	defer g.bearerProcedures.Lock(r.Binding.PDN)()
	defer g.mmeOwnership.RLock(uint64(r.Binding.S11.TEID))()
	r, ok = g.g5.byS11(r.S11Key)
	if !ok {
		return nil, nil
	}
	pdn, ok := g.store.Find(r.Binding.PDN)
	if !ok || g5Owner(pdn, r.Binding.EBI) != r.Binding || !pdn.Bearers[r.Binding.EBI].Default || !g.ownsPGWPeer(pdn, peer) {
		return nil, nil
	}
	if r.Phase == g5Terminal {
		if r.TriggerHash != subscribedHash(m) {
			return nil, nil
		}
		wire := r.Result
		if len(r.RejectedTrigger) != 0 {
			wire = r.RejectedTrigger
		}
		reply := storedSubscribedMessage(wire)
		if reply != nil && reply.Header.MessageType == gtpv2.MessageUpdateBearerResponse {
			return reply, nil
		}
		return nil, nil
	}
	if !recentSubscribedCommand(r) {
		return nil, nil
	}
	if r.Phase == g5Triggered && r.TriggerHash == subscribedHash(m) {
		g.applySubscribedAccess(ctx, r)
	} else if r.Phase == g5Pending {
		if failure := g.acceptSubscribedGrant(ctx, r, m); failure != nil {
			_ = g.s11.SendModifyOutcome(r.S11Key.Peer, *failure)
		}
	}
	return nil, nil
}

// Limit automatic restarts to the access transaction's lifetime. Later
// ambiguous transactions hold their PDN fence until the generation drains.
func recentSubscribedCommand(r g5Receipt) bool {
	age := time.Since(time.Unix(r.StartedAt, 0))
	return age >= 0 && age < gtptransport.DefaultRateS5Window
}

func (g *Gateway) recoverSubscribedCommands(ctx context.Context, recovered []g5Receipt) {
	// The original MME may be paging. An ordinary worker must still be able
	// to handle the Service Request while this command waits for NAS.
	jobs := make(chan g5Receipt, len(recovered))
	for _, r := range recovered {
		jobs <- r
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(g.config.ReconcileWorkers, len(recovered), max(1, g.config.Transport.MaxWorkers/2)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for r := range jobs {
				if ctx.Err() != nil {
					return
				}
				g.recoverSubscribedCommand(ctx, r)
			}
		}()
	}
	defer workers.Wait()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.pruneSubscribedCommands()
		}
	}
}

func (g *Gateway) recoverSubscribedCommand(ctx context.Context, r g5Receipt) {
	g.g5Life.RLock()
	defer g.g5Life.RUnlock()
	if g.g5Closed {
		return
	}
	defer g.bearerProcedures.Lock(r.Binding.PDN)()
	defer g.mmeOwnership.RLock(uint64(r.Binding.S11.TEID))()
	cur, ok := g.g5.byS11(r.S11Key)
	if !ok || !cur.active() || !cur.sameClaim(r) || cur.S5Key != r.S5Key || cur.StartedAt != r.StartedAt || !recentSubscribedCommand(cur) {
		return
	}
	s, exists := g.store.Find(cur.Binding.PDN)
	if !exists || !s.Bearers[cur.Binding.EBI].Default || g5Owner(s, cur.Binding.EBI) != cur.Binding || !g.ownsPGWPeer(s, cur.S5Key.Peer) {
		return
	}
	if failure := g.resumeSubscribed(ctx, cur); failure != nil {
		_ = g.s11.SendModifyOutcome(cur.S11Key.Peer, *failure)
	}
}

func (g *Gateway) pruneSubscribedCommands() {
	g.g5Life.RLock()
	defer g.g5Life.RUnlock()
	if g.g5Closed {
		return
	}
	before := g.g5.active()
	if err := g.g5.pruneOrphaned(g.store); err != nil {
		return
	}
	for _, r := range before {
		if after, ok := g.g5.byS11(r.S11Key); ok && after.Phase == g5Orphaned {
			g.s5.ReleaseSequence(r.S5Key.Peer, r.S5Key.Seq)
		}
	}
}
