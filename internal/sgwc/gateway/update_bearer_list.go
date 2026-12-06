package gateway

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.274 tables 7.2.15-1 and 7.2.16-1/2 describe a single transaction
// carrying modifications for several EBIs on the same PDN.
type bearerUpdate struct {
	ebi       uint8
	qos       gtpv2.BearerQoS
	hasQoS    bool
	forwarded bool
	cause     uint8
	result    gtpv2.IE
}

func (g *Gateway) updateBearerList(parent context.Context, peer netip.AddrPort, initial session.Session, request gtpv2.Message, groups []gtpv2.IE) *gtpv2.Message {
	decline := func(cause uint8, reason string) *gtpv2.Message {
		g.reject("update-bearer", peer, reason)
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerResponse, TEID: initial.PGWControl.TEID},
			IEs:    []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)},
		}
	}
	// The assigned LTE EBI range bounds both the list and the reply.
	if len(groups) > 11 {
		return decline(gtpv2.CauseMandatoryIEIncorrect, "too many bearer contexts on one PDN")
	}
	release, available := g.lockBearerUpdate(initial.ID, request)
	if !available {
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, initial.PGWControl.TEID, gtpv2.CauseRequestRejected, 0)
	}
	defer release()
	defer g.mmeOwnership.RLock(uint64(initial.S11Control.TEID))()
	state := g.holdState(initial)
	defer state.unlock()
	current, ok := state.refresh()
	if !ok || current.S5Control != initial.S5Control || !g.ownsPGWPeer(current, peer) {
		return decline(gtpv2.CauseContextNotFound, "PDN owner changed before update")
	}
	toMME := request.Clone()
	toMME.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: current.MMEControl.TEID}
	toMME.IEs = relayedIEs(gtpv2.RemoveIE(toMME.IEs, gtpv2.IEBearerContext, 0))
	updates := make([]bearerUpdate, len(groups))
	byEBI := make(map[uint8]*bearerUpdate, len(groups))
	forwarded := 0
	for i, group := range groups {
		children, err := group.Children()
		if err != nil {
			return decline(gtpv2.CauseMandatoryIEIncorrect, "invalid bearer context")
		}
		ebi, qos, hasQoS, err := updateContextFields(children)
		if err != nil || byEBI[ebi] != nil {
			return decline(gtpv2.CauseMandatoryIEIncorrect, "invalid or repeated EBI in bearer list")
		}
		if _, hasTFT := gtpv2.FindIE(children, gtpv2.IEBearerTFT, 0); !hasQoS && !hasTFT {
			return decline(gtpv2.CauseMandatoryIEIncorrect, "multiple contexts require bearer-specific QoS or TFT changes")
		}
		_, exists := current.Bearers[ebi]
		updates[i] = bearerUpdate{ebi: ebi, qos: qos, hasQoS: hasQoS, forwarded: exists, cause: gtpv2.CauseContextNotFound}
		byEBI[ebi] = &updates[i]
		if exists {
			forwarded++
			toMME.IEs = append(toMME.IEs, group)
		}
	}
	if forwarded == 0 {
		return decline(gtpv2.CauseContextNotFound, "no requested bearer belongs to this PDN")
	}
	mmePeer := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	state.unlock()
	ctx, cancel := g.bearerOperationContext(parent)
	mmeResponse, err := g.s11.DoPatient(ctx, mmePeer, toMME)
	cancel()
	state.relock()
	current, ok = state.refresh()
	if !ok {
		return decline(gtpv2.CauseContextNotFound, "PDN removed while waiting for MME")
	}
	if err != nil {
		return decline(transportCause(err), "MME update transaction failed")
	}
	cause, err := messageCause(mmeResponse)
	if err != nil || cause < gtpv2.CauseRequestAccepted {
		return decline(gtpv2.CauseInvalidReplyFromPeer, "invalid MME update result")
	}
	// TS 29.274 5.5.2: an MME missing the received control TEID
	// acknowledges the transaction with cause 64 and a zero tunnel ID.
	missingTunnel := cause == gtpv2.CauseContextNotFound && mmeResponse.Header.HasTEID && mmeResponse.Header.TEID == 0
	if !missingTunnel {
		if _, err := g.acceptMMEResponseTEID(mmeResponse, current, "update-bearer", mmePeer); err != nil {
			return decline(gtpv2.CauseInvalidReplyFromPeer, err.Error())
		}
	}
	response := relayResponse(mmeResponse, gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID)
	if cause != gtpv2.CauseRequestAccepted && cause != gtpv2.CauseRequestAcceptedPartially {
		if cause < 64 {
			return decline(gtpv2.CauseInvalidReplyFromPeer, "unexpected MME update cause")
		}
		g.reject("update-bearer", peer, fmt.Sprintf("MME rejected bearer list with cause %d", cause))
		return response // TS 29.274 6.1.1 permits message-level rejection alone.
	}
	if err := readUpdateResults(mmeResponse, byEBI, forwarded, cause); err != nil {
		return decline(gtpv2.CauseInvalidReplyFromPeer, err.Error())
	}
	// Each grouped result identifies one EBI, irrespective of reply ordering.
	// Change the worker only after a confirmed access-side acceptance.
	response.IEs = gtpv2.RemoveIE(response.IEs, gtpv2.IEBearerContext, 0)
	accepted := 0
	for i := range updates {
		u := &updates[i]
		if u.cause == gtpv2.CauseRequestAccepted && u.hasQoS {
			if c := g.commitGroupedQoS(parent, state, peer, u); c != gtpv2.CauseRequestAccepted {
				u.cause, u.result = c, gtpv2.IE{}
			}
		}
		if u.result.Type == 0 {
			ebi, _ := gtpv2.NewEBIIE(u.ebi, 0)
			u.result, _ = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(u.cause, 0))
		}
		response.IEs = append(response.IEs, u.result)
		if u.cause == gtpv2.CauseRequestAccepted {
			accepted++
		}
	}
	if _, present := state.refresh(); !present {
		return decline(gtpv2.CauseContextNotFound, "PDN removed while applying accepted updates")
	}
	switch {
	case accepted == 0:
		cause = updates[0].cause
		for _, u := range updates[1:] {
			if u.cause != cause {
				cause = gtpv2.CauseRequestRejected
				break
			}
		}
		g.reject("update-bearer", peer, "no bearer update accepted")
	case accepted < len(updates):
		cause = gtpv2.CauseRequestAcceptedPartially
		g.counters.updateBearerAccepted.Add(1)
	default:
		cause = gtpv2.CauseRequestAccepted
		g.counters.updateBearerAccepted.Add(1)
	}
	response.Upsert(gtpv2.NewCauseIE(cause, 0))
	return response
}

func readUpdateResults(reply gtpv2.Message, updates map[uint8]*bearerUpdate, forwarded int, messageCause uint8) error {
	groups := gtpv2.FindAllIEs(reply.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) != forwarded {
		return fmt.Errorf("received %d results for %d forwarded EBIs", len(groups), forwarded)
	}
	accepted := 0
	for _, group := range groups {
		children, err := group.Children()
		if err != nil {
			return err
		}
		// The existing interop profile accepts grouped EBI instance 0 or 1.
		ebis := append(gtpv2.FindAllIEs(children, gtpv2.IEEBI, 0), gtpv2.FindAllIEs(children, gtpv2.IEEBI, 1)...)
		causes := gtpv2.FindAllIEs(children, gtpv2.IECause, 0)
		if len(ebis) != 1 || len(ebis[0].Value) != 1 || len(causes) != 1 {
			return fmt.Errorf("missing unique EBI or cause in bearer result")
		}
		ebi, err := ebis[0].EBI()
		u := updates[ebi]
		if err != nil || u == nil || !u.forwarded || u.result.Type != 0 {
			return fmt.Errorf("unmatched or repeated bearer result")
		}
		c, err := causes[0].Cause()
		if err != nil || c.Value != gtpv2.CauseRequestAccepted && c.Value < 64 {
			return fmt.Errorf("unexpected bearer result cause")
		}
		u.cause, u.result = c.Value, group
		if c.Value == gtpv2.CauseRequestAccepted {
			accepted++
		}
	}
	if accepted == 0 || (messageCause == gtpv2.CauseRequestAccepted) != (accepted == forwarded) {
		return fmt.Errorf("inconsistent message and bearer results")
	}
	return nil
}

func withBearerQoS(b session.Bearer, q gtpv2.BearerQoS) session.Bearer {
	b.QCI, b.ARP = q.QCI, q.Priority
	b.PreemptionCapable, b.PreemptionVulnerable = q.PreemptionCapable, q.PreemptionVulnerable
	b.UplinkMBR, b.DownlinkMBR = q.UplinkMBR, q.DownlinkMBR
	b.UplinkGBR, b.DownlinkGBR = q.UplinkGBR, q.DownlinkGBR
	return b
}

func (g *Gateway) commitGroupedQoS(parent context.Context, state *stateHold, peer netip.AddrPort, u *bearerUpdate) uint8 {
	current, found := state.refresh()
	old, exists := current.Bearers[u.ebi]
	if !found || !exists {
		return gtpv2.CauseContextNotFound
	}
	desired := withBearerQoS(old, u.qos)
	up := pfcpSession(current)
	rules := pfcpRules(old)
	setWorker := func(b session.Bearer) error {
		state.unlock()
		defer state.relock()
		ctx, cancel := g.operationContext(parent)
		defer cancel()
		return g.up.UpdateBearerQoS(ctx, &up, rules, b.QCI, b.ARP, b.PreemptionCapable, b.PreemptionVulnerable, b.UplinkMBR, b.DownlinkMBR, pfcpclient.Bitrate{Uplink: b.UplinkGBR, Downlink: b.DownlinkGBR})
	}
	err := setWorker(desired)
	latest, found := state.refresh()
	b, exists := latest.Bearers[u.ebi]
	if !found || !exists {
		return gtpv2.CauseContextNotFound
	}
	if latest.PFCPControlSEID != current.PFCPControlSEID || latest.PFCPUserSEID != current.PFCPUserSEID || pfcpRules(b) != rules {
		return gtpv2.CauseSystemFailure
	}
	if err == nil {
		if b == withBearerQoS(b, u.qos) {
			return gtpv2.CauseRequestAccepted
		}
		_, err = g.store.Update(latest.ID, latest.Revision, func(candidate *session.Session) error {
			candidate.Bearers[u.ebi] = withBearerQoS(b, u.qos)
			return nil
		})
	}
	if err != nil {
		// An Sxa timeout may follow a successful worker write. Restore the
		// currently retained QoS even when the first reply was lost.
		if restoreErr := setWorker(b); restoreErr != nil {
			g.emit(Event{Severity: "error", Procedure: "update-bearer", Peer: peer, Message: fmt.Sprintf("EBI %d worker QoS restoration unconfirmed", u.ebi)})
		}
		return gtpv2.CauseSystemFailure
	}
	return gtpv2.CauseRequestAccepted
}
