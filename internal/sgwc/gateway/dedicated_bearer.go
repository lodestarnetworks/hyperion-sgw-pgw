package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type createBearerRequest struct {
	linkedEBI    uint8
	requestedEBI uint8
	contextIE    gtpv2.IE
	pgwUser      gtpv2.FTEID
	qos          gtpv2.BearerQoS
}

func (g *Gateway) createBearer(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	current, responseTEID, ok := g.s5Session(request)
	if !ok {
		g.reject("create-bearer", peer, "unknown or malformed S5-C tunnel")
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, responseTEID, gtpv2.CauseContextNotFound, 0)
	}
	parsed, cause, err := parseCreateBearerRequest(request)
	if err == nil {
		parsed.pgwUser = parsed.pgwUser.InFamily(g.config.SGWUCoreIP)
		if !parsed.pgwUser.UserAddress().IsValid() {
			cause, err = gtpv2.CauseMandatoryIEIncorrect, errors.New("PGW does not offer the S5-U transport family")
		}
	}
	if err != nil {
		g.reject("create-bearer", peer, "invalid PGW request: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, responseTEID, cause, parsed.requestedEBI)
	}
	defaultEPSBearer := defaultBearer(current)
	if !defaultEPSBearer.Default || parsed.linkedEBI != defaultEPSBearer.EBI {
		g.reject("create-bearer", peer, "linked EBI does not identify this PDN's default bearer")
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, responseTEID, gtpv2.CauseContextNotFound, parsed.requestedEBI)
	}

	defer g.bearerProcedures.Lock(current.ID)()
	defer g.mmeOwnership.RLock(uint64(current.S11Control.TEID))()
	state := g.holdState(current)
	defer state.unlock()
	current, found := g.store.FindByS5TEID(request.Header.TEID)
	if !found || current.ID != state.id {
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, responseTEID, gtpv2.CauseContextNotFound, parsed.requestedEBI)
	}
	if parsed.requestedEBI != 0 {
		if _, exists := current.Bearers[parsed.requestedEBI]; exists || g.ebiUsedOnS11(current.S11Control.TEID, parsed.requestedEBI, current.ID) {
			g.reject("create-bearer", peer, "requested EBI is already in use")
			return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.requestedEBI)
		}
	}

	accessTEID, err := g.ids.allocateTEID()
	if err != nil {
		g.reject("create-bearer", peer, "S1-U TEID allocation failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.requestedEBI)
	}
	coreTEID, err := g.ids.allocateTEID()
	if err != nil {
		g.ids.releaseTEIDs(accessTEID)
		g.reject("create-bearer", peer, "S5-U TEID allocation failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.requestedEBI)
	}
	committed := false
	defer func() {
		if !committed {
			g.ids.releaseTEIDs(accessTEID, coreTEID)
		}
	}()

	rules, err := allocateBearerRuleIDs(current)
	if err != nil {
		g.reject("create-bearer", peer, "PFCP rule allocation failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.requestedEBI)
	}
	userSession := pfcpSession(current)
	plan := pfcpclient.BearerPlan{
		Rules:           rules,
		AccessLocal:     pfcpclient.Tunnel{TEID: accessTEID, IP: g.accessIP(current)},
		CoreLocal:       pfcpclient.Tunnel{TEID: coreTEID, IP: g.coreIP(current)},
		CoreRemote:      pfcpclient.Tunnel{TEID: parsed.pgwUser.TEID, IP: parsed.pgwUser.UserAddress()},
		Guaranteed:      pfcpclient.Bitrate{Uplink: parsed.qos.UplinkGBR, Downlink: parsed.qos.DownlinkGBR},
		UplinkBitrate:   parsed.qos.UplinkMBR,
		DownlinkBitrate: parsed.qos.DownlinkMBR,
		QCI:             parsed.qos.QCI, ARP: parsed.qos.Priority,
		PreemptionCapable: parsed.qos.PreemptionCapable, PreemptionVulnerable: parsed.qos.PreemptionVulnerable,
	}
	opCtx, cancel := g.operationContext(parent)
	err = g.up.AddBearer(opCtx, &userSession, plan)
	cancel()
	if err != nil {
		g.reject("create-bearer", peer, "SGW-U rejected provisional bearer rules: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, parsed.requestedEBI)
	}
	provisional := true
	defer func() {
		if provisional {
			g.removeBearerRules(parent, current, rules, "create-bearer rollback")
		}
	}()

	toMME, err := g.createBearerForMME(request, current, parsed.contextIE, accessTEID)
	if err != nil {
		g.reject("create-bearer", peer, "could not build S11 request: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, parsed.requestedEBI)
	}
	mmePeer := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	opCtx, cancel = g.bearerOperationContext(parent)
	state.unlock()
	var mmeResponse gtpv2.Message
	if t := triggeredS11From(parent); t != nil {
		// Answering a Bearer Resource Command (TS 29.274 7.2.5, 7.6).
		toMME.Header.HasPriority, toMME.Header.MessagePriority = request.Header.HasPriority, request.Header.MessagePriority
		mmePeer, t.attempted = t.peer, true
		mmeResponse, err = g.s11.DoTriggeredCreateBearer(opCtx, mmePeer, t.sequence, toMME)
	} else {
		mmeResponse, err = g.s11.DoPatient(opCtx, mmePeer, toMME)
	}
	state.relock()
	cancel()
	if err != nil {
		g.reject("create-bearer", peer, "MME transaction failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, transportCause(err), parsed.requestedEBI)
	}
	// A Service Request may have modified the PDN while the MME paged the UE,
	// or the MME may have deleted it.
	latest, found := state.refresh()
	if !found {
		provisional = false // the SGW-U rules went with the PDN
		g.reject("create-bearer", peer, "PDN connection was deleted while the MME handled the bearer")
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseContextNotFound, parsed.requestedEBI)
	}
	current = latest
	userSession = pfcpSession(current)
	if _, err := g.acceptMMEResponseTEID(mmeResponse, current, "create-bearer", mmePeer); err != nil {
		g.reject("create-bearer", peer, err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.requestedEBI)
	}
	topCause, err := messageCause(mmeResponse)
	if err != nil {
		g.reject("create-bearer", peer, "MME response omitted a valid Cause")
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.requestedEBI)
	}
	if topCause != gtpv2.CauseRequestAccepted {
		g.reject("create-bearer", peer, fmt.Sprintf("MME rejected bearer with cause %d", topCause))
		return relayResponse(mmeResponse, gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID)
	}
	assignedEBI, enodeb, err := parseMMECreateBearerResponse(mmeResponse, parsed.requestedEBI)
	enodeb = enodeb.InFamily(g.config.SGWUAccessIP)
	if err == nil && !enodeb.UserAddress().IsValid() {
		err = errors.New("eNodeB does not offer the S1-U transport family")
	}
	if err != nil {
		g.reject("create-bearer", peer, "invalid accepted MME response: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.requestedEBI)
	}
	if _, exists := current.Bearers[assignedEBI]; exists || g.ebiUsedOnS11(current.S11Control.TEID, assignedEBI, current.ID) {
		g.bestEffortDeleteBearerFromMME(parent, current, assignedEBI)
		g.reject("create-bearer", peer, "MME assigned an EBI already used on this S11 context")
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseNoResourcesAvailable, assignedEBI)
	}

	response, err := createBearerForPGW(mmeResponse, current.PGWControl.TEID, coreTEID, g.coreIP(current), parsed.pgwUser)
	if err != nil {
		g.bestEffortDeleteBearerFromMME(parent, current, assignedEBI)
		g.reject("create-bearer", peer, "could not build S5-C response: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, assignedEBI)
	}
	opCtx, cancel = g.operationContext(parent)
	err = g.up.ActivateBearer(opCtx, &userSession, rules, pfcpclient.Tunnel{TEID: enodeb.TEID, IP: enodeb.UserAddress()})
	cancel()
	if err != nil {
		g.bestEffortDeleteBearerFromMME(parent, current, assignedEBI)
		g.reject("create-bearer", peer, "SGW-U downlink activation failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, assignedEBI)
	}

	updated, err := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
		candidate.Bearers[assignedEBI] = session.Bearer{
			EBI: assignedEBI, QCI: parsed.qos.QCI, ARP: parsed.qos.Priority,
			PreemptionCapable: parsed.qos.PreemptionCapable, PreemptionVulnerable: parsed.qos.PreemptionVulnerable,
			UplinkMBR: parsed.qos.UplinkMBR, DownlinkMBR: parsed.qos.DownlinkMBR,
			UplinkGBR: parsed.qos.UplinkGBR, DownlinkGBR: parsed.qos.DownlinkGBR,
			State:      session.BearerActive,
			ENBUser:    session.FTEID{TEID: enodeb.TEID, IP: enodeb.UserAddress()},
			SGWUAccess: session.FTEID{TEID: accessTEID, IP: g.accessIP(current)},
			SGWUCore:   session.FTEID{TEID: coreTEID, IP: g.coreIP(current)},
			PGWUser:    session.FTEID{TEID: parsed.pgwUser.TEID, IP: parsed.pgwUser.UserAddress()},
			Rules:      sessionRules(rules),
		}
		candidate.State = session.StateActive
		return nil
	})
	if err != nil {
		g.bestEffortDeleteBearerFromMME(parent, current, assignedEBI)
		g.reject("create-bearer", peer, "local bearer commit failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageCreateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, assignedEBI)
	}

	committed = true
	provisional = false
	g.counters.createBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "create-bearer", Peer: peer, Subscriber: updated.SubscriberKey, Message: fmt.Sprintf("dedicated bearer EBI %d activated", assignedEBI)})
	return response
}

// An already-owned aggregate can be declined without waiting for the MME's
// response. Recheck after locking in case a command was admitted in between.
func (g *Gateway) lockBearerUpdate(pdn uint64, request gtpv2.Message) (func(), bool) {
	_, aggregate := request.Find(gtpv2.IEAMBR, 0)
	if aggregate && g.g5.pendingPDN(pdn) {
		return nil, false
	}
	release := g.bearerProcedures.Lock(pdn)
	if aggregate && g.g5.pendingPDN(pdn) {
		release()
		return nil, false
	}
	return release, true
}

func (g *Gateway) updateBearer(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	arrived := time.Now()
	current, responseTEID, ok := g.s5Session(request)
	if !ok {
		g.reject("update-bearer", peer, "unknown or malformed S5-C tunnel")
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, responseTEID, gtpv2.CauseContextNotFound, 0)
	}
	contexts := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
	if len(contexts) > 1 {
		return g.updateBearerList(parent, peer, current, request, contexts)
	}
	if len(contexts) == 0 {
		g.reject("update-bearer", peer, "missing bearer context")
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, responseTEID, gtpv2.CauseMandatoryIEIncorrect, 0)
	}
	ebi, qos, hasQoS, err := parseUpdateContext(contexts[0])
	if err != nil {
		g.reject("update-bearer", peer, "invalid PGW request: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, responseTEID, gtpv2.CauseMandatoryIEIncorrect, ebi)
	}
	release, available := g.lockBearerUpdate(current.ID, request)
	if !available {
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseRequestRejected, 0)
	}
	defer release()
	defer g.mmeOwnership.RLock(uint64(current.S11Control.TEID))()
	state := g.holdState(current)
	defer state.unlock()
	current, ok = g.store.FindByS5TEID(request.Header.TEID)
	if !ok || current.ID != state.id {
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, responseTEID, gtpv2.CauseContextNotFound, ebi)
	}
	bearer, ok := current.Bearers[ebi]
	if !ok {
		g.reject("update-bearer", peer, "bearer EBI does not exist")
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseContextNotFound, ebi)
	}
	// Keep the normal dedicated bearer bounds. Only a default-EBI,
	// aggregate-only UBR can use the paged T3486 window.
	rateOnly := bearer.Default && !hasQoS && defaultRateUpdate(request)
	userSession := pfcpSession(current)
	rules := pfcpRules(bearer)
	qosUpdated := false
	if hasQoS {
		opCtx, cancel := g.operationContext(parent)
		err = g.up.UpdateBearerQoS(opCtx, &userSession, rules, qos.QCI, qos.Priority, qos.PreemptionCapable, qos.PreemptionVulnerable, qos.UplinkMBR, qos.DownlinkMBR, pfcpclient.Bitrate{Uplink: qos.UplinkGBR, Downlink: qos.DownlinkGBR})
		cancel()
		if err != nil {
			g.reject("update-bearer", peer, "SGW-U QoS update failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		qosUpdated = true
	}
	rollbackQoS := func() {
		if !qosUpdated {
			return
		}
		opCtx, cancel := g.operationContext(parent)
		_ = g.up.UpdateBearerQoS(opCtx, &userSession, rules, bearer.QCI, bearer.ARP, bearer.PreemptionCapable, bearer.PreemptionVulnerable, bearer.UplinkMBR, bearer.DownlinkMBR, pfcpclient.Bitrate{Uplink: bearer.UplinkGBR, Downlink: bearer.DownlinkGBR})
		cancel()
	}
	toMME := request.Clone()
	toMME.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: current.MMEControl.TEID}
	toMME.IEs = relayedIEs(toMME.IEs)
	mmePeer := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	var opCtx context.Context
	var cancel context.CancelFunc
	if rateOnly {
		// Include time spent waiting for this PDN's lock in the S11
		// boundary. Never start a NAS procedure with a truncated window.
		var admit bool
		opCtx, cancel, admit = gtptransport.DefaultRateS11Context(parent, arrived)
		if !admit {
			return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseRequestRejected, ebi)
		}
	} else {
		opCtx, cancel = g.bearerOperationContext(parent)
	}
	state.unlock()
	var mmeResponse gtpv2.Message
	if t := triggeredS11From(parent); t != nil {
		// Answering a Bearer Resource Command (TS 29.274 7.2.5, 7.6).
		toMME.Header.HasPriority, toMME.Header.MessagePriority = request.Header.HasPriority, request.Header.MessagePriority
		mmePeer, t.attempted = t.peer, true
		mmeResponse, err = g.s11.DoTriggeredUpdateBearer(opCtx, mmePeer, t.sequence, toMME)
	} else {
		mmeResponse, err = g.s11.DoPatient(opCtx, mmePeer, toMME)
	}
	state.relock()
	cancel()
	if latest, found := state.refresh(); !found {
		g.reject("update-bearer", peer, "PDN connection was deleted while the MME handled the update")
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseContextNotFound, ebi)
	} else {
		current = latest
	}
	if err != nil {
		rollbackQoS()
		g.reject("update-bearer", peer, "MME transaction failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, transportCause(err), ebi)
	}
	if _, err := g.acceptMMEResponseTEID(mmeResponse, current, "update-bearer", mmePeer); err != nil {
		rollbackQoS()
		g.reject("update-bearer", peer, err.Error())
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	}
	cause, err := messageCause(mmeResponse)
	if err != nil {
		rollbackQoS()
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	}
	if cause != gtpv2.CauseRequestAccepted {
		rollbackQoS()
		g.reject("update-bearer", peer, fmt.Sprintf("MME rejected bearer update with cause %d", cause))
		return relayResponse(mmeResponse, gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID)
	}
	// A successful message cause does not identify the affected bearer.
	// TS 29.274 tables 7.2.16-1/2 require its EBI and grouped result.
	if _, _, err := mmeResponse.AcceptedBearerContext(ebi); err != nil {
		rollbackQoS()
		g.reject("update-bearer", peer, err.Error())
		return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	}
	if hasQoS {
		_, err = g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
			updatedBearer, exists := candidate.Bearers[ebi]
			if !exists {
				return session.ErrNotFound
			}
			candidate.Bearers[ebi] = withBearerQoS(updatedBearer, qos)
			return nil
		})
		if err != nil {
			rollbackQoS()
			g.reject("update-bearer", peer, "local QoS commit failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
	}
	g.counters.updateBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "update-bearer", Peer: peer, Subscriber: current.SubscriberKey, Message: fmt.Sprintf("bearer EBI %d updated", ebi)})
	return relayResponse(mmeResponse, gtpv2.MessageUpdateBearerResponse, current.PGWControl.TEID)
}

func (g *Gateway) deleteBearer(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	return g.deleteBearerWithCommand(parent, peer, request, nil)
}

func (g *Gateway) deleteBearerWithCommand(parent context.Context, peer netip.AddrPort, request gtpv2.Message, command *commandOrigin) *gtpv2.Message {
	current, responseTEID, ok := g.s5Session(request)
	if !ok {
		g.reject("delete-bearer", peer, "unknown or malformed S5-C tunnel")
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, responseTEID, gtpv2.CauseContextNotFound, 0)
	}
	ebi, dedicated, err := parseDeleteBearerRequest(request)
	if err != nil {
		g.reject("delete-bearer", peer, "invalid PGW request: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, responseTEID, gtpv2.CauseMandatoryIEIncorrect, ebi)
	}
	if command == nil {
		defer g.bearerProcedures.Lock(current.ID)()
		defer g.mmeOwnership.RLock(uint64(current.S11Control.TEID))()
	}
	state := g.holdState(current)
	defer state.unlock()
	current, ok = g.store.FindByS5TEID(request.Header.TEID)
	if !ok || current.ID != state.id {
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, responseTEID, gtpv2.CauseContextNotFound, ebi)
	}
	bearer, ok := current.Bearers[ebi]
	if !ok || dedicated && bearer.Default || !dedicated && !bearer.Default {
		g.reject("delete-bearer", peer, "bearer does not match the requested deletion scope")
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseContextNotFound, ebi)
	}

	if command != nil && (!dedicated || !command.matches(current, bearer) || peer != g.pgwControlForAPN(current.APN)) {
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, responseTEID, gtpv2.CauseContextNotFound, command.ebi)
	}
	userSession := pfcpSession(current)
	rules := pfcpRules(bearer)
	removed := false
	if dedicated {
		opCtx, cancel := g.operationContext(parent)
		err = g.up.RemoveBearer(opCtx, &userSession, rules)
		cancel()
		if err != nil {
			g.reject("delete-bearer", peer, "SGW-U bearer removal failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		removed = true
	}
	rollback := func() {
		if removed && (command == nil || !command.uncertain) {
			g.restoreBearerRules(parent, current, bearer)
		}
	}
	if command != nil {
		b := binding(current.ID, bearer)
		if err := g.commands.setPending(command.key, &b); err != nil {
			rollback()
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		// A confirmed MME result and its local durable disposition below clear
		// the fence. A timeout or persistence failure keeps this scope silent.
		command.uncertain = true
	}
	resolve := func() bool {
		if command == nil {
			return true
		}
		if err := g.commands.setPending(command.key, nil); err != nil {
			return false
		}
		command.uncertain = false
		return true
	}
	toMME := request.Clone()
	toMME.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: current.MMEControl.TEID}
	toMME.IEs = relayedIEs(toMME.IEs)
	mmePeer := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	opCtx, cancel := g.bearerOperationContext(parent)
	state.unlock()
	var mmeResponse gtpv2.Message
	if command != nil {
		toMME.Header.HasPriority, toMME.Header.MessagePriority = request.Header.HasPriority, request.Header.MessagePriority
		mmePeer = command.key.Peer
		command.attempted = true
		mmeResponse, err = g.s11.DoTriggeredDeleteBearer(opCtx, mmePeer, command.key.Seq, toMME)
	} else if t := triggeredS11From(parent); t != nil {
		// Answering a Bearer Resource Command (TS 29.274 7.2.5, 7.6).
		toMME.Header.HasPriority, toMME.Header.MessagePriority = request.Header.HasPriority, request.Header.MessagePriority
		mmePeer, t.attempted = t.peer, true
		mmeResponse, err = g.s11.DoTriggeredDeleteBearer(opCtx, mmePeer, t.sequence, toMME)
	} else {
		mmeResponse, err = g.s11.DoPatient(opCtx, mmePeer, toMME)
	}
	state.relock()
	cancel()
	if latest, found := state.refresh(); !found {
		// The PDN, and with it this bearer, was released meanwhile.
		resolve()
		g.counters.deleteBearerAccepted.Add(1)
		return successResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, ebi)
	} else if _, exists := latest.Bearers[ebi]; !exists {
		resolve()
		g.counters.deleteBearerAccepted.Add(1)
		return successResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, ebi)
	} else {
		current = latest
		userSession = pfcpSession(current)
	}
	if err != nil {
		rollback()
		g.reject("delete-bearer", peer, "MME transaction failed: "+err.Error())
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, transportCause(err), ebi)
	}
	if _, err := g.acceptMMEResponseTEID(mmeResponse, current, "delete-bearer", mmePeer); err != nil {
		rollback()
		g.reject("delete-bearer", peer, err.Error())
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	}
	cause, err := messageCause(mmeResponse)
	if err != nil {
		rollback()
		return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
	}
	if cause != gtpv2.CauseRequestAccepted {
		if cause >= 64 {
			resolve()
		}
		rollback()
		g.reject("delete-bearer", peer, fmt.Sprintf("MME rejected bearer deletion with cause %d", cause))
		return relayResponse(mmeResponse, gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID)
	}
	if command != nil {
		if _, _, err := mmeResponse.AcceptedBearerContext(ebi); err != nil {
			rollback()
			g.reject("delete-bearer-command", mmePeer, "MME did not confirm the commanded bearer")
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseInvalidReplyFromPeer, ebi)
		}
	}

	if dedicated {
		_, err = g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
			delete(candidate.Bearers, ebi)
			return nil
		})
		if err != nil {
			rollback()
			g.reject("delete-bearer", peer, "local bearer deletion failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		resolve()
		g.paging.cancel(current.ID, ebi)
		g.ids.releaseTEIDs(bearer.SGWUAccess.TEID, bearer.SGWUCore.TEID)
	} else {
		opCtx, cancel = g.operationContext(parent)
		err = g.up.Delete(opCtx, userSession)
		cancel()
		if err != nil {
			g.reject("delete-bearer", peer, "SGW-U session deletion failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		if err := g.store.Delete(current.ID, current.Revision); err != nil {
			g.reject("delete-bearer", peer, "local PDN deletion failed: "+err.Error())
			return bearerFailureResponse(gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID, gtpv2.CauseSystemFailure, ebi)
		}
		g.paging.purgeSession(current.ID)
		g.releaseIDs(current)
	}
	g.counters.deleteBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "delete-bearer", Peer: peer, Subscriber: current.SubscriberKey, Message: fmt.Sprintf("bearer EBI %d deleted", ebi)})
	return relayResponse(mmeResponse, gtpv2.MessageDeleteBearerResponse, current.PGWControl.TEID)
}

func parseCreateBearerRequest(request gtpv2.Message) (createBearerRequest, uint8, error) {
	var out createBearerRequest
	linkedIE, ok := request.Find(gtpv2.IEEBI, 0)
	if !ok {
		return out, gtpv2.CauseMandatoryIEMissing, gtpv2.ErrMissingIE
	}
	var err error
	out.linkedEBI, err = linkedIE.EBI()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, err
	}
	contexts := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
	if len(contexts) != 1 {
		return out, gtpv2.CauseServiceNotSupported, fmt.Errorf("exactly one bearer context is supported per transaction, got %d", len(contexts))
	}
	out.contextIE = contexts[0]
	children, err := out.contextIE.Children()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, err
	}
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	userIE, userOK := gtpv2.FindIE(children, gtpv2.IEFTEID, 1)
	qosIE, qosOK := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
	tftIE, tftOK := gtpv2.FindIE(children, gtpv2.IEBearerTFT, 0)
	if !ebiOK || !userOK || !qosOK || !tftOK {
		return out, gtpv2.CauseMandatoryIEMissing, gtpv2.ErrMissingIE
	}
	if _, err := tftIE.BearerTFT(); err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, fmt.Errorf("invalid Bearer TFT: %w", err)
	}
	out.requestedEBI, err = ebiIE.EBIOrZero()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, err
	}
	out.pgwUser, err = userIE.FTEID()
	if err != nil || out.pgwUser.InterfaceType != gtpv2.InterfaceS5S8PGWGTPU || !out.pgwUser.UserAddress().IsValid() {
		return out, gtpv2.CauseMandatoryIEIncorrect, errors.New("invalid PGW S5-U F-TEID")
	}
	out.qos, err = qosIE.BearerQoSDetails()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, err
	}
	return out, 0, nil
}

func parseMMECreateBearerResponse(response gtpv2.Message, requestedEBI uint8) (uint8, gtpv2.FTEID, error) {
	contexts := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)
	if len(contexts) != 1 {
		return 0, gtpv2.FTEID{}, fmt.Errorf("bearer context count %d", len(contexts))
	}
	children, err := contexts[0].Children()
	if err != nil {
		return 0, gtpv2.FTEID{}, err
	}
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	causeIE, causeOK := gtpv2.FindIE(children, gtpv2.IECause, 0)
	enodebIE, enodebOK := gtpv2.FindIE(children, gtpv2.IEFTEID, 0)
	if !ebiOK || !causeOK || !enodebOK {
		return 0, gtpv2.FTEID{}, gtpv2.ErrMissingIE
	}
	ebi, err := ebiIE.EBI()
	if err != nil || requestedEBI != 0 && ebi != requestedEBI {
		return 0, gtpv2.FTEID{}, errors.New("MME returned an invalid EBI")
	}
	cause, err := causeIE.Cause()
	if err != nil || cause.Value != gtpv2.CauseRequestAccepted {
		return 0, gtpv2.FTEID{}, errors.New("MME did not accept the bearer context")
	}
	enodeb, err := enodebIE.FTEID()
	if err != nil || enodeb.InterfaceType != gtpv2.InterfaceS1UENodeBGTPU || !enodeb.UserAddress().IsValid() {
		return 0, gtpv2.FTEID{}, errors.New("invalid eNodeB S1-U F-TEID")
	}
	return ebi, enodeb, nil
}

// The common parser has already validated one bearer context and its EBI.
func defaultRateUpdate(request gtpv2.Message) bool {
	rates := gtpv2.FindAllIEs(request.IEs, gtpv2.IEAMBR, 0)
	if len(rates) != 1 {
		return false
	}
	_, _, err := rates[0].AMBR()
	if err != nil {
		return false
	}
	group, ok := request.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return false
	}
	children, err := group.Children()
	return err == nil && len(children) == 1 && children[0].Type == gtpv2.IEEBI && children[0].Instance == 0
}

func parseUpdateContext(group gtpv2.IE) (uint8, gtpv2.BearerQoS, bool, error) {
	children, err := group.Children()
	if err != nil {
		return 0, gtpv2.BearerQoS{}, false, err
	}
	return updateContextFields(children)
}

func updateContextFields(children []gtpv2.IE) (uint8, gtpv2.BearerQoS, bool, error) {
	ebiIE, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	if !ok {
		return 0, gtpv2.BearerQoS{}, false, gtpv2.ErrMissingIE
	}
	ebi, err := ebiIE.EBI()
	if err != nil {
		return 0, gtpv2.BearerQoS{}, false, err
	}
	qosIE, ok := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
	if !ok {
		return ebi, gtpv2.BearerQoS{}, false, nil
	}
	qos, err := qosIE.BearerQoSDetails()
	return ebi, qos, true, err
}

func parseDeleteBearerRequest(request gtpv2.Message) (uint8, bool, error) {
	linked, hasLinked := request.Find(gtpv2.IEEBI, 0)
	dedicated := gtpv2.FindAllIEs(request.IEs, gtpv2.IEEBI, 1)
	if hasLinked == (len(dedicated) > 0) || len(dedicated) > 1 {
		return 0, false, errors.New("request must identify exactly one default or dedicated bearer")
	}
	if hasLinked {
		ebi, err := linked.EBI()
		return ebi, false, err
	}
	ebi, err := dedicated[0].EBI()
	return ebi, true, err
}

func (g *Gateway) createBearerForMME(request gtpv2.Message, current session.Session, contextIE gtpv2.IE, accessTEID uint32) (gtpv2.Message, error) {
	children, err := contextIE.Children()
	if err != nil {
		return gtpv2.Message{}, err
	}
	sgwAccess, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, accessTEID, g.accessIP(current)))
	if err != nil {
		return gtpv2.Message{}, err
	}
	children = gtpv2.UpsertIE(children, sgwAccess)
	grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
	if err != nil {
		return gtpv2.Message{}, err
	}
	out := request.Clone()
	out.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: current.MMEControl.TEID}
	out.IEs = relayedIEs(gtpv2.RemoveIE(out.IEs, gtpv2.IEFTEID, 0))
	out.IEs = gtpv2.UpsertIE(out.IEs, grouped)
	return out, nil
}

func createBearerForPGW(response gtpv2.Message, pgwControlTEID, coreTEID uint32, coreIP netip.Addr, pgwUser gtpv2.FTEID) (*gtpv2.Message, error) {
	contextIE, ok := response.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return nil, gtpv2.ErrMissingIE
	}
	children, err := contextIE.Children()
	if err != nil {
		return nil, err
	}
	for instance := uint8(0); instance <= 3; instance++ {
		children = gtpv2.RemoveIE(children, gtpv2.IEFTEID, instance)
	}
	sgwCore, err := gtpv2.NewFTEIDIE(2, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPU, coreTEID, coreIP))
	if err != nil {
		return nil, err
	}
	pgwCore, err := gtpv2.NewFTEIDIE(3, pgwUser)
	if err != nil {
		return nil, err
	}
	children = append(children, sgwCore, pgwCore)
	grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
	if err != nil {
		return nil, err
	}
	out := response.Clone()
	out.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: pgwControlTEID}
	out.IEs = relayedIEs(gtpv2.RemoveIE(out.IEs, gtpv2.IEFTEID, 0))
	out.IEs = gtpv2.UpsertIE(out.IEs, grouped)
	return &out, nil
}

func (g *Gateway) s5Session(request gtpv2.Message) (session.Session, uint32, bool) {
	if !request.Header.HasTEID || request.Header.TEID == 0 {
		return session.Session{}, 0, false
	}
	current, ok := g.store.FindByS5TEID(request.Header.TEID)
	if !ok {
		return session.Session{}, 0, false
	}
	return current, current.PGWControl.TEID, true
}

func allocateBearerRuleIDs(current session.Session) (pfcpclient.RuleIDs, error) {
	usedPDR := make(map[uint16]bool)
	usedFAR := make(map[uint32]bool)
	usedQER := make(map[uint32]bool)
	usedURR := make(map[uint32]bool)
	for _, bearer := range current.Bearers {
		usedPDR[bearer.Rules.UplinkPDR], usedPDR[bearer.Rules.DownlinkPDR] = true, true
		usedFAR[bearer.Rules.UplinkFAR], usedFAR[bearer.Rules.DownlinkFAR] = true, true
		usedQER[bearer.Rules.QER] = true
		usedURR[bearer.Rules.URR] = true
	}
	// LTE permits at most eleven simultaneous EPS bearers, so this bounded scan
	// leaves ample room while keeping IDs deterministic and operator-readable.
	for slot := uint32(1); slot <= 255; slot++ {
		candidate := pfcpclient.RuleIDs{
			UplinkPDR: uint16(slot*2 + 1), DownlinkPDR: uint16(slot*2 + 2),
			UplinkFAR: slot*2 + 1, DownlinkFAR: slot*2 + 2, QER: slot + 1, URR: slot + 1,
		}
		if !usedPDR[candidate.UplinkPDR] && !usedPDR[candidate.DownlinkPDR] &&
			!usedFAR[candidate.UplinkFAR] && !usedFAR[candidate.DownlinkFAR] && !usedQER[candidate.QER] && !usedURR[candidate.URR] {
			return candidate, nil
		}
	}
	return pfcpclient.RuleIDs{}, errors.New("no PFCP bearer rule slot available")
}

func sessionRules(rules pfcpclient.RuleIDs) session.RuleIDs {
	return session.RuleIDs{
		UplinkPDR: rules.UplinkPDR, DownlinkPDR: rules.DownlinkPDR,
		UplinkFAR: rules.UplinkFAR, DownlinkFAR: rules.DownlinkFAR, QER: rules.QER, URR: rules.URR,
	}
}

func pfcpRules(bearer session.Bearer) pfcpclient.RuleIDs {
	rules := pfcpclient.RuleIDs{
		UplinkPDR: bearer.Rules.UplinkPDR, DownlinkPDR: bearer.Rules.DownlinkPDR,
		UplinkFAR: bearer.Rules.UplinkFAR, DownlinkFAR: bearer.Rules.DownlinkFAR, QER: bearer.Rules.QER, URR: bearer.Rules.URR,
	}
	if rules.URR == 0 && rules.QER != 0 {
		// WAL records written before URR support remain replayable. Rule IDs
		// were already bearer-scoped, so using the QER ID is collision-free.
		rules.URR = rules.QER
	}
	if bearer.Default && rules == (pfcpclient.RuleIDs{}) {
		return pfcpclient.DefaultRuleIDs
	}
	return rules
}

func (g *Gateway) ebiUsedOnS11(s11TEID uint32, ebi uint8, exceptSession uint64) bool {
	for _, candidate := range g.store.FindAllByS11TEID(s11TEID) {
		if candidate.ID == exceptSession {
			continue
		}
		if _, exists := candidate.Bearers[ebi]; exists {
			return true
		}
	}
	return false
}

func (g *Gateway) removeBearerRules(parent context.Context, current session.Session, rules pfcpclient.RuleIDs, procedure string) {
	userSession := pfcpSession(current)
	opCtx, cancel := g.operationContext(parent)
	err := g.up.RemoveBearer(opCtx, &userSession, rules)
	cancel()
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: procedure, Subscriber: current.SubscriberKey, Message: "could not remove provisional SGW-U rules: " + err.Error()})
	}
}

func (g *Gateway) restoreBearerRules(parent context.Context, current session.Session, bearer session.Bearer) {
	userSession := pfcpSession(current)
	rules := pfcpRules(bearer)
	plan := pfcpclient.BearerPlan{
		Rules:         rules,
		AccessLocal:   pfcpclient.Tunnel{TEID: bearer.SGWUAccess.TEID, IP: bearer.SGWUAccess.IP},
		CoreLocal:     pfcpclient.Tunnel{TEID: bearer.SGWUCore.TEID, IP: bearer.SGWUCore.IP},
		CoreRemote:    pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP},
		Guaranteed:    pfcpclient.Bitrate{Uplink: bearer.UplinkGBR, Downlink: bearer.DownlinkGBR},
		UplinkBitrate: bearer.UplinkMBR, DownlinkBitrate: bearer.DownlinkMBR,
		QCI: bearer.QCI, ARP: bearer.ARP,
		PreemptionCapable: bearer.PreemptionCapable, PreemptionVulnerable: bearer.PreemptionVulnerable,
	}
	opCtx, cancel := g.operationContext(parent)
	err := g.up.AddBearer(opCtx, &userSession, plan)
	cancel()
	if err == nil && bearer.State == session.BearerActive && bearer.ENBUser.TEID != 0 {
		opCtx, cancel = g.operationContext(parent)
		err = g.up.ActivateBearer(opCtx, &userSession, rules, pfcpclient.Tunnel{TEID: bearer.ENBUser.TEID, IP: bearer.ENBUser.IP})
		cancel()
	} else if err == nil && bearer.State == session.BearerIdle {
		opCtx, cancel = g.operationContext(parent)
		err = g.up.DeactivateBearer(opCtx, &userSession, rules)
		cancel()
	}
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "delete-bearer-rollback", Subscriber: current.SubscriberKey, Message: "could not restore SGW-U bearer rules: " + err.Error()})
	}
}

func (g *Gateway) bestEffortDeleteBearerFromMME(parent context.Context, current session.Session, ebi uint8) {
	ebiIE, err := gtpv2.NewEBIIE(ebi, 1)
	if err != nil {
		return
	}
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: current.MMEControl.TEID},
		IEs:    []gtpv2.IE{ebiIE},
	}
	opCtx, cancel := g.operationContext(parent)
	_, _ = g.s11.Do(opCtx, netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort), request)
	cancel()
}

func bearerFailureResponse(messageType uint8, teid uint32, cause uint8, ebi uint8) *gtpv2.Message {
	contextChildren := []gtpv2.IE{{Type: gtpv2.IEEBI, Value: []byte{ebi & 0x0f}}, gtpv2.NewCauseIE(cause, 0)}
	contextIE, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, contextChildren...)
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(cause, 0), contextIE},
	}
}
