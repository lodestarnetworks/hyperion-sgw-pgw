package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"slices"
	"strings"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type createRequest struct {
	imsi       string
	apn        string
	mmeControl gtpv2.FTEID
	ebi        uint8
	pdnType    uint8
	qos        gtpv2.BearerQoS
}

type pgwSession struct {
	control gtpv2.FTEID
	user    gtpv2.FTEID
}

type modifyBearerItem struct {
	wasIdle     bool
	clearAccess bool // EBI-only in Modify Access Bearers, TS 29.274 table 7.2.24-2
	access      session.FTEID

	ebi uint8
	// hasENodeB is false when the context only names the bearer, for example
	// after an idle-mode TAU with MME change: its S1-U state stays unchanged.
	hasENodeB bool
	enodeb    gtpv2.FTEID
	grouped   gtpv2.IE
	sessionID uint64
}

type modifyBearerGroup struct {
	current session.Session
	items   []modifyBearerItem
}

type modifyBearerActivation struct {
	current session.Session
	bearer  session.Bearer
}

type modifyBearerCommit struct {
	previous session.Session
	updated  session.Session
}

func (g *Gateway) createSession(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	parsed, cause, err := parseCreateRequest(peer, request)
	if err != nil {
		g.reject("create-session", peer, "invalid MME request: "+err.Error())
		reply := failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, cause, parsed.ebi)
		reply.IdentifyOffendingIE(err)
		return reply
	}
	apn, admitted := g.admittedAPN(parsed.apn)
	if !admitted {
		g.reject("create-session", peer, "APN has no configured PGW route")
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseMissingOrUnknownAPN, parsed.ebi)
	}
	parsed.apn = apn
	subscriber := g.subscriberKey(parsed.imsi)
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(subscriber))
	defer unlockSubscriber()
	pgwPeer := g.pgwControlForAPN(parsed.apn)
	admission, allowed := g.enterPGW(pgwPeer.Addr())
	if !allowed {
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	defer admission.leave()
	relocation, cause, err := g.parseSGWRelocation(request, &parsed)
	if err != nil {
		g.reject("create-session", peer, err.Error())
		reply := failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, cause, parsed.ebi)
		reply.IdentifyOffendingIE(err)
		return reply
	}
	if relocation != nil {
		if current, exists := g.store.FindByOwner(subscriber, parsed.apn); exists {
			unlock := g.locks.lock(current.ID)
			defer unlock()
			current, exists = g.store.Find(current.ID)
			if !exists || !relocation.matches(current, parsed, request.Header.TEID) {
				return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseRequestRejected, parsed.ebi)
			}
			return g.finishSGWRelocation(parent, peer, request, current, relocation, false)
		}
	} else {
		if request.Header.TEID == 0 {
			if err := g.purgeForInitialAttach(parent, peer, subscriber); err != nil {
				g.reject("create-session", peer, "stale UE context cleanup failed: "+err.Error())
				return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
			}
		}
		if err := g.replaceCreateCollision(parent, peer, subscriber, parsed.ebi, request.Header.TEID); err != nil {
			g.reject("create-session", peer, "colliding context cleanup failed: "+err.Error())
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
		}

		if existing := g.findOwner(subscriber, parsed.apn); existing {
			g.reject("create-session", peer, "subscriber/APN context already exists")
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
		}
	}

	allocated := make([]uint32, 0, 4)
	allocate := func() (uint32, error) {
		id, allocateErr := g.ids.allocateTEID()
		if allocateErr == nil {
			allocated = append(allocated, id)
		}
		return id, allocateErr
	}
	s11TEID := request.Header.TEID
	if s11TEID == 0 {
		s11TEID, err = allocate()
		if err != nil {
			return g.createResourceFailure(peer, parsed, err)
		}
	} else {
		existing, ok := g.store.FindByS11TEID(s11TEID)
		if !ok {
			g.reject("create-session", peer, "additional PDN references an unknown S11 context")
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseContextNotFound, parsed.ebi)
		}
		if existing.SubscriberKey != subscriber ||
			existing.MMEControl.TEID != parsed.mmeControl.TEID ||
			existing.MMEControl.IP.Unmap() != parsed.mmeControl.UserAddress().Unmap() ||
			existing.S11Control.IP.Unmap() != g.config.S11Advertise.Unmap() {
			g.reject("create-session", peer, "additional PDN does not own the referenced S11 context")
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseContextNotFound, parsed.ebi)
		}
	}
	s5TEID, err := allocate()
	if err != nil {
		g.ids.releaseTEIDs(allocated...)
		return g.createResourceFailure(peer, parsed, err)
	}
	accessTEID, err := allocate()
	if err != nil {
		g.ids.releaseTEIDs(allocated...)
		return g.createResourceFailure(peer, parsed, err)
	}
	coreTEID, err := allocate()
	if err != nil {
		g.ids.releaseTEIDs(allocated...)
		return g.createResourceFailure(peer, parsed, err)
	}
	cpSEID, err := g.ids.allocateSEID()
	if err != nil {
		g.ids.releaseTEIDs(allocated...)
		return g.createResourceFailure(peer, parsed, err)
	}
	committed := false
	defer func() {
		if !committed {
			g.ids.releaseTEIDs(allocated...)
			g.ids.releaseSEID(cpSEID)
		}
	}()

	if relocation != nil {
		current, err := g.prepareSGWRelocation(parent, subscriber, parsed, relocation, s11TEID, s5TEID, accessTEID, coreTEID, cpSEID, allocate)
		if err != nil {
			committed = errors.Is(err, errUnconfirmedTargetCleanup)
			g.reject("create-session", peer, "could not prepare SGW relocation: "+err.Error())
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
		}
		// The persisted target now owns these IDs independently of the S5 outcome.
		committed = true
		unlock := g.locks.lock(current.ID)
		defer unlock()
		return g.finishSGWRelocation(parent, peer, request, current, relocation, true)
	}

	// TS 23.214 clause 5.12.3: choose the SGW-U before its F-TEIDs are handed
	// to the PGW; they name it for the PDN connection's lifetime.
	plane, err := g.planes.choose(parsed.apn, locationOf(request))
	if err != nil {
		g.reject("create-session", peer, err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
	}
	sgwS5, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s5TEID, g.config.S5Advertise))
	sgwS5User, err := gtpv2.NewFTEIDIE(2, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPU, coreTEID, plane.CoreIP))
	if err != nil {
		g.reject("create-session", peer, "S5-U F-TEID construction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	bearerIE, ok := request.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseMandatoryIEMissing, parsed.ebi)
	}
	bearerChildren, err := bearerIE.Children()
	if err != nil {
		g.reject("create-session", peer, "default bearer construction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseMandatoryIEIncorrect, parsed.ebi)
	}
	bearerChildren = gtpv2.UpsertIE(bearerChildren, sgwS5User)
	s5Bearer, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bearerChildren...)
	if err != nil {
		g.reject("create-session", peer, "default bearer construction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	toPGW := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest},
		IEs:    s5CreateSessionIEs(request.IEs),
	}
	toPGW.Upsert(sgwS5)
	toPGW.Upsert(s5Bearer)
	// This SGW's own restart counter replaces the MME's (stripped above), so
	// the PGW can detect an SGW restart (TS 29.274 table 7.2.1-1).
	toPGW.Upsert(gtpv2.NewRecoveryIE(g.config.RecoveryCounter))
	g.createConnectionSets(request, &toPGW)
	opCtx, cancel := g.operationContext(parent)
	pgwResponse, err := g.s5.Do(opCtx, pgwPeer, toPGW)
	cancel()
	if err != nil {
		g.reject("create-session", peer, "PGW transaction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, transportCause(err), parsed.ebi)
	}
	// TS 23.007: check the PGW's restart counter in its response before this
	// PDN is committed. Otherwise the next Echo reports the change and purges
	// this new PDN together with the ones the PGW really lost.
	admission.leave()
	if err := g.observeRecovery(parent, 1, pgwPeer, pgwResponse); err != nil || !admission.resume(pgwResponse) {
		if err == nil {
			err = errors.New("PGW restart is awaiting completion")
		}
		if pgw, parseErr := parsePGWSessionResponse(pgwResponse, s5TEID, parsed.ebi, pgwPeer.Addr()); parseErr == nil && admission.safeToDelete(pgwResponse) {
			g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		}
		g.reject("create-session", peer, "PGW restart purge incomplete: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	topCause, err := messageCause(pgwResponse)
	if err != nil {
		g.reject("create-session", peer, "PGW response has no valid cause")
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}
	// 29.274 also accepts a PDN with a different IP family under causes
	// 18 (network preference) and 19 (single-address bearer).
	if topCause != gtpv2.CauseRequestAccepted && topCause != 18 && topCause != 19 {
		g.reject("create-session", peer, fmt.Sprintf("PGW rejected request with cause %d", topCause))
		return relayResponse(pgwResponse, gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID)
	}
	pgw, err := parsePGWSessionResponse(pgwResponse, s5TEID, parsed.ebi, pgwPeer.Addr())
	if err != nil {
		g.reject("create-session", peer, "invalid accepted PGW response: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}
	if !g.allowedPGWBinding(pgw.control.UserAddress()) {
		g.reject("create-session", peer, "advertised PGW control endpoint absent from S5-C allowlist")
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}
	pgw.user = pgw.user.InFamily(plane.CoreIP)
	if !pgw.user.UserAddress().IsValid() {
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}
	pdnType, err := negotiatedPDNType(parsed.pdnType, pgwResponse)
	if err != nil {
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		g.reject("create-session", peer, "invalid PGW address allocation: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}

	// The authorized default bearer from S5 must reach the SGW-U, the SGW
	// session and the MME together (TS 29.274 table 7.2.2-2).
	if err := applyPGWDefaultQoS(&parsed, pgwResponse); err != nil {
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		g.reject("create-session", peer, "invalid negotiated bearer QoS: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseInvalidReplyFromPeer, parsed.ebi)
	}
	pfcpPlan := pfcpclient.Establishment{
		CPSEID:        cpSEID,
		PDNType:       pdnType,
		AccessLocal:   pfcpclient.Tunnel{TEID: accessTEID, IP: plane.AccessIP},
		CoreLocal:     pfcpclient.Tunnel{TEID: coreTEID, IP: plane.CoreIP},
		CoreRemote:    pfcpclient.Tunnel{TEID: pgw.user.TEID, IP: pgw.user.UserAddress()},
		Guaranteed:    pfcpclient.Bitrate{Uplink: parsed.qos.UplinkGBR, Downlink: parsed.qos.DownlinkGBR},
		UplinkBitrate: parsed.qos.UplinkMBR, DownlinkBitrate: parsed.qos.DownlinkMBR,
		QCI: parsed.qos.QCI, ARP: parsed.qos.Priority,
		PreemptionCapable: parsed.qos.PreemptionCapable, PreemptionVulnerable: parsed.qos.PreemptionVulnerable,
	}
	opCtx, cancel = g.operationContext(parent)
	userSession, err := g.up.Establish(opCtx, pfcpPlan)
	cancel()
	if err != nil {
		g.reject("create-session", peer, "SGW-U session establishment failed: "+err.Error())
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}

	stored, err := g.store.Create(session.Session{
		SubscriberKey:   subscriber,
		APN:             parsed.apn,
		PDNType:         pdnType,
		State:           session.StatePending,
		MMEControl:      session.FTEID{TEID: parsed.mmeControl.TEID, IP: parsed.mmeControl.UserAddress()},
		S11Control:      session.FTEID{TEID: s11TEID, IP: g.config.S11Advertise},
		S5Control:       session.FTEID{TEID: s5TEID, IP: g.config.S5Advertise},
		PGWControl:      session.FTEID{TEID: pgw.control.TEID, IP: pgw.control.UserAddress()},
		PFCPControlSEID: userSession.CPSEID,
		PFCPUserSEID:    userSession.UPSEID,
		Bearers: map[uint8]session.Bearer{
			parsed.ebi: {
				EBI: parsed.ebi, QCI: parsed.qos.QCI, ARP: parsed.qos.Priority,
				PreemptionCapable: parsed.qos.PreemptionCapable, PreemptionVulnerable: parsed.qos.PreemptionVulnerable,
				UplinkMBR: parsed.qos.UplinkMBR, DownlinkMBR: parsed.qos.DownlinkMBR,
				UplinkGBR: parsed.qos.UplinkGBR, DownlinkGBR: parsed.qos.DownlinkGBR,
				Default:    true,
				State:      session.BearerPending,
				SGWUAccess: session.FTEID{TEID: accessTEID, IP: plane.AccessIP},
				SGWUCore:   session.FTEID{TEID: coreTEID, IP: plane.CoreIP},
				PGWUser:    session.FTEID{TEID: pgw.user.TEID, IP: pgw.user.UserAddress()},
				Rules: session.RuleIDs{
					UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1,
				},
			},
		},
	})
	if err != nil {
		opCtx, cancel = g.operationContext(parent)
		_ = g.up.Delete(opCtx, userSession)
		cancel()
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		g.reject("create-session", peer, "local session commit failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
	}

	response, err := g.createResponseForMME(pgwResponse, stored, parsed.ebi)
	if err != nil {
		opCtx, cancel = g.operationContext(parent)
		_ = g.up.Delete(opCtx, userSession)
		cancel()
		_ = g.store.Delete(stored.ID, stored.Revision)
		g.bestEffortDeletePGW(parent, pgwPeer, pgw.control, parsed.ebi)
		g.reject("create-session", peer, "MME response construction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	committed = true
	g.recordRelayed(stored.ID, request.IEs)
	g.recordCreateConnectionSets(stored.ID, request, pgwResponse, response)
	g.notifyChargingStarted(parsed, request, pgwResponse, stored)
	g.counters.createAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "create-session", Peer: peer, Subscriber: subscriber, Message: "default bearer created; downlink awaiting eNodeB F-TEID"})
	return response
}

// replaceCreateCollision implements the SGW collision rules in TS 29.274
// clause 7.2.1. A Create Session that collides on [IMSI, EBI] is a request for
// a new session, not a resource-exhaustion error. The old SGW-local PDN is
// removed when the header TEID is zero or the collision is with its default
// bearer; a non-zero-TEID collision with a dedicated bearer removes only that
// bearer. PGW collision handling remains the PGW's responsibility when the
// configured S5/S8 peer is unchanged.
func (g *Gateway) replaceCreateCollision(parent context.Context, peer netip.AddrPort, subscriber string, ebi uint8, headerTEID uint32) error {
	current, ok := g.store.FindBySubscriberAndEBI(subscriber, ebi)
	if !ok {
		return nil
	}
	unlock := g.locks.lock(current.ID)
	defer unlock()
	current, ok = g.store.Find(current.ID)
	if !ok {
		return nil
	}
	if current.Relocation == session.RelocationPrepared {
		return errors.New("SGW transfer awaiting PGW confirmation")
	}
	bearer, ok := current.Bearers[ebi]
	if !ok {
		return nil
	}

	userSession := pfcpSession(current)
	opCtx, cancel := g.operationContext(parent)
	if headerTEID == 0 || bearer.Default {
		err := g.up.Delete(opCtx, userSession)
		cancel()
		if err != nil {
			return fmt.Errorf("delete stale SGW-U PDN: %w", err)
		}
		if err := g.store.Delete(current.ID, current.Revision); err != nil {
			return fmt.Errorf("delete stale SGW-C PDN: %w", err)
		}
		g.paging.purgeSession(current.ID)
		g.releaseIDs(current)
		g.counters.createReplacements.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "create-session", Peer: peer, Subscriber: subscriber, Message: fmt.Sprintf("replaced colliding PDN context for EBI %d", ebi)})
		return nil
	}

	err := g.up.RemoveBearer(opCtx, &userSession, pfcpRules(bearer))
	cancel()
	if err != nil {
		return fmt.Errorf("delete stale SGW-U dedicated bearer: %w", err)
	}
	if _, err := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
		delete(candidate.Bearers, ebi)
		return nil
	}); err != nil {
		return fmt.Errorf("delete stale SGW-C dedicated bearer: %w", err)
	}
	g.paging.cancel(current.ID, ebi)
	g.ids.releaseTEIDs(bearer.SGWUAccess.TEID, bearer.SGWUCore.TEID)
	g.counters.createReplacements.Add(1)
	g.emit(Event{Severity: "warning", Procedure: "create-session", Peer: peer, Subscriber: subscriber, Message: fmt.Sprintf("replaced colliding dedicated bearer EBI %d", ebi)})
	return nil
}

func (g *Gateway) modifyBearer(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	knownMMETEID := func() uint32 {
		if control, ok := g.store.FindByS11TEID(request.Header.TEID); ok && control.MMEControl.IP.Unmap() == peer.Addr().Unmap() {
			return control.MMEControl.TEID
		}
		return 0
	}
	items, err := parseModifyBearers(request)
	if err == nil {
		for i := range items {
			if !items[i].hasENodeB {
				continue
			}
			items[i].enodeb = items[i].enodeb.InFamily(g.config.SGWUAccessIP)
			if !items[i].enodeb.UserAddress().IsValid() {
				err = errors.New("eNodeB does not offer the S1-U transport family")
				break
			}
		}
	}
	if err == nil {
		var sender gtpv2.FTEID
		var hasSender bool
		if sender, hasSender, err = parseModifyBearerSender(request, peer.Addr()); err == nil {
			return g.modifyBearerContext(parent, peer, request, items, sender, hasSender)
		}
	}
	g.reject("modify-bearer", peer, "invalid request: "+err.Error())
	return modifyBearerResponse(knownMMETEID(), gtpv2.CauseMandatoryIEIncorrect, items)
}

// modifyBearerContext applies one S11 Modify Bearer to the PDN connections of
// its S11 context. Bearer contexts that carry an eNodeB F-TEID switch their
// S1-U tunnel; contexts that only name the bearer keep their state.
func (g *Gateway) modifyBearerContext(parent context.Context, peer netip.AddrPort, request gtpv2.Message, items []modifyBearerItem, sender gtpv2.FTEID, hasSender bool) *gtpv2.Message {
	received := time.Now()
	ownerKey, ownerMME, ok := g.store.S11Owner(request.Header.TEID)
	if !ok {
		g.reject("modify-bearer", peer, "unknown S11 TEID")
		return modifyBearerResponse(0, gtpv2.CauseContextNotFound, items)
	}
	newMME := session.FTEID{TEID: sender.TEID, IP: sender.UserAddress()}
	peerIP := peer.Addr().Unmap()
	subscriber := subscriberLockKey(ownerKey)
	unlockSubscriber := g.subscriberLocks.lock(subscriber)
	if hasSender && sender.UserAddress() == peerIP && g.allowedMME(peerIP) {
		// TS 23.401 clause 5.3.3.1: finish bearer transactions addressed
		// to the old MME before transferring S11 ownership. Read the owner
		// under the subscriber lock, then drop that lock before waiting.
		// Ordinary Service Requests must pass while the MME is paging.
		if _, mme, found := g.store.S11Owner(request.Header.TEID); found && mme != newMME {
			unlockSubscriber()
			defer g.mmeOwnership.Lock(uint64(request.Header.TEID))()
			unlockSubscriber = g.subscriberLocks.lock(subscriber)
		}
	}
	defer unlockSubscriber()
	sessionIDs := g.store.SessionIDsByS11TEID(request.Header.TEID)
	if len(sessionIDs) == 0 {
		g.reject("modify-bearer", peer, "unknown S11 TEID")
		return modifyBearerResponse(0, gtpv2.CauseContextNotFound, items)
	}
	unlockSessions := g.locks.lockMany(sessionIDs)
	defer unlockSessions()
	owned := make([]session.Session, 0, len(sessionIDs))
	for _, id := range sessionIDs {
		current, found := g.store.Find(id)
		if !found || current.S11Control.TEID != request.Header.TEID || current.SubscriberKey != ownerKey {
			g.reject("modify-bearer", peer, "shared S11 context changed while processing request")
			return modifyBearerResponse(ownerMME.TEID, gtpv2.CauseContextNotFound, items)
		}
		owned = append(owned, current)
	}
	control := owned[len(owned)-1]
	responseTEID := control.MMEControl.TEID
	if !g.allowedMME(peerIP) {
		g.reject("modify-bearer", peer, "MME is outside the configured S11 peers")
		return modifyBearerResponse(0, gtpv2.CauseContextNotFound, items)
	}
	if hasSender && sender.UserAddress() != peerIP {
		g.reject("modify-bearer", peer, "Sender F-TEID does not belong to the requesting MME")
		return modifyBearerResponse(0, gtpv2.CauseMandatoryIEIncorrect, items)
	}
	if peerIP != control.MMEControl.IP.Unmap() && !hasSender {
		g.reject("modify-bearer", peer, "new MME did not supply its control F-TEID")
		return modifyBearerResponse(0, gtpv2.CauseContextNotFound, items)
	}
	relocating := hasSender && newMME != control.MMEControl
	if relocating {
		release, ok := g.enterRelocatingPGWs(owned)
		if !ok {
			return modifyBearerResponse(responseTEID, gtpv2.CauseSystemFailure, items)
		}
		defer release()
	}
	if relocating {
		responseTEID = newMME.TEID
	}

	accessOnly := request.Header.MessageType == gtpv2.MessageModifyAccessBearersRequest
	if accessOnly {
		if _, ok := g.mabrPeers.Load(peerIP); !ok {
			g.reject("modify-bearer", peer, "Modify Access Bearers is not negotiated for this MME")
			return modifyBearerResponse(responseTEID, gtpv2.CauseServiceNotSupported, items)
		}
		// A legacy/restored subscriber can have PDNs on another S11 tunnel.
		// The access-only procedure must represent the whole UE.
		incompleteUE := len(g.subscriberSessions(ownerKey)) != len(owned)
		if cause := g.accessModifyCause(request, owned, items, relocating || incompleteUE); cause != gtpv2.CauseRequestAccepted {
			g.reject("modify-bearer", peer, fmt.Sprintf("Modify Access Bearers preflight returned cause %d", cause))
			return modifyBearerResponse(responseTEID, cause, items)
		}
	}
	// Resolve every repeated Bearer Context before changing the user plane. An
	// MME commonly resumes all PDNs (for example internet and IMS) in one S11
	// request after UE idle, even though each PDN has an independent S5 tunnel.
	groups := make([]modifyBearerGroup, 0, len(owned))
	groupBySession := make(map[uint64]int, len(owned))
	var unknownEBIs []uint8
	for index := range items {
		var current session.Session
		found := false
		for _, candidate := range owned {
			if _, exists := candidate.Bearers[items[index].ebi]; exists {
				current, found = candidate, true
				break
			}
		}
		if !found {
			if relocating || accessOnly {
				g.reject("modify-bearer", peer, fmt.Sprintf("bearer EBI %d does not belong to the shared S11 context", items[index].ebi))
				return modifyBearerResponse(responseTEID, gtpv2.CauseContextNotFound, items)
			}
			// TS 29.274 clause 7.2.8: a bearer this SGW no longer has, such as
			// one of a PDN connection it released after an S5 path failure
			// while the MME was paging the UE, goes into Bearer Contexts
			// marked for removal with "Context not found" (session 0 below),
			// and the other PDN connections are still modified under cause #17.
			items[index].sessionID = 0
			unknownEBIs = append(unknownEBIs, items[index].ebi)
			continue
		}
		items[index].sessionID = current.ID
		items[index].wasIdle = current.State == session.StateIdle
		if accessOnly {
			items[index].access = current.Bearers[items[index].ebi].SGWUAccess
			items[index].clearAccess = !items[index].hasENodeB
		}
		item := items[index]
		if !item.hasENodeB && !item.clearAccess {
			continue
		}
		groupIndex, exists := groupBySession[current.ID]
		if !exists {
			groupIndex = len(groups)
			groupBySession[current.ID] = groupIndex
			groups = append(groups, modifyBearerGroup{current: current})
		}
		groups[groupIndex].items = append(groups[groupIndex].items, item)
	}
	if len(items) > 0 && len(unknownEBIs) == len(items) {
		g.reject("modify-bearer", peer, fmt.Sprintf("no bearer of the request belongs to the shared S11 context (EBIs %v)", unknownEBIs))
		return modifyBearerResponse(responseTEID, gtpv2.CauseContextNotFound, items)
	}

	activations := make([]modifyBearerActivation, 0, len(items))
	for _, group := range groups {
		for _, item := range group.items {
			bearer := group.current.Bearers[item.ebi]
			userSession := pfcpSession(group.current)
			target := pfcpclient.Tunnel{TEID: item.enodeb.TEID, IP: item.enodeb.UserAddress()}
			opCtx, cancel := g.operationContext(parent)
			var err error
			if item.clearAccess {
				if bearer.State != session.BearerIdle || bearer.ENBUser.TEID != 0 {
					err = g.up.DeactivateBearer(opCtx, &userSession, pfcpRules(bearer))
				}
			} else if pathSwitch(bearer, target) {
				// The old eNodeB still holds forwarded data: end the old path
				// with GTP-U End Marker (TS 23.401 clause 5.5.1.1.2).
				err = g.up.SwitchBearer(opCtx, &userSession, pfcpRules(bearer), target)
			} else {
				err = g.up.ActivateBearer(opCtx, &userSession, pfcpRules(bearer), target)
			}
			cancel()
			if err != nil {
				g.rollbackModifyBearerActivations(parent, activations)
				g.reject("modify-bearer", peer, fmt.Sprintf("SGW-U activation failed for EBI %d: %v", item.ebi, err))
				return modifyBearerResponse(responseTEID, gtpv2.CauseSystemFailure, items)
			}
			activations = append(activations, modifyBearerActivation{current: group.current, bearer: bearer})
		}
	}

	relayedSessions := make([]uint64, 0, len(groups))
	// TS 29.274 clause 7.2.8: when the PGW of one PDN connection fails, the
	// other PDN connections are still modified and the failed one's bearers
	// are reported as Bearer Contexts marked for removal, with cause #17
	// "Request accepted partially", so the UE keeps internet when only the
	// IMS PGW is down. An MME relocation stays all-or-nothing:
	// the S11 endpoint moves for every PDN connection together.
	failed := make(map[uint64]uint8)
	var lastFailure uint8
	var failures []string
	for _, group := range groups {
		if accessOnly || !g.relay.needsRelay(group.current.ID, request) {
			g.counters.modifyRelaysSkipped.Add(1)
			continue
		}
		cause, reason := g.relayModifyToPGW(parent, request, group)
		if cause == gtpv2.CauseRequestAccepted {
			relayedSessions = append(relayedSessions, group.current.ID)
			continue
		}
		if relocating {
			g.rollbackModifyBearerActivations(parent, activations)
			g.reject("modify-bearer", peer, reason)
			return modifyBearerResponse(responseTEID, cause, items)
		}
		failed[group.current.ID] = cause
		lastFailure = cause
		failures = append(failures, reason)
	}
	if len(failed) == len(groups) && len(failed) > 0 {
		g.rollbackModifyBearerActivations(parent, activations)
		g.reject("modify-bearer", peer, strings.Join(failures, "; "))
		return modifyBearerResponse(responseTEID, lastFailure, items)
	}
	if len(failed) > 0 {
		kept := make([]modifyBearerGroup, 0, len(groups)-len(failed))
		for _, group := range groups {
			if _, removed := failed[group.current.ID]; !removed {
				kept = append(kept, group)
			}
		}
		keptActivations := make([]modifyBearerActivation, 0, len(activations))
		removedActivations := make([]modifyBearerActivation, 0, len(activations))
		for _, activation := range activations {
			if _, removed := failed[activation.current.ID]; removed {
				removedActivations = append(removedActivations, activation)
			} else {
				keptActivations = append(keptActivations, activation)
			}
		}
		g.rollbackModifyBearerActivations(parent, removedActivations)
		groups, activations = kept, keptActivations
	}

	if relocating {
		paths := make(map[uint8]session.FTEID)
		for _, item := range items {
			if item.hasENodeB {
				paths[item.ebi] = session.FTEID{TEID: item.enodeb.TEID, IP: item.enodeb.UserAddress()}
			}
		}
		if err := g.store.RelocateMME(owned, newMME, paths); err != nil {
			g.rollbackModifyBearerActivations(parent, activations)
			g.reject("modify-bearer", peer, "durable S11 relocation failed: "+err.Error())
			return modifyBearerResponse(responseTEID, gtpv2.CauseSystemFailure, items)
		}
		g.counters.mmeRelocations.Add(1)
		if g.mmeDelay != nil {
			g.mmeDelay.wake()
		}
		g.emit(Event{Severity: "info", Procedure: "modify-bearer", Peer: peer, Subscriber: control.SubscriberKey, Message: fmt.Sprintf("moved S11 control endpoint for %d PDN connection(s)", len(owned))})
	} else if err := g.commitModifyBearerGroups(groups); err != nil {
		g.rollbackModifyBearerActivations(parent, activations)
		g.reject("modify-bearer", peer, "local multi-PDN state update failed: "+err.Error())
		return modifyBearerResponse(responseTEID, gtpv2.CauseSystemFailure, items)
	}

	for _, id := range relayedSessions {
		g.recordRelayed(id, request.IEs)
	}
	g.notifyChargingLocation(request, groups)
	activated := 0
	resumedIdle := false
	observedAt := time.Now()
	for _, item := range items {
		if _, removed := failed[item.sessionID]; item.hasENodeB && !removed && item.sessionID != 0 {
			activated++
			resumedIdle = resumedIdle || item.wasIdle
			g.paging.observe(item.sessionID, item.ebi, item.enodeb.UserAddress(), observedAt)
		}
	}
	if relocating || activated > 0 {
		// TS 23.401 clause 5.3.4.3: only the new MME can page after
		// relocation, even when the TAU did not activate any bearer.
		// An ordinary access activation also ends the paging episode.
		g.ddn.forget(request.Header.TEID)
	}
	if relocating {
		// DDNs the old MME accepted, or deferred during this TAU or handover,
		// still wait for a user plane: re-send them to the new MME, after this
		// response (TS 23.401 clause 5.3.4.3).
		if pending := g.paging.pendingFor(owned); len(pending) > 0 {
			g.emit(Event{Severity: "info", Procedure: "modify-bearer", Peer: peer, Subscriber: control.SubscriberKey,
				Message: fmt.Sprintf("re-sending %d pending Downlink Data Notification(s) to the new MME", len(pending))})
			g.afterResponse(parent, func() { g.resendDownlinkNotifications(parent, pending) })
		}
	}
	g.counters.modifyAccepted.Add(1)
	if len(failed) > 0 || len(unknownEBIs) > 0 {
		g.counters.modifyPartial.Add(1)
		if len(unknownEBIs) > 0 {
			failures = append(failures, fmt.Sprintf("EBIs %v have no PDN connection here", unknownEBIs))
		}
		g.emit(Event{
			Severity: "error", Procedure: "modify-bearer", Peer: peer, Subscriber: control.SubscriberKey,
			Message: fmt.Sprintf("reactivated %d bearer(s) across %d PDN context(s); %d PDN context(s) and %d unknown bearer(s) marked for removal: %s",
				activated, len(groups), len(failed), len(unknownEBIs), strings.Join(failures, "; ")),
		})
		marked := make(map[uint64]uint8, len(failed)+1)
		for id, cause := range failed {
			marked[id] = cause
		}
		if len(unknownEBIs) > 0 {
			marked[0] = gtpv2.CauseContextNotFound
		}
		return modifyBearerPartialResponse(responseTEID, items, marked)
	}
	g.emit(Event{
		Severity: "info", Procedure: "modify-bearer", Peer: peer, Subscriber: control.SubscriberKey,
		Message: fmt.Sprintf("reactivated %d bearer(s) across %d PDN context(s)", activated, len(groups)),
	})
	if g.mmeDelay != nil && !relocating && resumedIdle {
		g.mmeDelay.learn(peerIP, request, received)
	}
	return modifyBearerResponse(responseTEID, gtpv2.CauseRequestAccepted, items)
}

// relayModifyToPGW sends one PDN connection's share of a Modify Bearer to its
// PGW. It returns CauseRequestAccepted, or the cause and the reason it failed.
func (g *Gateway) relayModifyToPGW(parent context.Context, request gtpv2.Message, group modifyBearerGroup) (uint8, string) {
	toPGW, err := modifyBearerRequestForPGW(request, group)
	if err != nil {
		return gtpv2.CauseSystemFailure, "could not construct per-PDN S5 request: " + err.Error()
	}
	opCtx, cancel := g.operationContext(parent)
	pgwResponse, err := g.s5.Do(opCtx, g.pgwControlForAPN(group.current.APN), toPGW)
	cancel()
	if err != nil {
		return transportCause(err), fmt.Sprintf("PGW transaction failed for APN %q: %v", group.current.APN, err)
	}
	if pgwResponse.Header.TEID != group.current.S5Control.TEID {
		return gtpv2.CauseInvalidReplyFromPeer, fmt.Sprintf("PGW for APN %q replied on the wrong S5 tunnel", group.current.APN)
	}
	cause, err := modifyBearerResponseCause(pgwResponse, group.items)
	if err != nil {
		return gtpv2.CauseInvalidReplyFromPeer, fmt.Sprintf("invalid PGW response for APN %q: %v", group.current.APN, err)
	}
	if cause != gtpv2.CauseRequestAccepted {
		return cause, fmt.Sprintf("PGW for APN %q rejected request with cause %d", group.current.APN, cause)
	}
	return gtpv2.CauseRequestAccepted, ""
}

// modifyBearerPartialResponse answers with cause #17. Bearers of PDN
// connections whose PGW failed go into Bearer Contexts marked for removal
// (instance 1) with the PGW's cause; the rest are Bearer Contexts modified
// (TS 29.274 clause 7.2.8, Table 7.2.8-1).
func modifyBearerPartialResponse(teid uint32, items []modifyBearerItem, failed map[uint64]uint8) *gtpv2.Message {
	ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAcceptedPartially, 0)}
	seen := make(map[uint8]struct{}, len(items))
	for _, item := range items {
		if item.ebi < 5 || item.ebi > 15 {
			continue
		}
		if _, duplicate := seen[item.ebi]; duplicate {
			continue
		}
		seen[item.ebi] = struct{}{}
		ebiIE, err := gtpv2.NewEBIIE(item.ebi, 0)
		if err != nil {
			continue
		}
		cause, instance := uint8(gtpv2.CauseRequestAccepted), uint8(0)
		if failure, removed := failed[item.sessionID]; removed {
			cause, instance = failure, 1
		}
		if grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, instance, ebiIE, gtpv2.NewCauseIE(cause, 0)); err == nil {
			ies = append(ies, grouped)
		}
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse, TEID: teid},
		IEs:    ies,
	}
}

// afterResponse runs fn once the response to the S11 request being handled
// has been sent. Outside a transport handler it runs fn in a new goroutine.
func (g *Gateway) afterResponse(ctx context.Context, fn func()) {
	if !gtptransport.AfterResponse(ctx, fn) {
		go fn()
	}
}

func (g *Gateway) commitModifyBearerGroups(groups []modifyBearerGroup) error {
	committed := make([]modifyBearerCommit, 0, len(groups))
	for _, group := range groups {
		updated, updateErr := g.store.Update(group.current.ID, group.current.Revision, func(candidate *session.Session) error {
			for _, item := range group.items {
				updatedBearer, exists := candidate.Bearers[item.ebi]
				if !exists {
					return session.ErrNotFound
				}
				updatedBearer.ENBUser = session.FTEID{TEID: item.enodeb.TEID, IP: item.enodeb.UserAddress()}
				updatedBearer.State = session.BearerActive
				if item.clearAccess {
					updatedBearer.ENBUser = session.FTEID{}
					updatedBearer.State = session.BearerIdle
				}
				candidate.Bearers[item.ebi] = updatedBearer
			}
			candidate.State = session.StateIdle
			for _, bearer := range candidate.Bearers {
				if bearer.State == session.BearerActive {
					candidate.State = session.StateActive
					break
				}
			}
			return nil
		})
		if updateErr != nil {
			g.rollbackModifyBearerState(committed)
			return updateErr
		}
		committed = append(committed, modifyBearerCommit{previous: group.current, updated: updated})
	}

	return nil
}

func (g *Gateway) releaseAccessBearers(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		g.reject("release-access-bearers", peer, "unknown S11 TEID")
		return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	control := contexts[len(contexts)-1]
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(control.SubscriberKey))
	defer unlockSubscriber()
	contexts = g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	control = contexts[len(contexts)-1]
	if peer.Addr().Unmap() != control.MMEControl.IP.Unmap() {
		g.reject("release-access-bearers", peer, "MME does not own S11 context")
		return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, gtpv2.CauseContextNotFound, 0)
	}

	deactivated := make([]session.Session, 0, len(contexts))
	for _, candidate := range contexts {
		unlock := g.locks.lock(candidate.ID)
		current, ok := g.store.Find(candidate.ID)
		if !ok {
			unlock()
			g.reactivateDownlinks(parent, deactivated)
			return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, gtpv2.CauseSystemFailure, 0)
		}
		userSession := pfcpSession(current)
		ruleSets := make([]pfcpclient.RuleIDs, 0, len(current.Bearers))
		for _, bearer := range current.Bearers {
			ruleSets = append(ruleSets, pfcpRules(bearer))
		}
		if g.mmeDelay != nil {
			g.applyMMEDelay(parent, current)
		}
		opCtx, cancel := g.operationContext(parent)
		err := g.deactivateBearers(opCtx, &userSession, ruleSets)
		cancel()
		unlock()
		if err != nil {
			// Part of the PDN may already be buffering: restore all of it.
			g.reactivateDownlinks(parent, []session.Session{current})
			g.reactivateDownlinks(parent, deactivated)
			g.reject("release-access-bearers", peer, "SGW-U downlink deactivation failed: "+err.Error())
			return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, gtpv2.CauseSystemFailure, 0)
		}
		deactivated = append(deactivated, current)
	}

	// Publish the idle sessions and their paging boundary together to DDN
	// workers, which acquire the same per-session locks.
	unlockIdle := g.locks.lockMany(g.store.SessionIDsByS11TEID(request.Header.TEID))
	for _, current := range deactivated {
		latest, ok := g.store.Find(current.ID)
		if !ok {
			unlockIdle()
			g.reactivateDownlinks(parent, deactivated)
			return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, gtpv2.CauseSystemFailure, 0)
		}
		_, err := g.store.Update(latest.ID, latest.Revision, func(candidate *session.Session) error {
			candidate.State = session.StateIdle
			for ebi, bearer := range candidate.Bearers {
				bearer.State = session.BearerIdle
				bearer.ENBUser = session.FTEID{}
				candidate.Bearers[ebi] = bearer
			}
			return nil
		})
		if err != nil {
			unlockIdle()
			g.reactivateDownlinks(parent, deactivated)
			g.reject("release-access-bearers", peer, "local multi-PDN state update failed: "+err.Error())
			return failureResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, gtpv2.CauseSystemFailure, 0)
		}
	}
	// A new ECM-IDLE period starts a new buffering episode.
	if g.paging != nil {
		for _, current := range contexts {
			g.paging.purgeSession(current.ID)
		}
	}
	g.ddn.released(request.Header.TEID, request.Header.SequenceNumber)
	unlockIdle()
	g.counters.releaseAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "release-access-bearers", Peer: peer, Subscriber: control.SubscriberKey, Message: fmt.Sprintf("access tunnels released for %d PDN context(s); core sessions retained", len(contexts))})
	return successResponse(gtpv2.MessageReleaseAccessBearersResponse, control.MMEControl.TEID, 0)
}

func (g *Gateway) deleteSession(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	ownerKey, ownerMME, ok := g.store.S11Owner(request.Header.TEID)
	if !ok {
		g.reject("delete-session", peer, "unknown S11 TEID")
		return failureResponse(gtpv2.MessageDeleteSessionResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	deleteEBI, hasDeleteEBI, err := parseDeleteSessionEBI(request)
	if err != nil {
		g.reject("delete-session", peer, "invalid linked bearer EBI: "+err.Error())
		return failureResponse(gtpv2.MessageDeleteSessionResponse, ownerMME.TEID, gtpv2.CauseMandatoryIEIncorrect, 0)
	}
	scope, err := parseDeleteScope(request)
	if err != nil {
		g.reject("delete-session", peer, "invalid Indication flags: "+err.Error())
		return failureResponse(gtpv2.MessageDeleteSessionResponse, ownerMME.TEID, gtpv2.CauseMandatoryIEIncorrect, 0)
	}
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(ownerKey))
	defer unlockSubscriber()
	// TS 29.274 section 7.2.9: the Scope Indication releases all PDNs,
	// otherwise select the LBI owner or the latest control context. Take
	// only IDs before procedure locking; copy bearer data once, after locking.
	var ids []uint64
	if scope.all {
		ids = g.store.SessionIDsByS11TEID(request.Header.TEID)
	} else if id, found := g.store.S11SessionID(request.Header.TEID, deleteEBI); found {
		ids = []uint64{id}
	}
	if len(ids) == 0 {
		if hasDeleteEBI && !scope.all {
			if subscriber, mme, found := g.store.S11Owner(request.Header.TEID); found && subscriber == ownerKey {
				g.reject("delete-session", peer, "linked bearer does not belong to the S11 context")
				return failureResponse(gtpv2.MessageDeleteSessionResponse, mme.TEID, gtpv2.CauseContextNotFound, deleteEBI)
			}
		}
		return failureResponse(gtpv2.MessageDeleteSessionResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	unlock := g.locks.lockMany(ids)
	defer unlock()
	targets := make([]session.Session, 0, len(ids))
	for _, id := range ids {
		current, ok := g.store.Find(id)
		if !ok || current.S11Control.TEID != request.Header.TEID || current.SubscriberKey != ownerKey || peer.Addr().Unmap() != current.MMEControl.IP.Unmap() {
			return failureResponse(gtpv2.MessageDeleteSessionResponse, 0, gtpv2.CauseContextNotFound, 0)
		}
		if hasDeleteEBI && !scope.all {
			if _, owns := current.Bearers[deleteEBI]; !owns {
				return failureResponse(gtpv2.MessageDeleteSessionResponse, current.MMEControl.TEID, gtpv2.CauseContextNotFound, deleteEBI)
			}
		}
		if scope.forward && current.Relocation == session.RelocationPrepared {
			return failureResponse(gtpv2.MessageDeleteSessionResponse, current.MMEControl.TEID, gtpv2.CauseTemporarilyRejectedHandover, 0)
		}
		targets = append(targets, current)
	}

	// The MME deletes its own context whatever this response says, so the SGW
	// releases its state even when the PGW leg fails; keeping it would only
	// leak the session (TS 23.401 clause 5.3.8). The first PGW failure cause
	// is still reported to the MME.
	responseTEID := targets[0].MMEControl.TEID
	cause := gtpv2.CauseRequestAccepted
	var relay *gtpv2.Message
	var releaseFailures []string
	for _, current := range targets {
		var pgwResponse *gtpv2.Message
		pgwCause := gtpv2.CauseRequestAccepted
		if scope.forward {
			pgwResponse, pgwCause = g.deleteAtPGW(parent, peer, request, current, scope.all)
		}
		if err := g.releasePDN(parent, current); err != nil {
			// Keep going: the MME drops its context whatever this response
			// says, so stopping here would strand every remaining PDN
			// connection at the SGW and, without OI relaying, at the PGW
			//. The failed one stays stored for a later cleanup
			// (re-attach collision, restart purge).
			releaseFailures = append(releaseFailures, fmt.Sprintf("APN %q: %v", current.APN, err))
			continue
		}
		if cause == gtpv2.CauseRequestAccepted {
			cause = pgwCause
		}
		if len(targets) == 1 {
			relay = pgwResponse
		}
	}
	if len(releaseFailures) > 0 {
		g.reject("delete-session", peer, fmt.Sprintf("released %d of %d PDN connection(s); failed: %s",
			len(targets)-len(releaseFailures), len(targets), strings.Join(releaseFailures, "; ")))
		return failureResponse(gtpv2.MessageDeleteSessionResponse, responseTEID, gtpv2.CauseSystemFailure, 0)
	}
	g.counters.deleteAccepted.Add(1)
	message := fmt.Sprintf("control and user-plane contexts deleted for %d PDN connection(s)", len(targets))
	if !scope.forward {
		message += "; PGW not contacted because the Operation Indication flag is not set"
	}
	g.emit(Event{Severity: "info", Procedure: "delete-session", Peer: peer, Subscriber: targets[0].SubscriberKey, Message: message})
	if relay != nil {
		return relayResponse(*relay, gtpv2.MessageDeleteSessionResponse, responseTEID)
	}
	return failureResponse(gtpv2.MessageDeleteSessionResponse, responseTEID, cause, 0)
}

// deleteScope holds the Delete Session Request Indication flags that decide
// which PDN connections are released and whether the PGW is told (TS 29.274
// clauses 7.2.9.1 and 8.12).
type deleteScope struct {
	forward bool // OI: relay the deletion to the PGW.
	all     bool // SI: release every PDN connection on the S11 context.
}

// Indication flag positions (TS 29.274 clause 8.12): OI is bit 4 of the first
// octet and SI is bit 2 of the second.
const (
	indicationOperationMask = 0x08
	indicationScopeMask     = 0x02
)

// parseDeleteScope reads OI and SI. An absent Indication IE keeps the earlier
// behaviour of relaying the deletion, because some MMEs omit the IE on a plain
// detach and dropping those would strand the PDN at the PGW. When the IE is
// present its OI bit is authoritative. The old SGW in a TAU or handover with
// SGW change receives OI=0 and must not delete the PDN that the new SGW has
// just taken over.
func parseDeleteScope(request gtpv2.Message) (deleteScope, error) {
	ie, ok := request.Find(gtpv2.IEIndication, 0)
	if !ok {
		return deleteScope{forward: true}, nil
	}
	if len(ie.Value) == 0 {
		return deleteScope{}, errors.New("empty Indication IE")
	}
	scope := deleteScope{forward: ie.Value[0]&indicationOperationMask != 0}
	if len(ie.Value) > 1 {
		scope.all = ie.Value[1]&indicationScopeMask != 0
	}
	return scope, nil
}

// deleteAtPGW relays an S11 Delete Session for one PDN connection to its PGW.
// It returns the PGW response to relay to the MME (nil when the SGW answers
// itself) and the cause to report. A PGW that no longer knows the PDN (#64)
// counts as success because the deletion goal is already met.
func (g *Gateway) deleteAtPGW(parent context.Context, peer netip.AddrPort, request gtpv2.Message, current session.Session, setLinkedEBI bool) (*gtpv2.Message, uint8) {
	toPGW := request.Clone()
	toPGW.Header = gtpv2.Header{
		Version: gtpv2.Version, HasTEID: true,
		MessageType: gtpv2.MessageDeleteSessionRequest, TEID: current.PGWControl.TEID,
	}
	toPGW.IEs = relayedIEs(toPGW.IEs)
	sgwS5, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, current.S5Control.TEID, current.S5Control.IP))
	if err != nil {
		g.pgwDeleteFailed(peer, current, "S5-C F-TEID construction failed: "+err.Error())
		return nil, gtpv2.CauseSystemFailure
	}
	// A Delete Session received over S11 can carry the MME's Sender F-TEID in
	// instance zero. It must identify this SGW's S5-C endpoint when the request
	// is relayed to the PGW; forwarding the MME endpoint makes a strict PGW
	// reject the deletion and leaves stale PDN state on both sides.
	toPGW.IEs = gtpv2.UpsertIE(toPGW.IEs, sgwS5)
	if setLinkedEBI {
		// A scope-wide request carries no LBI, so name this PDN's default bearer.
		if linked, err := gtpv2.NewEBIIE(defaultBearer(current).EBI, 0); err == nil {
			toPGW.IEs = gtpv2.UpsertIE(toPGW.IEs, linked)
		}
	}
	opCtx, cancel := g.operationContext(parent)
	response, err := g.s5.Do(opCtx, g.pgwControlForAPN(current.APN), toPGW)
	cancel()
	if err != nil {
		g.pgwDeleteFailed(peer, current, "PGW transaction failed: "+err.Error())
		return nil, transportCause(err)
	}
	if response.Header.TEID != current.S5Control.TEID {
		g.pgwDeleteFailed(peer, current, "PGW replied on the wrong S5 tunnel")
		return nil, gtpv2.CauseInvalidReplyFromPeer
	}
	cause, err := messageCause(response)
	switch {
	case err != nil:
		g.pgwDeleteFailed(peer, current, "PGW response has no valid cause")
		return nil, gtpv2.CauseInvalidReplyFromPeer
	case cause == gtpv2.CauseRequestAccepted:
		return &response, cause
	case cause == gtpv2.CauseContextNotFound:
		g.emit(Event{Severity: "info", Procedure: "delete-session", Peer: peer, Subscriber: current.SubscriberKey, Message: "PGW had already released the PDN connection"})
		return nil, gtpv2.CauseRequestAccepted
	default:
		g.pgwDeleteFailed(peer, current, fmt.Sprintf("PGW rejected request with cause %d", cause))
		return &response, cause
	}
}

func (g *Gateway) pgwDeleteFailed(peer netip.AddrPort, current session.Session, reason string) {
	g.counters.deletePGWFailures.Add(1)
	g.emit(Event{
		Severity: "warning", Procedure: "delete-session", Peer: peer, Subscriber: current.SubscriberKey,
		Message: reason + "; SGW context released anyway, the PGW may still hold this PDN connection",
	})
}

// releasePDN removes one PDN connection from the SGW-U and the SGW-C. If the
// SGW-U cannot confirm the deletion, the SGW-C context is kept so tunnel IDs
// that may still be installed in the user plane are never handed out again.
func (g *Gateway) releasePDN(parent context.Context, current session.Session) error {
	opCtx, cancel := g.operationContext(parent)
	err := g.up.Delete(opCtx, pfcpSession(current))
	cancel()
	if err != nil {
		return fmt.Errorf("SGW-U deletion failed: %w", err)
	}
	if err := g.store.Delete(current.ID, current.Revision); err != nil {
		return fmt.Errorf("local deletion failed: %w", err)
	}
	g.paging.purgeSession(current.ID)
	g.releaseIDs(current)
	return nil
}

func parseCreateRequest(peer netip.AddrPort, request gtpv2.Message) (createRequest, uint8, error) {
	var out createRequest
	imsiIE, imsiOK := request.Find(gtpv2.IEIMSI, 0)
	apnIE, apnOK := request.Find(gtpv2.IEAPN, 0)
	mmeIE, mmeOK := request.Find(gtpv2.IEFTEID, 0)
	bearerIE, bearerOK := request.Find(gtpv2.IEBearerContext, 0)
	if !imsiOK || !apnOK || !mmeOK || !bearerOK {
		return out, gtpv2.CauseMandatoryIEMissing, gtpv2.MissingRequiredIE(request.IEs, gtpv2.IEReference{Type: gtpv2.IEIMSI}, gtpv2.IEReference{Type: gtpv2.IEAPN}, gtpv2.IEReference{Type: gtpv2.IEFTEID}, gtpv2.IEReference{Type: gtpv2.IEBearerContext})
	}
	var err error
	out.imsi, err = imsiIE.IMSI()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, imsiIE.ValueError(err)
	}
	out.apn, err = apnIE.APN()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, apnIE.ValueError(err)
	}
	out.mmeControl, err = mmeIE.FTEID()
	out.mmeControl = out.mmeControl.InFamily(peer.Addr())
	if err != nil || out.mmeControl.InterfaceType != gtpv2.InterfaceS11MMEGTPC || !out.mmeControl.UserAddress().IsValid() {
		return out, gtpv2.CauseMandatoryIEIncorrect, mmeIE.ValueError(errors.New("invalid S11 MME F-TEID"))
	}
	if out.mmeControl.UserAddress().Unmap() != peer.Addr().Unmap() {
		return out, gtpv2.CauseMandatoryIEIncorrect, mmeIE.ValueError(errors.New("MME F-TEID address does not match packet source"))
	}
	if pdn := gtpv2.FindAllIEs(request.IEs, gtpv2.IEPDNType, 0); len(pdn) > 0 {
		if len(pdn) != 1 {
			return out, gtpv2.CauseMandatoryIEIncorrect, errors.New("duplicate PDN Type")
		}
		out.pdnType, err = pdn[0].PDNType()
		if err != nil {
			return out, gtpv2.CauseMandatoryIEIncorrect, err
		}
	}
	children, err := bearerIE.Children()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, bearerIE.ValueError(err)
	}
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	qosIE, qosOK := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
	if !ebiOK || !qosOK {
		return out, gtpv2.CauseMandatoryIEMissing, gtpv2.MissingRequiredIE(children, gtpv2.IEReference{Type: gtpv2.IEEBI}, gtpv2.IEReference{Type: gtpv2.IEBearerQoS})
	}
	out.ebi, err = ebiIE.EBI()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, ebiIE.ValueError(err)
	}
	out.qos, err = qosIE.BearerQoSDetails()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, qosIE.ValueError(err)
	}
	// APN-AMBR is signalled to the PGW in the original S5 request. Sxa
	// carries the bearer rates only, never a second copy of the PDN limit.
	if ambr, ok := request.Find(gtpv2.IEAMBR, 0); ok {
		if _, _, err := ambr.AMBR(); err != nil {
			return out, gtpv2.CauseMandatoryIEIncorrect, err
		}
	}
	return out, 0, nil
}

func applyPGWDefaultQoS(request *createRequest, response gtpv2.Message) error {
	group, _ := response.Find(gtpv2.IEBearerContext, 0)
	children, err := group.Children()
	if err != nil {
		return err
	}
	values := gtpv2.FindAllIEs(children, gtpv2.IEBearerQoS, 0)
	if len(values) == 0 {
		return nil
	}
	if len(values) != 1 {
		return errors.New("duplicate bearer QoS")
	}
	q, err := values[0].BearerQoSDetails()
	if err != nil {
		return err
	}
	if q.UplinkGBR != 0 || q.DownlinkGBR != 0 {
		return errors.New("default bearer has a guaranteed bitrate")
	}
	// Sxa receives the bearer MBR. The PGW enforces the separate PDN-wide
	// APN-AMBR and the original response relays that aggregate rate to the MME.
	request.qos = q
	return nil
}

func negotiatedPDNType(requested uint8, response gtpv2.Message) (uint8, error) {
	addresses := gtpv2.FindAllIEs(response.IEs, gtpv2.IEPAA, 0)
	if len(addresses) == 0 {
		// Older IPv4 peers omitted the PAA on this interface. Historical
		// sessions used the IPv4 Sxa profile.
		if requested == 0 || requested == gtpv2.PDNTypeIPv4 {
			return gtpv2.PDNTypeIPv4, nil
		}
		return 0, gtpv2.ErrMissingIE
	}
	if len(addresses) != 1 {
		return 0, errors.New("duplicate PGW address allocation")
	}
	_, _, err := gtpv2.ParsePeerPAA(addresses[0])
	if err != nil {
		return 0, err
	}
	selected := addresses[0].Value[0] & 0x07
	if requested != 0 && requested != gtpv2.PDNTypeIPv4v6 && requested != selected {
		return 0, errors.New("PGW allocation contradicts requested PDN type")
	}
	return selected, nil
}

func parsePGWSessionResponse(response gtpv2.Message, expectedTEID uint32, expectedEBI uint8, local netip.Addr) (pgwSession, error) {
	if response.Header.TEID != expectedTEID {
		return pgwSession{}, fmt.Errorf("response TEID %d, expected %d", response.Header.TEID, expectedTEID)
	}
	controlIE, ok := response.Find(gtpv2.IEFTEID, 1)
	if !ok {
		return pgwSession{}, gtpv2.ErrMissingIE
	}
	control, err := controlIE.FTEID()
	control = control.InFamily(local)
	if err != nil || control.InterfaceType != gtpv2.InterfaceS5S8PGWGTPC || !control.UserAddress().IsValid() {
		return pgwSession{}, errors.New("invalid PGW S5-C F-TEID")
	}
	bearerIE, ok := response.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return pgwSession{}, gtpv2.ErrMissingIE
	}
	children, err := bearerIE.Children()
	if err != nil {
		return pgwSession{}, err
	}
	causeIE, causeOK := gtpv2.FindIE(children, gtpv2.IECause, 0)
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	userIE, userOK := gtpv2.FindIE(children, gtpv2.IEFTEID, 2)
	if !causeOK || !ebiOK || !userOK {
		return pgwSession{}, gtpv2.ErrMissingIE
	}
	bearerCause, err := causeIE.Cause()
	if err != nil || bearerCause.Value != gtpv2.CauseRequestAccepted {
		return pgwSession{}, errors.New("default bearer was not accepted")
	}
	ebi, err := ebiIE.EBI()
	if err != nil || ebi != expectedEBI {
		return pgwSession{}, errors.New("PGW returned the wrong EBI")
	}
	user, err := userIE.FTEID()
	if err != nil || user.InterfaceType != gtpv2.InterfaceS5S8PGWGTPU || !user.UserAddress().IsValid() {
		return pgwSession{}, errors.New("invalid PGW S5-U F-TEID")
	}
	return pgwSession{control: control, user: user}, nil
}

func parseModifyBearers(request gtpv2.Message) ([]modifyBearerItem, error) {
	// Bearer Contexts to be modified is conditional (TS 29.274 clause 7.2.7):
	// an MME may send only a new Sender F-TEID or location information.
	contexts := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
	// TS 23.401 limits one UE to eleven EPS bearer identities (5 through 15).
	if len(contexts) > 11 {
		return nil, errors.New("too many Bearer Context IEs")
	}
	items := make([]modifyBearerItem, 0, len(contexts))
	seen := make(map[uint8]struct{}, len(contexts))
	for _, grouped := range contexts {
		item, err := parseModifyBearerContext(grouped)
		if err != nil {
			return items, err
		}
		if _, duplicate := seen[item.ebi]; duplicate {
			return append(items, item), fmt.Errorf("duplicate bearer EBI %d", item.ebi)
		}
		seen[item.ebi] = struct{}{}
		items = append(items, item)
	}
	return items, nil
}

func parseModifyBearerContext(grouped gtpv2.IE) (modifyBearerItem, error) {
	item := modifyBearerItem{grouped: grouped.Clone()}
	children, err := grouped.Children()
	if err != nil {
		return item, err
	}
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	if !ebiOK {
		return item, gtpv2.ErrMissingIE
	}
	item.ebi, err = ebiIE.EBI()
	if err != nil {
		return item, err
	}
	if item.ebi < 5 || item.ebi > 15 {
		return item, fmt.Errorf("invalid bearer EBI %d", item.ebi)
	}
	enodebIE, enodebOK := gtpv2.FindIE(children, gtpv2.IEFTEID, 0)
	if !enodebOK {
		return item, nil
	}
	item.hasENodeB = true
	item.enodeb, err = enodebIE.FTEID()
	if err != nil || item.enodeb.InterfaceType != gtpv2.InterfaceS1UENodeBGTPU || item.enodeb.TEID == 0 ||
		!item.enodeb.UserAddress().IsValid() {
		return item, errors.New("invalid eNodeB S1-U F-TEID")
	}

	return item, nil
}

// parseModifyBearerSender returns the optional Sender F-TEID of an S11 Modify
// Bearer, which names the MME control endpoint after a change of MME.
func parseModifyBearerSender(request gtpv2.Message, local netip.Addr) (gtpv2.FTEID, bool, error) {
	senders := gtpv2.FindAllIEs(request.IEs, gtpv2.IEFTEID, 0)
	if len(senders) > 1 {
		return gtpv2.FTEID{}, false, errors.New("multiple MME Sender F-TEIDs")
	}
	if len(senders) == 0 {
		return gtpv2.FTEID{}, false, nil
	}
	sender, err := senders[0].FTEID()
	sender = sender.InFamily(local)
	if err != nil || sender.InterfaceType != gtpv2.InterfaceS11MMEGTPC || !sender.UserAddress().IsValid() {
		return gtpv2.FTEID{}, false, errors.New("invalid MME Sender F-TEID")
	}

	return sender, true, nil
}

func modifyBearerRequestForPGW(request gtpv2.Message, group modifyBearerGroup) (gtpv2.Message, error) {
	out := request.Clone()
	out.Header = gtpv2.Header{
		Version: gtpv2.Version, HasTEID: true,
		MessageType: gtpv2.MessageModifyBearerRequest, TEID: group.current.PGWControl.TEID,
	}
	// The MME's Sender F-TEID describes S11, not this SGW's unchanged S5 endpoint.
	out.IEs = relayedIEs(gtpv2.RemoveIE(out.IEs, gtpv2.IEFTEID, 0))
	out.IEs = gtpv2.RemoveIE(out.IEs, gtpv2.IEDelayValue, 0) // S11 MME load, TS 29.274 7.2.7
	out.IEs = gtpv2.RemoveIE(out.IEs, gtpv2.IEBearerContext, 0)
	for _, item := range group.items {
		bearer, exists := group.current.Bearers[item.ebi]
		if !exists {
			return gtpv2.Message{}, fmt.Errorf("bearer EBI %d disappeared", item.ebi)
		}
		// TS 29.274 table 7.2.7-2 and clause 8.22: advertise the SGW's
		// core tunnel with the address-family flag for the selected S5-U leg.
		sgwCore, err := gtpv2.NewFTEIDIE(1, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPU, bearer.SGWUCore.TEID, bearer.SGWUCore.IP))
		if err != nil {
			return gtpv2.Message{}, err
		}
		children, err := item.grouped.Children()
		if err != nil {
			return gtpv2.Message{}, err
		}
		children = gtpv2.RemoveIE(children, gtpv2.IEFTEID, 0)
		children = gtpv2.UpsertIE(children, sgwCore)
		toPGWGroup, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err != nil {
			return gtpv2.Message{}, err
		}
		out.IEs = append(out.IEs, toPGWGroup)
	}
	return out, nil
}

func modifyBearerResponseCause(response gtpv2.Message, expected []modifyBearerItem) (uint8, error) {
	topCause, err := messageCause(response)
	if err != nil || topCause != gtpv2.CauseRequestAccepted {
		return topCause, err
	}
	expectedEBIs := make(map[uint8]struct{}, len(expected))
	for _, item := range expected {
		expectedEBIs[item.ebi] = struct{}{}
	}
	seen := make(map[uint8]struct{}, len(expected))
	for _, grouped := range gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0) {
		children, childErr := grouped.Children()
		if childErr != nil {
			return 0, childErr
		}
		ebiIE, hasEBI := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		causeIE, hasCause := gtpv2.FindIE(children, gtpv2.IECause, 0)
		if !hasEBI || !hasCause {
			return 0, gtpv2.ErrMissingIE
		}
		ebi, parseErr := ebiIE.EBI()
		if parseErr != nil {
			return 0, parseErr
		}
		if _, wanted := expectedEBIs[ebi]; !wanted {
			return 0, fmt.Errorf("unexpected bearer EBI %d", ebi)
		}
		if _, duplicate := seen[ebi]; duplicate {
			return 0, fmt.Errorf("duplicate bearer EBI %d", ebi)
		}
		seen[ebi] = struct{}{}
		bearerCause, parseErr := causeIE.Cause()
		if parseErr != nil {
			return 0, parseErr
		}
		if bearerCause.Value != gtpv2.CauseRequestAccepted {
			return bearerCause.Value, nil
		}
	}
	return gtpv2.CauseRequestAccepted, nil
}

func parseDeleteSessionEBI(request gtpv2.Message) (uint8, bool, error) {
	ie, ok := request.Find(gtpv2.IEEBI, 0)
	if !ok {
		return 0, false, nil
	}
	ebi, err := ie.EBI()
	if err != nil {
		return 0, true, err
	}
	return ebi, true, nil
}

func (g *Gateway) createResponseForMME(response gtpv2.Message, current session.Session, ebi uint8) (*gtpv2.Message, error) {
	out := response.Clone()
	out.Header = gtpv2.Header{
		Version: gtpv2.Version, HasTEID: true,
		MessageType: gtpv2.MessageCreateSessionResponse, TEID: current.MMEControl.TEID,
	}
	out.IEs = relayedIEs(out.IEs)
	sgwS11, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS11SGWGTPC, current.S11Control.TEID, current.S11Control.IP))
	if err != nil {
		return nil, err
	}
	out.IEs = gtpv2.UpsertIE(out.IEs, sgwS11)
	// The PGW's Recovery IE was stripped by relayedIEs; the MME gets this
	// SGW's own counter (TS 29.274 table 7.2.2-1).
	out.IEs = gtpv2.UpsertIE(out.IEs, gtpv2.NewRecoveryIE(g.config.RecoveryCounter))
	bearerIE, ok := out.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return nil, gtpv2.ErrMissingIE
	}
	children, err := bearerIE.Children()
	if err != nil {
		return nil, err
	}
	bearer := current.Bearers[ebi]
	sgwS1, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, bearer.SGWUAccess.TEID, bearer.SGWUAccess.IP))
	if err != nil {
		return nil, err
	}
	children = gtpv2.UpsertIE(children, sgwS1)
	grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
	if err != nil {
		return nil, err
	}
	out.IEs = gtpv2.UpsertIE(out.IEs, grouped)
	return &out, nil
}

func messageCause(message gtpv2.Message) (uint8, error) {
	ie, ok := message.Find(gtpv2.IECause, 0)
	if !ok {
		return 0, gtpv2.ErrMissingIE
	}
	cause, err := ie.Cause()
	if err != nil {
		return 0, err
	}
	return cause.Value, nil
}

func successResponse(messageType uint8, teid uint32, ebi uint8) *gtpv2.Message {
	return failureResponse(messageType, teid, gtpv2.CauseRequestAccepted, ebi)
}

func failureResponse(messageType uint8, teid uint32, cause uint8, ebi uint8) *gtpv2.Message {
	ies := []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}
	if ebi >= 5 && ebi <= 15 && (messageType == gtpv2.MessageCreateSessionResponse || messageType == gtpv2.MessageModifyBearerResponse) {
		ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
		grouped, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, gtpv2.NewCauseIE(cause, 0))
		ies = append(ies, grouped)
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid},
		IEs:    ies,
	}
}

func modifyBearerResponse(teid uint32, cause uint8, items []modifyBearerItem) *gtpv2.Message {
	ies := make([]gtpv2.IE, 0, len(items)+1)
	ies = append(ies, gtpv2.NewCauseIE(cause, 0))
	seen := make(map[uint8]struct{}, len(items))
	for _, item := range items {
		if item.ebi < 5 || item.ebi > 15 {
			continue
		}
		if _, duplicate := seen[item.ebi]; duplicate {
			continue
		}
		seen[item.ebi] = struct{}{}
		ebiIE, err := gtpv2.NewEBIIE(item.ebi, 0)
		if err != nil {
			continue
		}
		children := []gtpv2.IE{ebiIE, gtpv2.NewCauseIE(cause, 0)}
		if cause == gtpv2.CauseRequestAccepted && item.access.TEID != 0 {
			tunnel, err := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS1USGWGTPU, item.access.TEID, item.access.IP))
			if err != nil {
				return failureResponse(gtpv2.MessageModifyBearerResponse, teid, gtpv2.CauseSystemFailure, 0)
			}
			children = append(children, tunnel)
		}
		grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err == nil {
			ies = append(ies, grouped)
		}
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{
			Version: gtpv2.Version, HasTEID: true,
			MessageType: gtpv2.MessageModifyBearerResponse, TEID: teid,
		},
		IEs: ies,
	}
}

func relayResponse(response gtpv2.Message, messageType uint8, teid uint32) *gtpv2.Message {
	out := response.Clone()
	out.Header = gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid}
	out.IEs = relayedIEs(out.IEs)
	return &out
}

func s5CreateSessionIEs(ies []gtpv2.IE) []gtpv2.IE {
	// The MME's instance-1 PGW address only applies to S11. RemoveIE
	// copies the remaining IEs, so changes below cannot alter the S11 input.
	out := relayedIEs(gtpv2.RemoveIE(ies, gtpv2.IEFTEID, 1))
	const piggybackingSupported = 0x08 // Indication octet 6, bit 4
	for index, ie := range out {
		if ie.Type == gtpv2.IEIndication && ie.Instance == 0 && len(ie.Value) >= 2 && ie.Value[1]&piggybackingSupported != 0 {
			// TS 29.274 table 7.2.1-1 and §8.12: S5 piggybacking needs
			// both nodes. This SGW uses separate transactions.
			ie.Value[1] &^= piggybackingSupported
			if len(bytes.Trim(ie.Value, "\x00")) == 0 {
				out = slices.Delete(out, index, index+1)
			}
			break
		}
	}
	return out
}

// relayedIEs drops the IEs that describe the node which sent a message rather
// than the procedure the SGW relays: its Recovery restart counter and its
// overload and load control information. Forwarding them would make the next
// node attribute another node's restart counter or load to this SGW; a peer
// that checks the Recovery IE in every message could even conclude that this
// SGW restarted and purge every session through it.
func relayedIEs(ies []gtpv2.IE) []gtpv2.IE {
	out := make([]gtpv2.IE, 0, len(ies))
	for _, ie := range ies {
		switch ie.Type {
		// TS 23.007 §23: a non-supporting SGW discards peer FQ-CSIDs.
		// Forwarding them would imply a partial-failure recovery contract.
		case gtpv2.IERecovery, gtpv2.IEOverloadControlInformation, gtpv2.IELoadControlInformation, gtpv2.IEFQCSID:
			continue
		}
		out = append(out, ie)
	}
	return out
}

func transportCause(err error) uint8 {
	if errors.Is(err, gtptransport.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) {
		return gtpv2.CauseRemotePeerNotResponding
	}
	return gtpv2.CauseSystemFailure
}

func (g *Gateway) findOwner(subscriber, apn string) bool {
	_, exists := g.store.FindByOwner(subscriber, apn)
	return exists
}

func (g *Gateway) createResourceFailure(peer netip.AddrPort, parsed createRequest, err error) *gtpv2.Message {
	g.reject("create-session", peer, "identifier allocation failed: "+err.Error())
	return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.mmeControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
}

func (g *Gateway) rollbackDownlink(parent context.Context, userSession *pfcpclient.Session) {
	opCtx, cancel := g.operationContext(parent)
	_ = g.up.DeactivateDownlink(opCtx, userSession)
	cancel()
}

// pathSwitch reports whether a forwarding bearer is moving to a different
// eNodeB tunnel, as opposed to a first activation or a resume from idle.
func pathSwitch(bearer session.Bearer, target pfcpclient.Tunnel) bool {
	return bearer.State == session.BearerActive && bearer.ENBUser.TEID != 0 && pfcp.EndpointAddress(bearer.ENBUser.IP) &&
		(bearer.ENBUser.TEID != target.TEID || bearer.ENBUser.IP != target.IP)
}

func (g *Gateway) rollbackModifyBearerActivations(parent context.Context, activations []modifyBearerActivation) {
	rollbackParent := context.WithoutCancel(parent)
	for index := len(activations) - 1; index >= 0; index-- {
		activation := activations[index]
		userSession := pfcpSession(activation.current)
		rules := pfcpRules(activation.bearer)
		opCtx, cancel := g.operationContext(rollbackParent)
		var err error
		if activation.bearer.State == session.BearerActive && activation.bearer.ENBUser.TEID != 0 && pfcp.EndpointAddress(activation.bearer.ENBUser.IP) {
			err = g.up.ActivateBearer(opCtx, &userSession, rules, pfcpclient.Tunnel{
				TEID: activation.bearer.ENBUser.TEID,
				IP:   activation.bearer.ENBUser.IP,
			})
		} else {
			err = g.up.DeactivateBearer(opCtx, &userSession, rules)
		}
		cancel()
		if err != nil {
			g.emit(Event{
				Severity: "error", Procedure: "modify-bearer", Subscriber: activation.current.SubscriberKey,
				Message: fmt.Sprintf("rollback could not restore EBI %d: %v", activation.bearer.EBI, err),
			})
		}
	}
}

func (g *Gateway) rollbackModifyBearerState(committed []modifyBearerCommit) {
	for index := len(committed) - 1; index >= 0; index-- {
		commit := committed[index]
		_, err := g.store.Update(commit.updated.ID, commit.updated.Revision, func(candidate *session.Session) error {
			candidate.State = commit.previous.State
			candidate.Bearers = make(map[uint8]session.Bearer, len(commit.previous.Bearers))
			for ebi, bearer := range commit.previous.Bearers {
				candidate.Bearers[ebi] = bearer
			}
			return nil
		})
		if err != nil {
			g.emit(Event{
				Severity: "error", Procedure: "modify-bearer", Subscriber: commit.previous.SubscriberKey,
				Message: "rollback could not restore durable PDN state: " + err.Error(),
			})
		}
	}
}

// deactivateBearers buffers a PDN's downlinks with the SGW-U client's
// batched Session Modification when it has one, and with one
// request per bearer otherwise.
func (g *Gateway) deactivateBearers(ctx context.Context, userSession *pfcpclient.Session, ruleSets []pfcpclient.RuleIDs) error {
	type batchDeactivator interface {
		DeactivateBearers(context.Context, *pfcpclient.Session, []pfcpclient.RuleIDs) error
	}
	if batch, ok := g.up.(batchDeactivator); ok {
		return batch.DeactivateBearers(ctx, userSession, ruleSets)
	}
	for _, rules := range ruleSets {
		if err := g.up.DeactivateBearer(ctx, userSession, rules); err != nil {
			return err
		}
	}
	return nil
}

func (g *Gateway) reactivateDownlinks(parent context.Context, previous []session.Session) {
	for _, prior := range previous {
		userSession := pfcpSession(prior)
		restored := true
		for _, bearer := range prior.Bearers {
			if bearer.ENBUser.TEID == 0 || !pfcp.EndpointAddress(bearer.ENBUser.IP) {
				continue
			}
			opCtx, cancel := g.operationContext(parent)
			err := g.up.ActivateBearer(opCtx, &userSession, pfcpRules(bearer), pfcpclient.Tunnel{TEID: bearer.ENBUser.TEID, IP: bearer.ENBUser.IP})
			cancel()
			if err != nil {
				restored = false
				g.emit(Event{Severity: "error", Procedure: "release-access-bearers", Subscriber: prior.SubscriberKey, Message: "rollback could not reactivate an access tunnel: " + err.Error()})
			}
		}
		if !restored {
			continue
		}
		unlock := g.locks.lock(prior.ID)
		latest, ok := g.store.Find(prior.ID)
		if ok && latest.State != prior.State {
			_, _ = g.store.Update(latest.ID, latest.Revision, func(candidate *session.Session) error {
				candidate.State = prior.State
				for ebi, oldBearer := range prior.Bearers {
					candidate.Bearers[ebi] = oldBearer
				}
				return nil
			})
		}
		unlock()
	}
}

func (g *Gateway) bestEffortDeletePGW(parent context.Context, peer netip.AddrPort, pgwControl gtpv2.FTEID, ebi uint8) {
	ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: pgwControl.TEID},
		IEs:    []gtpv2.IE{ebiIE},
	}
	opCtx, cancel := g.operationContext(parent)
	_, _ = g.s5.Do(opCtx, peer, request)
	cancel()
}

func (g *Gateway) reject(procedure string, peer netip.AddrPort, message string) {
	g.counters.rejected.Add(1)
	switch procedure {
	case "create-session":
		g.counters.createRejected.Add(1)
	case "modify-bearer":
		g.counters.modifyRejected.Add(1)
	case "release-access-bearers":
		g.counters.releaseRejected.Add(1)
	case "delete-session":
		g.counters.deleteRejected.Add(1)
	case "create-bearer":
		g.counters.createBearerRejected.Add(1)
	case "update-bearer":
		g.counters.updateBearerRejected.Add(1)
	case "delete-bearer":
		g.counters.deleteBearerRejected.Add(1)
	}
	g.emit(Event{Severity: "error", Procedure: procedure, Peer: peer, Message: message})
}
