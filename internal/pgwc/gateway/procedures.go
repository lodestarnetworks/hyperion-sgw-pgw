package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type createRequest struct {
	// access is the reference point the request came in on; handover is its
	// Handover Indication (TS 29.274 clause 8.12).
	access             session.Access
	handover           bool
	imsi               string
	apn                string
	profile            APNProfile
	pdnType            uint8
	acceptedCause      uint8
	epcoResponse       *gtpv2.IE
	sgwControl         gtpv2.FTEID
	sgwUser            gtpv2.FTEID
	ebi                uint8
	qos                gtpv2.BearerQoS
	apnAMBRUplinkBPS   uint64
	apnAMBRDownlinkBPS uint64
	pcoResponse        *gtpv2.IE
	pcscf              pcscfSupport
}

func (g *Gateway) createSession(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	parsed, cause, err := g.parseCreateRequest(peer, request)
	if err != nil {
		g.reject("create-session", peer, "invalid "+parsed.access.String()+" request: "+err.Error())
		reply := failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, cause, parsed.ebi)
		reply.IdentifyOffendingIE(err)
		return reply
	}
	subscriber := g.subscriberKey(parsed.imsi)
	if parsed.handover {
		// TS 23.402 clauses 8.2 and 8.6: the PDN connection moves between
		// E-UTRAN and WLAN and keeps its addresses.
		if existing, ok := g.store.FindByOwner(subscriber, parsed.apn); ok && handoverCandidate(existing, parsed) {
			if response, handled := g.handoverSession(parent, peer, parsed, existing); handled {
				return response
			}
		}
	}
	// A restarted SGW may recreate its own PDN immediately. Complete only
	// its colliding withdrawals here; unrelated old sessions retry separately.
	if existing, ok := g.store.FindByAccessBearer(subscriber, parsed.access, parsed.ebi); ok && existing.State == session.StateDeleting {
		if err := g.withdrawMarked(parent, existing.ID, existing.PGWUser.IP, false); err != nil {
			return g.resourceFailure(peer, parsed, err)
		}
	}
	if existing, ok := g.store.FindByOwner(subscriber, parsed.apn); ok && existing.State == session.StateDeleting {
		if err := g.withdrawMarked(parent, existing.ID, existing.PGWUser.IP, false); err != nil {
			return g.resourceFailure(peer, parsed, err)
		}
	}
	// S6b first: a PDN connection the AAA server refuses changes nothing.
	aaaSession, aaaCause, authorized := g.registerAccess(parent, peer, parsed, "")
	if !authorized {
		g.reject("create-session", peer, "S6b authorization failed")
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, aaaCause, parsed.ebi)
	}
	keepAAA := false
	if aaaSession != "" {
		defer func() {
			if !keepAAA {
				g.config.AccessAuthorizer.Terminate(aaaSession, AccessLogout)
			}
		}()
	}

	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(subscriber))
	defer unlockSubscriber()
	// Secure the charging ID before replacing a stale PDN. Ledger exhaustion
	// must not tear down an otherwise usable existing PDN.
	chargingID, err := g.allocateChargingID()
	if err != nil {
		return g.resourceFailure(peer, parsed, err)
	}

	if err := g.replaceCreateCollision(parent, peer, subscriber, parsed.access, parsed.ebi); err != nil {
		g.reject("create-session", peer, "colliding context cleanup failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	// The PGW holds one PDN per subscriber and APN. A Create Session for a
	// subscriber/APN that already has one under another EBI means the MME and
	// SGW no longer know the old PDN (for example after an MME restart that
	// was never relayed here), so it is stale and is replaced rather than
	// blocking the UE's re-attach with "no resources".
	if existing, exists := g.store.FindByOwner(subscriber, parsed.apn); exists {
		if err := g.replaceStalePDN(parent, peer, existing, "replaced stale PDN for the same APN"); err != nil {
			g.reject("create-session", peer, "stale subscriber/APN context cleanup failed: "+err.Error())
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
		}
		if existing.Access != parsed.access {
			// The UE connected again on the other access without asking to
			// keep its address. The old access still holds the PDN
			// connection: release it there too, once (B10: one PDN per APN).
			leg := session.AccessLeg{Access: existing.Access, Control: existing.SGWControl, EBI: existing.EBI}
			gtptransport.AfterResponse(parent, func() { g.sendLegRelease(parent, existing.PGWControl.TEID, leg) })
		}
	}

	worker, lease, releaseWorker, err := g.acquireWorker(parsed.profile, leaseOwner(subscriber, parsed.apn), parsed.pdnType)
	if err != nil {
		g.reject("create-session", peer, "UE address allocation: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
	}
	defer releaseWorker()
	allocatedTEIDs := make([]uint32, 0, 2)
	allocateTEID := func() (uint32, error) {
		teid, allocateErr := g.ids.allocateTEID()
		if allocateErr == nil {
			allocatedTEIDs = append(allocatedTEIDs, teid)
		}
		return teid, allocateErr
	}
	controlTEID, err := allocateTEID()
	if err != nil {
		worker.release(lease)
		return g.resourceFailure(peer, parsed, err)
	}
	userTEID, err := allocateTEID()
	if err != nil {
		g.ids.release(allocatedTEIDs, 0)
		worker.release(lease)
		return g.resourceFailure(peer, parsed, err)
	}
	cpSEID, err := g.ids.allocateSEID()
	if err != nil {
		g.ids.release(allocatedTEIDs, 0)
		worker.release(lease)
		return g.resourceFailure(peer, parsed, err)
	}
	committed := false
	defer func() {
		if !committed {
			g.ids.release(allocatedTEIDs, cpSEID)
			worker.release(lease)
		}
	}()

	var policyID, defaultRuleID string
	var locationReporting uint8
	var negotiatedQoS *gtpv2.IE
	if g.config.PolicyPeer != nil {
		ctx, cancel := g.operationContext(parent)
		grant, err := g.config.PolicyPeer.Authorize(ctx, PolicyRequest{
			IMSI: parsed.imsi, APN: parsed.apn, IPv4: lease.Addr, IPv6: lease.Prefix,
			Access:           policyAccess(request.IEs, parsed.sgwControl, g.config.SendInitialEUTRANLocation),
			ChargingID:       session.EffectiveChargingID(chargingID, userTEID),
			APNAMBRUplinkBPS: parsed.apnAMBRUplinkBPS, APNAMBRDownlinkBPS: parsed.apnAMBRDownlinkBPS,
			QoS: PolicyQoS{QCI: parsed.qos.QCI, ARP: parsed.qos.Priority, PreemptionCapable: parsed.qos.PreemptionCapable, PreemptionVulnerable: parsed.qos.PreemptionVulnerable},
		})
		cancel()
		if err != nil {
			g.reject("create-session", peer, "Gx policy admission failed: "+err.Error())
			// TS 29.274 clause 8.4: #94 for a PCRF refusal, #73 for a policy
			// decision that is temporarily unavailable, #93 for a subscriber
			// without a PCRF subscription. The Gx peer reports the last two
			// only when gx.standard_failure_causes is set.
			cause := gtpv2.CauseSystemFailure
			switch {
			case errors.Is(err, ErrPolicyDenied):
				cause = gtpv2.CauseRequestRejected
			case errors.Is(err, ErrPolicyUnavailable):
				cause = gtpv2.CauseNoResourcesAvailable
			case errors.Is(err, ErrPolicyUnknownSubscriber):
				cause = gtpv2.CauseAPNAccessDenied
			}
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, cause, parsed.ebi)
		}
		policyID, defaultRuleID = grant.SessionID, grant.DefaultRuleID
		// Location reporting is an MME function (TS 23.401 clause 5.9.2).
		if g.config.ChangeNotification && parsed.access == session.AccessS5 {
			locationReporting = grant.LocationReporting
		}
		defer func() {
			if !committed {
				g.config.PolicyPeer.Release(policyID)
			}
		}()
		if defaultRuleID != "" {
			if _, ok := worker.Plane.(defaultGatePlane); !ok {
				return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
			}
		}
		if q := grant.DefaultQoS; q != nil {
			if parsed.qos.UplinkGBR != 0 || parsed.qos.DownlinkGBR != 0 || q.QCI < 5 || q.QCI > 9 {
				return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
			}
			parsed.qos.QCI, parsed.qos.Priority = q.QCI, q.ARP
			parsed.qos.PreemptionCapable, parsed.qos.PreemptionVulnerable = q.PreemptionCapable, q.PreemptionVulnerable
			ie, err := newBearerQoSIE(DedicatedBearerQoS{QCI: q.QCI, ARP: q.ARP, PreemptionCapable: q.PreemptionCapable, PreemptionVulnerable: q.PreemptionVulnerable, UplinkMBR: parsed.qos.UplinkMBR, DownlinkMBR: parsed.qos.DownlinkMBR})
			if err != nil {
				return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
			}
			negotiatedQoS = &ie
		}
		parsed.apnAMBRUplinkBPS = effectiveBitrate(parsed.apnAMBRUplinkBPS, grant.UplinkBPS)
		parsed.apnAMBRDownlinkBPS = effectiveBitrate(parsed.apnAMBRDownlinkBPS, grant.DownlinkBPS)
	}

	var credit CreditGrant
	if g.config.Credit != nil {
		// TS 32.251 clause 5.2.2.1: the CCR-I precedes the user plane, so
		// the grants are enforced from the first packet.
		ctx, cancel := g.operationContext(parent)
		credit, err = g.config.Credit.Initiate(ctx, g.creditRequest(parsed, request, subscriber, cpSEID,
			session.EffectiveChargingID(chargingID, userTEID), lease.Addr, lease.Prefix))
		cancel()
		if err != nil {
			g.reject("create-session", peer, "online charging admission failed: "+err.Error())
			cause := gtpv2.CauseSystemFailure
			if errors.Is(err, ErrCreditDenied) {
				cause = gtpv2.CauseRequestRejected
			}
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, cause, parsed.ebi)
		}
		if credit.Charged {
			defer func() {
				if committed {
					g.config.Credit.Commit(cpSEID)
				} else {
					g.config.Credit.Abandon(cpSEID)
				}
			}()
		}
	}

	opCtx, cancel := g.operationContext(parent)
	userSession, err := worker.Plane.Establish(opCtx, pfcpclient.Establishment{
		Quotas: credit.Quotas, QuotaURR: credit.QuotaURR,
		CPSEID: cpSEID, UEIPv4: lease.Addr, UEIPv6Prefix: lease.Prefix,
		Local:         pfcpclient.Tunnel{TEID: userTEID, IP: worker.UserIP},
		Remote:        pfcpclient.Tunnel{TEID: parsed.sgwUser.TEID, IP: parsed.sgwUser.UserAddress()},
		UplinkBitrate: parsed.qos.UplinkMBR, DownlinkBitrate: parsed.qos.DownlinkMBR,
		APNAMBRUplinkBPS: parsed.apnAMBRUplinkBPS, APNAMBRDownlinkBPS: parsed.apnAMBRDownlinkBPS,
		QCI: parsed.qos.QCI,
		ARP: parsed.qos.Priority,
	})
	cancel()
	if err != nil {
		g.reject("create-session", peer, "PGW-U session establishment failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}

	var preemption session.DefaultPreemption
	if (g.config.ReportBearerLoss || g.config.HSSSubscribedAPNAMBR) && policyID != "" {
		preemption = session.DefaultPreemption{Recorded: true, Capable: parsed.qos.PreemptionCapable, Vulnerable: parsed.qos.PreemptionVulnerable}
	}
	var commandSender gtpv2.FTEID
	if parsed.access == session.AccessS5 {
		// MME and HSS commands arrive through an SGW only.
		commandSender = g.commandSender(parsed.sgwControl)
	}
	stored, err := g.store.Create(session.Session{
		Access:              parsed.access,
		AAASessionID:        aaaSession,
		SGWCommandSender:    commandSender,
		GxDefaultPreemption: preemption,
		DefaultRule:         session.DefaultRule{Owner: defaultRuleID}, ChargingID: chargingID, GxSessionID: policyID,
		SubscriberKey: subscriber, APN: parsed.apn, State: session.StateActive,
		EBI: parsed.ebi, QCI: parsed.qos.QCI, ARP: parsed.qos.Priority,
		UplinkMBR: parsed.qos.UplinkMBR, DownlinkMBR: parsed.qos.DownlinkMBR,
		UplinkGBR: parsed.qos.UplinkGBR, DownlinkGBR: parsed.qos.DownlinkGBR,
		APNAMBRUplinkBPS: parsed.apnAMBRUplinkBPS, APNAMBRDownlinkBPS: parsed.apnAMBRDownlinkBPS,
		UEIPv4: lease.Addr, UEIPv6Prefix: lease.Prefix,
		SGWControl:      session.FTEID{TEID: parsed.sgwControl.TEID, IP: parsed.sgwControl.InFamily(peer.Addr()).UserAddress()},
		PGWControl:      session.FTEID{TEID: controlTEID, IP: g.config.S5Advertise},
		SGWUser:         session.FTEID{TEID: parsed.sgwUser.TEID, IP: parsed.sgwUser.UserAddress()},
		PGWUser:         session.FTEID{TEID: userTEID, IP: worker.UserIP},
		PFCPControlSEID: cpSEID, PFCPUserSEID: userSession.UPSEID,
		DedicatedBearers: make(map[uint8]session.Bearer),
	})
	if err != nil {
		opCtx, cancel = g.operationContext(parent)
		_ = worker.Plane.Delete(opCtx, userSession)
		cancel()
		g.reject("create-session", peer, "local session commit failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
	}
	g.recordPCSCFSupport(stored.ID, parsed.pcscf)
	response, err := createSuccessResponse(stored, parsed.acceptedCause, negotiatedQoS, parsed.pcoResponse, parsed.epcoResponse)
	if err == nil {
		// Recovery lets the SGW detect a PGW restart from the session it
		// creates, not only from Echo (TS 29.274 table 7.2.2-1).
		response.Upsert(gtpv2.NewRecoveryIE(g.config.RecoveryCounter))
		if locationReporting != 0 {
			// TS 23.401 5.9.2: ask the MME to report location changes.
			response.Upsert(gtpv2.IE{Type: gtpv2.IEChangeReportingAction, Value: []byte{locationReporting}})
		}
		if g.config.FQCSID && parsed.access == session.AccessS5 {
			// TS 29.274 table 7.2.2-1 and TS 23.007 clause 16.
			response.Upsert(g.ownConnectionSet())
			g.recordConnectionSets(stored.ID, request)
		}
	}
	if err != nil {
		opCtx, cancel = g.operationContext(parent)
		_ = worker.Plane.Delete(opCtx, userSession)
		cancel()
		_ = g.store.Delete(stored.ID, stored.Revision)
		g.reject("create-session", peer, "response construction failed: "+err.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi)
	}
	committed, keepAAA = true, true
	g.notifyStarted(parsed, request, stored)
	g.counters.createAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "create-session", Peer: peer, Subscriber: subscriber, Message: "PDN and default bearer created on " + parsed.access.String()})
	return response
}

// replaceCreateCollision removes an old PGW-local PDN before accepting a new
// Create Session for the same [IMSI, EBI, interface type]. TS 29.274 clause
// 7.2.1 requires the PGW to treat this as a replacement request rather than a
// resource-exhaustion condition.
func (g *Gateway) replaceCreateCollision(parent context.Context, peer netip.AddrPort, subscriber string, access session.Access, ebi uint8) error {
	current, ok := g.store.FindByAccessBearer(subscriber, access, ebi)
	if !ok {
		return nil
	}
	return g.replaceStalePDN(parent, peer, current, fmt.Sprintf("replaced colliding PDN context for EBI %d", ebi))
}

// replaceStalePDN removes one PGW-local PDN that a new Create Session
// supersedes, releasing its PGW-U session, address lease and Gx session.
func (g *Gateway) replaceStalePDN(parent context.Context, peer netip.AddrPort, stale session.Session, reason string) error {
	unlock := g.locks.lock(stale.ID)
	defer unlock()
	current, ok := g.store.Find(stale.ID)
	if !ok || current.SubscriberKey != stale.SubscriberKey || current.EBI != stale.EBI || current.APN != stale.APN {
		return nil
	}
	if current.Switch != nil || current.RateCommand != nil {
		return errSwitchPending
	}
	if current.State == session.StateDeleting || g.releasingPolicy(current) {
		return errors.New("existing PDN has a pending policy release")
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		return errors.New("existing session owner is recovering")
	}
	defer releaseOwner()
	opCtx, cancel := g.operationContext(parent)
	err := g.plane(current).Delete(opCtx, userPlaneDeletion(&current))
	cancel()
	if err != nil {
		return fmt.Errorf("delete stale PGW-U PDN: %w", err)
	}
	if err := g.store.Delete(current.ID, current.Revision); err != nil {
		return fmt.Errorf("delete stale PGW-C PDN: %w", err)
	}
	g.releaseResources(current)
	g.counters.createReplacements.Add(1)
	g.emit(Event{Severity: "warning", Procedure: "create-session", Peer: peer, Subscriber: current.SubscriberKey, Message: reason})
	return nil
}

func (g *Gateway) modifyBearer(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok {
		g.reject("modify-bearer", peer, "unknown PGW S5-C TEID")
		return failureResponse(gtpv2.MessageModifyBearerResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	unlock := g.locks.lock(current.ID)
	defer func() {
		if unlock != nil {
			unlock()
		}
	}()
	current, ok = g.store.Find(current.ID)
	if !ok || current.State != session.StateActive {
		g.reject("modify-bearer", peer, "SGW-C does not own session")
		return failureResponse(gtpv2.MessageModifyBearerResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	if peerAccess, _ := g.accessOf(peer.Addr()); peerAccess != current.Access {
		// For example the SGW of the E-UTRAN leg a handover to WLAN left.
		g.reject("modify-bearer", peer, errWrongAccessPeer.Error())
		return failureResponse(gtpv2.MessageModifyBearerResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	offer, hasSender, updates, err := parseModifyRequest(request, peer.Addr(), profileOf(current.Access))
	sender := offer.InFamily(peer.Addr())
	var proof gtpv2.FTEID
	if current.Access == session.AccessS5 {
		proof = g.commandSender(offer)
	}
	if hasSender && proof != (gtpv2.FTEID{}) && !session.ValidCommandSender(proof, session.FTEID{TEID: sender.TEID, IP: peer.Addr()}) {
		err = errors.New("invalid SGW control address in command sender offer")
	}
	if err == nil {
		for i := range updates {
			if !updates[i].hasRemote {
				continue
			}
			updates[i].remote = updates[i].remote.InFamily(current.PGWUser.IP)
			if !updates[i].remote.UserAddress().IsValid() {
				err = errors.New("SGW tunnel does not offer the worker S5-U family")
				break
			}
		}
	}
	if err != nil {
		g.reject("modify-bearer", peer, "invalid request: "+err.Error())
		return failureResponse(gtpv2.MessageModifyBearerResponse, current.SGWControl.TEID, gtpv2.CauseMandatoryIEIncorrect, current.EBI)
	}
	// TS 29.274 clause 7.2.7: after an SGW relocation the new SGW sends its own
	// Sender F-TEID. The PGW answers it and sends later requests there.
	responseTEID, relocate := current.SGWControl.TEID, false
	switch {
	case hasSender && sender.UserAddress() == peer.Addr().Unmap():
		responseTEID = sender.TEID
		relocate = sender.TEID != current.SGWControl.TEID || sender.UserAddress() != current.SGWControl.IP.Unmap()
	case peer.Addr().Unmap() != current.SGWControl.IP.Unmap():
		g.reject("modify-bearer", peer, "SGW-C does not own session")
		return failureResponse(gtpv2.MessageModifyBearerResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	// Only an SGW relocation moves the control endpoint (TS 23.401 clause
	// 5.3.3.1). A PDN connection changes access through Create Session with
	// the Handover Indication instead, and the leg a handover left is gone.
	if relocate && current.Access != session.AccessS5 {
		g.reject("modify-bearer", peer, errWrongAccessPeer.Error())
		return failureResponse(gtpv2.MessageModifyBearerResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	if c := current.BearerCommand; c != nil {
		if hasSender && current.SGWCommandSender != proof {
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, c.EBI)
		}
		for _, update := range updates {
			if update.ebi == c.EBI && update.hasRemote {
				return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, c.EBI)
			}
		}
		if relocate {
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, c.EBI)
		}
	}
	if current.RateCommand != nil && (relocate || hasSender && offer != current.SGWCommandSender) {
		return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, current.EBI)
	}
	if current.Switch != nil || (g.profiles[current.APN].InterSGWEndMarkers && relocate && peer.Addr() != current.SGWControl.IP) {
		if !hasSender || sender.UserAddress() != peer.Addr() {
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, current.EBI)
		}
		unlock()
		unlock = nil
		return g.switchBearer(parent, peer, current, tunnelFTEID(sender), proof, updates)
	}
	if g.releasingPolicy(current) {
		return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseContextNotFound, 0)
	}
	// A full inter-SGW transfer changes the peer for every retained bearer.
	// Do not move the S5-C owner while an untransferred bearer still points
	// at the source SGW. Bearer removal during relocation is a separate procedure.
	moved := 0
	for _, update := range updates {
		if update.hasRemote {
			moved++
		}
	}
	allTunnels := moved == 1+len(current.DedicatedBearers)
	if relocate && peer.Addr().Unmap() != current.SGWControl.IP.Unmap() && !allTunnels {
		return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseRequestRejected, current.EBI)
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		g.reject("modify-bearer", peer, "owning PGW-U is recovering")
		return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, current.EBI)
	}
	defer releaseOwner()

	// Every bearer context names the default bearer or one dedicated bearer; a
	// changed S5-U F-TEID moves that bearer's downlink tunnel.
	changes := make([]remoteChange, 0, len(updates))
	for _, update := range updates {
		if update.ebi == current.EBI {
			if update.hasRemote && !sameTunnel(update.remote, current.SGWUser) {
				changes = append(changes, remoteChange{ebi: update.ebi, old: current.SGWUser, new: tunnelFTEID(update.remote)})
			}
			continue
		}
		bearer, exists := current.DedicatedBearers[update.ebi]
		if !exists {
			g.reject("modify-bearer", peer, fmt.Sprintf("unknown bearer EBI %d", update.ebi))
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseContextNotFound, update.ebi)
		}
		if update.hasRemote && !sameTunnel(update.remote, bearer.SGWUser) {
			changes = append(changes, remoteChange{ebi: update.ebi, dedicated: true, rules: bearer.Rules, old: bearer.SGWUser, new: tunnelFTEID(update.remote)})
		}
	}
	userSession := userPlaneSession(current)
	applied := make([]remoteChange, 0, len(changes))
	for _, change := range changes {
		if err := g.applyRemote(parent, current, &userSession, change, change.new); err != nil {
			g.undoRemotes(parent, current, &userSession, applied)
			g.reject("modify-bearer", peer, fmt.Sprintf("PGW-U tunnel update failed for EBI %d: %v", change.ebi, err))
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, change.ebi)
		}
		applied = append(applied, change)
	}
	if len(changes) > 0 || relocate || hasSender && current.SGWCommandSender != proof {
		updated, updateErr := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
			for _, change := range changes {
				if !change.dedicated {
					candidate.SGWUser = change.new
					continue
				}
				bearer := candidate.DedicatedBearers[change.ebi]
				bearer.SGWUser = change.new
				candidate.DedicatedBearers[change.ebi] = bearer
			}
			if hasSender {
				candidate.SGWCommandSender = proof
			}
			if relocate {
				candidate.SGWControl = session.FTEID{TEID: sender.TEID, IP: sender.UserAddress()}
			}
			return nil
		})
		if updateErr != nil {
			g.undoRemotes(parent, current, &userSession, applied)
			g.reject("modify-bearer", peer, "local session update failed: "+updateErr.Error())
			return failureResponse(gtpv2.MessageModifyBearerResponse, responseTEID, gtpv2.CauseSystemFailure, current.EBI)
		}
		current = updated
	}
	g.counters.modifyAccepted.Add(1)
	g.reportLocation(current, request)
	g.reportAccess(current, request)
	// TS 23.380 clause 5.4.2: the HSS asked for P-CSCF restoration.
	g.queuePCSCFRestoration(current, request)
	// TS 23.272 clause 6.5: Modify Bearer on return to E-UTRAN resumes the UE.
	if g.suspended.set(current.ID, false) {
		g.counters.resumes.Add(1)
	}
	message := fmt.Sprintf("%d bearer context(s) confirmed, %d S5-U tunnel(s) moved", len(updates), len(changes))
	if relocate {
		message += fmt.Sprintf("; SGW control endpoint moved to %s TEID %#x", sender.UserAddress(), sender.TEID)
	}
	g.emit(Event{Severity: "info", Procedure: "modify-bearer", Peer: peer, Subscriber: current.SubscriberKey, Message: message})
	ebis := make([]uint8, 0, len(updates))
	for _, update := range updates {
		ebis = append(ebis, update.ebi)
	}
	return modifyBearerSuccess(responseTEID, ebis, current, hasSender && allTunnels)
}

// remoteChange moves one bearer's downlink S5-U tunnel to a new SGW endpoint.
type remoteChange struct {
	ebi       uint8
	dedicated bool
	rules     session.RuleIDs
	old, new  session.FTEID
}

func (g *Gateway) applyRemote(parent context.Context, current session.Session, userSession *pfcpclient.Session, change remoteChange, to session.FTEID) error {
	opCtx, cancel := g.operationContext(parent)
	defer cancel()
	tunnel := pfcpclient.Tunnel{TEID: to.TEID, IP: to.IP}
	if change.dedicated {
		return g.plane(current).UpdateBearerRemote(opCtx, userSession, pfcpRuleIDs(change.rules), tunnel)
	}
	return g.plane(current).UpdateRemote(opCtx, userSession, tunnel)
}

func (g *Gateway) undoRemotes(parent context.Context, current session.Session, userSession *pfcpclient.Session, applied []remoteChange) {
	for index := len(applied) - 1; index >= 0; index-- {
		_ = g.applyRemote(context.WithoutCancel(parent), current, userSession, applied[index], applied[index].old)
	}
}

func sameTunnel(remote gtpv2.FTEID, stored session.FTEID) bool {
	return remote.TEID == stored.TEID && remote.UserAddress().Unmap() == stored.IP.Unmap()
}

func tunnelFTEID(remote gtpv2.FTEID) session.FTEID {
	return session.FTEID{TEID: remote.TEID, IP: remote.UserAddress().Unmap()}
}

func modifyBearerSuccess(teid uint32, ebis []uint8, current session.Session, transfer bool) *gtpv2.Message {
	ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}
	for _, ebi := range ebis {
		ebiIE, err := gtpv2.NewEBIIE(ebi, 0)
		if err != nil {
			continue
		}
		children := []gtpv2.IE{ebiIE, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}
		// TS 29.274 table 7.2.8-2: return the retained Charging ID of each
		// bearer during SGW transfer, including an idempotent confirmation.
		if transfer {
			id := current.EffectiveChargingID()
			if ebi != current.EBI {
				id = current.DedicatedBearers[ebi].EffectiveChargingID()
			}
			children = append(children, chargingIDIE(id))
		}
		grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err == nil {
			ies = append(ies, grouped)
		}
	}
	return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse, TEID: teid}, IEs: ies}
}

func (g *Gateway) deleteSession(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	id, subscriber, ok := g.store.ControlOwner(request.Header.TEID)
	if !ok {
		g.reject("delete-session", peer, "unknown PGW S5-C TEID")
		return failureResponse(gtpv2.MessageDeleteSessionResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	// Serialize crossing S5 releases before taking any striped state locks.
	defer g.policyReleases.Lock(id)()
	state := g.holdPDN(id, subscriber)
	defer state.unlock()
	current, ok := state.refresh()
	if leg := current.PreviousAccess; ok && leg != nil && request.Header.TEID == current.PGWControl.TEID && peer.Addr().Unmap() == leg.Control.IP.Unmap() {
		// The access a handover left releases its leg itself, for example
		// the ePDG once the UE's IPsec tunnel is gone. The PDN connection
		// stays on its new access.
		state.unlock()
		if err := g.forgetPreviousLeg(current.ID, *leg); err != nil && !errors.Is(err, session.ErrNotFound) {
			return failureResponse(gtpv2.MessageDeleteSessionResponse, leg.Control.TEID, gtpv2.CauseSystemFailure, 0)
		}
		g.counters.legReleases.Add(1)
		return successResponse(gtpv2.MessageDeleteSessionResponse, leg.Control.TEID, 0)
	}
	if !ok || request.Header.TEID != current.PGWControl.TEID || peer.Addr().Unmap() != current.SGWControl.IP.Unmap() {
		g.reject("delete-session", peer, "SGW-C does not own session")
		return failureResponse(gtpv2.MessageDeleteSessionResponse, 0, gtpv2.CauseContextNotFound, 0)
	}
	if current.Switch != nil {
		return failureResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, gtpv2.CauseSystemFailure, 0)
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		g.reject("delete-session", peer, "owning PGW-U is recovering")
		return failureResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, gtpv2.CauseSystemFailure, 0)
	}
	defer releaseOwner()
	if err := validateDeleteRequest(request, current); err != nil {
		g.reject("delete-session", peer, "invalid delete request: "+err.Error())
		return failureResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, gtpv2.CauseMandatoryIEIncorrect, 0)
	}
	opCtx, cancel := g.operationContext(parent)
	var err error
	if current.State == session.StateDeleting || g.releasingPolicy(current) {
		state.unlock()
		err = g.removePolicyPlane(opCtx, current)
		state.relock()
		if latest, exists := state.refresh(); exists {
			current = latest
		} else {
			cancel()
			return successResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, 0)
		}
	} else {
		err = g.plane(current).Delete(opCtx, userPlaneDeletion(&current))
	}
	cancel()
	if err != nil {
		g.reject("delete-session", peer, "PGW-U session deletion failed: "+err.Error())
		return failureResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, gtpv2.CauseSystemFailure, 0)
	}
	if err := g.store.Delete(current.ID, current.Revision); err != nil {
		g.reject("delete-session", peer, "local session deletion failed: "+err.Error())
		return failureResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, gtpv2.CauseSystemFailure, 0)
	}
	g.releaseResources(current)
	g.counters.deleteAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "delete-session", Peer: peer, Subscriber: current.SubscriberKey, Message: "PDN session and address leases released"})
	return successResponse(gtpv2.MessageDeleteSessionResponse, current.SGWControl.TEID, 0)
}

func (g *Gateway) parseCreateRequest(peer netip.AddrPort, request gtpv2.Message) (createRequest, uint8, error) {
	var out createRequest
	if request.Header.TEID != 0 {
		return out, gtpv2.CauseMandatoryIEIncorrect, errors.New("initial Create Session has non-zero TEID")
	}
	imsiIE, imsiOK := request.Find(gtpv2.IEIMSI, 0)
	apnIE, apnOK := request.Find(gtpv2.IEAPN, 0)
	controlIE, controlOK := request.Find(gtpv2.IEFTEID, 0)
	bearerIE, bearerOK := request.Find(gtpv2.IEBearerContext, 0)
	if !imsiOK || !apnOK || !controlOK || !bearerOK {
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
	profile, served := g.profileForRequestedAPN(out.apn)
	if !served {
		return out, gtpv2.CauseMissingOrUnknownAPN, fmt.Errorf("APN %q is not served", out.apn)
	}
	out.apn, out.profile = profile.APN, profile
	out.access, _ = g.accessOf(peer.Addr())
	access := profileOf(out.access)
	out.sgwControl, err = controlIE.FTEID()
	if err != nil || out.sgwControl.InterfaceType != access.peerControl || out.sgwControl.InFamily(peer.Addr()).UserAddress() != peer.Addr().Unmap() || out.access == session.AccessS5 && (g.config.MMEDedicatedBearerDelete || g.config.HSSSubscribedAPNAMBR) && !session.ValidCommandSender(out.sgwControl, session.FTEID{TEID: out.sgwControl.TEID, IP: peer.Addr()}) {
		return out, gtpv2.CauseMandatoryIEIncorrect, controlIE.ValueError(errors.New("invalid " + out.access.String() + " control F-TEID"))
	}
	if out.access.NonThreeGPP() {
		// TS 29.274 table 7.2.1-1: RAT Type is mandatory, and WLAN on S2a
		// and S2b.
		ratIE, ok := request.Find(gtpv2.IERATType, 0)
		if !ok {
			return out, gtpv2.CauseMandatoryIEMissing, gtpv2.MissingRequiredIE(request.IEs, gtpv2.IEReference{Type: gtpv2.IERATType})
		}
		if rat, err := ratIE.RATType(); err != nil || rat != gtpv2.RATTypeWLAN && rat != gtpv2.RATTypeVirtual {
			return out, gtpv2.CauseMandatoryIEIncorrect, ratIE.ValueError(errors.New("RAT type is not WLAN"))
		}
	}
	out.handover = gtpv2.HandoverIndicated(request)
	selection := request
	if out.handover {
		// The UE asks to keep its address: the PAA then holds that address,
		// not a static reservation. The PDN connection being handed over
		// decides which addresses it keeps.
		selection = withDynamicPAA(request)
	}
	out.pdnType, out.acceptedCause, err = selectPDN(selection, profile)
	if err != nil {
		return out, out.acceptedCause, err
	}
	out.apnAMBRUplinkBPS = profile.APNAMBRUplinkBPS
	out.apnAMBRDownlinkBPS = profile.APNAMBRDownlinkBPS
	if ambrIE, ok := request.Find(gtpv2.IEAMBR, 0); ok {
		requestedUplink, requestedDownlink, err := ambrIE.AMBR()
		if err != nil {
			return out, gtpv2.CauseMandatoryIEIncorrect, err
		}
		out.apnAMBRUplinkBPS = effectiveBitrate(out.apnAMBRUplinkBPS, requestedUplink)
		out.apnAMBRDownlinkBPS = effectiveBitrate(out.apnAMBRDownlinkBPS, requestedDownlink)
	}
	// The UE's configuration request arrives as PCO or ePCO through an MME
	// or a TWAN, and as APCO through an ePDG (TS 29.274 clauses 7.2.1 and
	// 8.68, TS 24.302).
	for _, kind := range access.configuration {
		pcoIE, ok := request.Find(kind, 0)
		if !ok {
			continue
		}
		// PCO is optional and opaque to the core network (TS 24.008 clause
		// 10.5.6.3). A container this PGW cannot parse must not reject the PDN:
		// answer without PCO, as for a UE that sent none.
		uePCO, err := pcoIE.PCO()
		if err != nil {
			g.counters.pcoIgnored.Add(1)
			continue
		}
		if kind != gtpv2.IEAPCO {
			// P-CSCF restoration updates a UE through its PCO; a WLAN UE is
			// released and reconnects instead (TS 23.380 clause 5.4).
			out.pcscf = out.pcscf.merge(requestedPCSCF(uePCO, out.pdnType, kind == gtpv2.IEEPCO))
		}
		policy := gtpv2.PCOResponseProfile{}
		if out.pdnType&gtpv2.PDNTypeIPv4 != 0 {
			policy.DNSIPv4, policy.PCSCFIPv4, policy.IPv4LinkMTU = profile.DNSIPv4, profile.PCSCFIPv4, profile.IPv4LinkMTU
		}
		if out.pdnType&gtpv2.PDNTypeIPv6 != 0 {
			policy.DNSIPv6, policy.PCSCFIPv6 = profile.DNSIPv6, profile.PCSCFIPv6
		}
		responsePCO, err := gtpv2.BuildPCOResponse(uePCO, policy)
		if err != nil {
			if !errors.Is(err, gtpv2.ErrMalformedIE) {
				return out, gtpv2.CauseSystemFailure, err
			}
			// A malformed request container (for example an IPCP packet whose
			// length disagrees with its container) is skipped the same way.
			// Configuration errors in the APN profile are caught at start-up.
			g.counters.pcoIgnored.Add(1)
			continue
		}
		encode := gtpv2.NewPCOIE
		switch kind {
		case gtpv2.IEEPCO:
			encode = gtpv2.NewEPCOIE
		case gtpv2.IEAPCO:
			encode = gtpv2.NewAPCOIE
		}
		responseIE, err := encode(0, responsePCO)
		if err != nil {
			return out, gtpv2.CauseMandatoryIEIncorrect, err
		}
		if kind == gtpv2.IEEPCO {
			out.epcoResponse = &responseIE
		} else {
			out.pcoResponse = &responseIE
		}
	}
	children, err := bearerIE.Children()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, bearerIE.ValueError(err)
	}
	ebiIE, ebiOK := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	qosIE, qosOK := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
	// S5/8-U SGW F-TEID is instance 2, S2b-U ePDG instance 5, S2a-U TWAN
	// instance 6 (TS 29.274 table 7.2.1-2).
	userIE, userOK := gtpv2.FindIE(children, gtpv2.IEFTEID, access.createPeerUser)
	if !ebiOK || !qosOK || !userOK {
		return out, gtpv2.CauseMandatoryIEMissing, gtpv2.MissingRequiredIE(children, gtpv2.IEReference{Type: gtpv2.IEEBI}, gtpv2.IEReference{Type: gtpv2.IEBearerQoS}, gtpv2.IEReference{Type: gtpv2.IEFTEID, Instance: access.createPeerUser})
	}
	out.ebi, err = ebiIE.EBI()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, ebiIE.ValueError(err)
	}
	out.qos, err = qosIE.BearerQoSDetails()
	if err != nil {
		return out, gtpv2.CauseMandatoryIEIncorrect, qosIE.ValueError(err)
	}
	out.sgwUser, err = userIE.FTEID()
	out.sgwUser = out.sgwUser.InFamily(g.config.PGWUUserIP)
	if err != nil || out.sgwUser.InterfaceType != access.peerUser || !out.sgwUser.UserAddress().IsValid() {
		return out, gtpv2.CauseMandatoryIEIncorrect, userIE.ValueError(errors.New("invalid " + out.access.String() + " user-plane F-TEID"))
	}
	return out, 0, nil
}

// modifyBearerUpdate is one Bearer Context to be modified on S5.
type modifyBearerUpdate struct {
	ebi       uint8
	remote    gtpv2.FTEID
	hasRemote bool
}

// parseModifyRequest reads the optional Sender F-TEID and every Bearer
// Context to be modified (both are conditional in TS 29.274 clause 7.2.7).
// The interface types follow the PDN connection's access.
func parseModifyRequest(request gtpv2.Message, local netip.Addr, profile accessProfile) (sender gtpv2.FTEID, hasSender bool, updates []modifyBearerUpdate, err error) {
	if senderIE, ok := request.Find(gtpv2.IEFTEID, 0); ok {
		sender, err = senderIE.FTEID()
		if err != nil || sender.InterfaceType != profile.peerControl || !sender.InFamily(local).UserAddress().IsValid() {
			return gtpv2.FTEID{}, false, nil, errors.New("invalid Sender F-TEID")
		}
		hasSender = true
	}
	contexts := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
	if len(contexts) > 11 {
		return gtpv2.FTEID{}, false, nil, errors.New("too many Bearer Context IEs")
	}
	seen := make(map[uint8]struct{}, len(contexts))
	for _, grouped := range contexts {
		children, err := grouped.Children()
		if err != nil {
			return gtpv2.FTEID{}, false, nil, err
		}
		ebiIE, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		if !ok {
			return gtpv2.FTEID{}, false, nil, gtpv2.ErrMissingIE
		}
		update := modifyBearerUpdate{}
		if update.ebi, err = ebiIE.EBI(); err != nil {
			return gtpv2.FTEID{}, false, nil, err
		}
		if _, duplicate := seen[update.ebi]; duplicate {
			return gtpv2.FTEID{}, false, nil, fmt.Errorf("duplicate bearer EBI %d", update.ebi)
		}
		seen[update.ebi] = struct{}{}
		if userIE, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, 1); ok {
			update.remote, err = userIE.FTEID()
			if err != nil || update.remote.InterfaceType != profile.peerUser || !update.remote.UserAddress().IsValid() {
				return gtpv2.FTEID{}, false, nil, errors.New("invalid access peer user-plane F-TEID")
			}
			update.hasRemote = true
		}
		updates = append(updates, update)
	}
	return sender, hasSender, updates, nil
}

func validateDeleteRequest(request gtpv2.Message, current session.Session) error {
	if ebiIE, ok := request.Find(gtpv2.IEEBI, 0); ok {
		ebi, err := ebiIE.EBI()
		if err != nil || ebi != current.EBI {
			return errors.New("linked bearer EBI does not match session")
		}
	}
	if senderIE, ok := request.Find(gtpv2.IEFTEID, 0); ok {
		sender, err := senderIE.FTEID()
		sender = sender.InFamily(current.SGWControl.IP)
		if err != nil || sender.InterfaceType != profileOf(current.Access).peerControl || sender.TEID != current.SGWControl.TEID || sender.UserAddress().Unmap() != current.SGWControl.IP.Unmap() {
			return errors.New("Sender F-TEID does not match session owner")
		}
	}
	return nil
}

func createSuccessResponse(current session.Session, acceptedCause uint8, negotiatedQoS *gtpv2.IE, pcos ...*gtpv2.IE) (*gtpv2.Message, error) {
	// TS 29.274 tables 7.2.2-1 and 7.2.2-2: the PGW's S5/S8, S2b or S2a
	// control F-TEID is instance 1; its user-plane F-TEID has an instance of
	// its own per access.
	profile := profileOf(current.Access)
	control, err := gtpv2.NewFTEIDIE(1, gtpv2.EndpointFTEID(profile.localControl, current.PGWControl.TEID, current.PGWControl.IP))
	if err != nil {
		return nil, err
	}
	user, err := gtpv2.NewFTEIDIE(profile.createLocalUser, gtpv2.EndpointFTEID(profile.localUser, current.PGWUser.TEID, current.PGWUser.IP))
	if err != nil {
		return nil, err
	}
	ebi, _ := gtpv2.NewEBIIE(current.EBI, 0)
	// TS 29.274 table 7.2.2-2: return the bearer QoS when the PGW changes it.
	bearerIEs := []gtpv2.IE{ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), user, chargingIDIE(current.EffectiveChargingID())}
	if negotiatedQoS != nil {
		bearerIEs = append(bearerIEs, *negotiatedQoS)
	}
	bearer, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bearerIEs...)
	if err != nil {
		return nil, err
	}
	hostPrefix := current.UEIPv6Prefix
	if hostPrefix.IsValid() {
		hostPrefix = netip.PrefixFrom(hostPrefix.Addr().Next().Next(), 64)
	}
	paa, err := gtpv2.NewPAAIE(current.UEIPv4, hostPrefix)
	if err != nil {
		return nil, err
	}
	ambr, err := gtpv2.NewAMBRIE(0, current.APNAMBRUplinkBPS, current.APNAMBRDownlinkBPS)
	if err != nil {
		return nil, err
	}
	ies := []gtpv2.IE{gtpv2.NewCauseIE(acceptedCause, 0), control, paa, ambr}
	if current.Access == session.AccessS5 {
		// APN Restriction 0 means no restriction (TS 29.274 clause 8.57); the
		// IE is expected on S5/S8 for initial attach and PDN connectivity,
		// and S2a/S2b do not carry it.
		ies = append(ies, gtpv2.IE{Type: gtpv2.IEAPNRestriction, Value: []byte{0}})
	}
	ies = append(ies, bearer)
	for _, pco := range pcos {
		if pco != nil {
			ies = append(ies, pco.Clone())
		}
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse, TEID: current.SGWControl.TEID},
		IEs:    ies,
	}, nil
}

// An absent allocator selects the legacy TEID-based encoding. Zero is only a
// stored sentinel and never appears on the wire.
func (g *Gateway) allocateChargingID() (uint32, error) {
	if g.config.AllocateChargingID == nil {
		return 0, nil
	}
	id, err := g.config.AllocateChargingID()
	if err == nil && id == 0 {
		return 0, errors.New("charging allocator returned zero")
	}
	return id, err
}

// TS 29.274 clause 8.29 encodes the bearer charging identifier as four octets.
func chargingIDIE(id uint32) gtpv2.IE {
	value := make([]byte, 4)
	binary.BigEndian.PutUint32(value, id)
	return gtpv2.IE{Type: gtpv2.IEChargingID, Value: value}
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
	return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: teid}, IEs: ies}
}

func matchesAPN(requested, configured string) bool {
	requested = strings.ToLower(strings.TrimSpace(requested))
	configured = strings.ToLower(strings.TrimSpace(configured))
	return requested == configured || strings.HasPrefix(requested, configured+".mnc")
}

func effectiveBitrate(policy, requested uint64) uint64 {
	if policy == 0 {
		return requested
	}
	if requested == 0 || policy < requested {
		return policy
	}
	return requested
}

func (g *Gateway) resourceFailure(peer netip.AddrPort, parsed createRequest, err error) *gtpv2.Message {
	g.reject("create-session", peer, "identifier allocation failed: "+err.Error())
	return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseNoResourcesAvailable, parsed.ebi)
}

func (g *Gateway) reject(procedure string, peer netip.AddrPort, message string) {
	g.counters.rejected.Add(1)
	switch procedure {
	case "create-session":
		g.counters.createRejected.Add(1)
	case "modify-bearer":
		g.counters.modifyRejected.Add(1)
	case "delete-session":
		g.counters.deleteRejected.Add(1)
	}
	g.emit(Event{Severity: "warning", Procedure: procedure, Peer: peer, Message: message})
}
