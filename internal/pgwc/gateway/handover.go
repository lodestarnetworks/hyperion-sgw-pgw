package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Handover between E-UTRAN and WLAN with IP address preservation:
//   - E-UTRAN to untrusted WLAN, TS 23.402 clause 8.6.2.1 (and 16.10 for
//     trusted WLAN): the ePDG or TWAN sends Create Session with the Handover
//     Indication for an APN whose PDN connection this PGW serves on S5;
//   - WLAN to E-UTRAN, TS 23.402 clause 8.2.1 with TS 23.401 clause 5.3.2.1:
//     the MME's attach or PDN connectivity request with the Handover
//     Indication reaches this PGW through the SGW.
//
// The PDN connection moves in one durable step (session.Store.Handover): the
// UE keeps its addresses, the PDN its Gx session, charging identifiers and
// PGW-U session with the same TEIDs, and the PGW-U sends downlink to the new
// access at once. TS 23.401 clause 5.3.2.1 step 15 would hold E-UTRAN's
// downlink until the SGW's Modify Bearer with the Handover Indication; the
// SGW-C of this repository does not send that one, so the switch happens on
// Create Session, which loses at most the downlink sent while the attach
// completes. The left leg is then released with a Delete Bearer Request for
// its default bearer (cause #4 or #10, TS 29.274 table 8.4-1), and the
// dedicated bearers are set up again on the new access (TS 23.402 clauses
// 7.10 and 8.6.2.1).

// legReleaseAttempts bounds how often the PGW asks the left access to release
// its leg before giving up; legReleaseInterval spaces the retries.
const (
	legReleaseAttempts = 5
	legReleaseInterval = 30 * time.Second
)

// legReleases holds the PDN connections whose left leg is not yet released,
// with the attempts made in this process.
type legReleases struct {
	mu      sync.Mutex
	pending map[uint64]int
}

func (l *legReleases) add(id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending == nil {
		l.pending = make(map[uint64]int)
	}
	if _, ok := l.pending[id]; !ok {
		l.pending[id] = 0
	}
}

func (l *legReleases) attempt(id uint64) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pending[id]++
	return l.pending[id]
}

func (l *legReleases) done(id uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.pending, id)
}

func (l *legReleases) ids() []uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]uint64, 0, len(l.pending))
	for id := range l.pending {
		out = append(out, id)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (l *legReleases) count() uint64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return uint64(len(l.pending))
}

// handoverCandidate reports whether existing can move to the access of the
// request. Only E-UTRAN and WLAN swap a PDN connection; the UE must ask for
// every address family the PDN connection has, since its addresses stay.
func handoverCandidate(existing session.Session, parsed createRequest) bool {
	if existing.Access == parsed.access || existing.Access.NonThreeGPP() == parsed.access.NonThreeGPP() || existing.State != session.StateActive {
		return false
	}
	if existing.Switch != nil || existing.RateCommand != nil || existing.BearerCommand != nil {
		return false
	}
	return (!existing.UEIPv4.IsValid() || parsed.pdnType&gtpv2.PDNTypeIPv4 != 0) &&
		(!existing.UEIPv6Prefix.IsValid() || parsed.pdnType&gtpv2.PDNTypeIPv6 != 0)
}

// handoverSession moves existing to the requesting access. handled is false
// when the PDN connection is no longer a candidate once locked, so the request
// continues as a new PDN connection.
func (g *Gateway) handoverSession(parent context.Context, peer netip.AddrPort, parsed createRequest, existing session.Session) (response *gtpv2.Message, handled bool) {
	// The lock order of a PDN release (policyReleases, bearerProcedures,
	// then the striped locks), so no bearer procedure is half way through.
	defer g.policyReleases.Lock(existing.ID)()
	defer g.bearerProcedures.Lock(existing.ID)()
	state := g.holdState(existing)
	defer state.unlock()
	current, ok := state.refresh()
	if !ok || !handoverCandidate(current, parsed) || g.releasingPolicy(current) {
		return nil, false
	}
	fail := func(reason string) (*gtpv2.Message, bool) {
		g.counters.handoverFailures.Add(1)
		g.reject("create-session", peer, "handover from "+current.Access.String()+": "+reason)
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi), true
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		return fail("owning PGW-U is recovering")
	}
	defer releaseOwner()
	// A PDN connection reaching WLAN needs its PGW registered with the AAA
	// server (TS 23.402 clause 8.6.2.1); one from E-UTRAN may have none yet.
	aaaSession := current.AAASessionID
	keepAAA := true
	dropAAA := aaaSession != "" && parsed.access == session.AccessS5 && !g.config.S6bThreeGPPAccess
	if dropAAA {
		aaaSession = ""
	} else if g.config.AccessAuthorizer != nil && (parsed.access.NonThreeGPP() || aaaSession == "" && g.config.S6bThreeGPPAccess) {
		state.unlock()
		registered, cause, ok := g.registerAccess(parent, peer, parsed, aaaSession)
		if !ok {
			g.counters.handoverFailures.Add(1)
			g.reject("create-session", peer, "handover: S6b authorization failed")
			return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, cause, parsed.ebi), true
		}
		if registered != "" && registered != aaaSession {
			aaaSession, keepAAA = registered, false
			defer func() {
				if !keepAAA {
					g.config.AccessAuthorizer.Terminate(registered, AccessLogout)
				}
			}()
		}
		state.relock()
		latest, ok := state.refreshActive()
		if !ok || latest.Revision != current.Revision || g.releasingPolicy(latest) {
			return fail("PDN changed during access registration")
		}
	}

	// The new access has none of the dedicated bearers yet: take them off
	// the PGW-U, then point the default bearer at the new access.
	userSession := userPlaneSession(current)
	removed := make([]session.Bearer, 0, len(current.DedicatedBearers))
	restore := func() {
		for _, bearer := range removed {
			g.bestEffortRestorePGWUBearer(parent, current, bearer)
		}
	}
	for _, ebi := range sortedDedicatedEBIs(current) {
		bearer := current.DedicatedBearers[ebi]
		opCtx, cancel := g.operationContext(parent)
		err := g.plane(current).RemoveBearer(opCtx, &userSession, pfcpRuleIDs(bearer.Rules))
		cancel()
		if err != nil {
			restore()
			return fail("PGW-U dedicated bearer removal failed: " + err.Error())
		}
		removed = append(removed, bearer)
	}
	target := session.FTEID{TEID: parsed.sgwUser.TEID, IP: parsed.sgwUser.UserAddress().Unmap()}
	if err := g.applyRemote(parent, current, &userSession, remoteChange{ebi: current.EBI}, target); err != nil {
		restore()
		return fail("PGW-U downlink switch failed: " + err.Error())
	}
	var commandSender gtpv2.FTEID
	if parsed.access == session.AccessS5 {
		commandSender = g.commandSender(parsed.sgwControl)
	}
	moved, err := g.store.Handover(current.ID, current.Revision, func(n *session.Session) error {
		n.PreviousAccess = &session.AccessLeg{Access: n.Access, Control: n.SGWControl, EBI: n.EBI}
		n.Access, n.EBI = parsed.access, parsed.ebi
		n.SGWControl = session.FTEID{TEID: parsed.sgwControl.TEID, IP: parsed.sgwControl.InFamily(peer.Addr()).UserAddress()}
		n.SGWUser = target
		n.DedicatedBearers = make(map[uint8]session.Bearer)
		n.SGWCommandSender = commandSender
		// Receipts of the left leg's MME and HSS commands.
		n.LastCommands, n.RecentRateCommands = nil, nil
		n.AAASessionID = aaaSession
		return nil
	})
	if err != nil {
		undo, cancel := g.operationContext(rollbackContext(parent))
		_ = g.plane(current).UpdateRemote(undo, &userSession, pfcpclient.Tunnel{TEID: current.SGWUser.TEID, IP: current.SGWUser.IP})
		cancel()
		restore()
		return fail("local session commit failed: " + err.Error())
	}
	keepAAA = true
	if dropAAA && g.config.AccessAuthorizer != nil {
		g.config.AccessAuthorizer.Terminate(current.AAASessionID, AccessUserMoved)
	}
	released := make([]uint32, 0, len(removed))
	for _, bearer := range removed {
		released = append(released, bearer.PGWUser.TEID)
	}
	g.ids.release(released, 0)
	g.suspended.set(moved.ID, false)
	g.csids.forget(moved.ID)
	g.recordPCSCFSupport(moved.ID, parsed.pcscf)
	g.legs.add(moved.ID)
	if moved.Access.NonThreeGPP() {
		g.counters.handoversToWLAN.Add(1)
	} else {
		g.counters.handoversTo3GPP.Add(1)
	}

	acceptedCause := parsed.acceptedCause
	if familiesOf(moved) != parsed.pdnType {
		acceptedCause = causeNetworkPreferredPDN
	}
	var qos *gtpv2.IE
	if parsed.qos.QCI != moved.QCI || parsed.qos.Priority != moved.ARP || parsed.qos.UplinkMBR != moved.UplinkMBR || parsed.qos.DownlinkMBR != moved.DownlinkMBR {
		// TS 29.274 table 7.2.2-2: the bearer QoS the PDN connection keeps.
		ie, err := gtpv2.NewBearerQoSIEWithBitrates(0, moved.QCI, moved.ARP, moved.UplinkMBR, moved.DownlinkMBR, moved.UplinkGBR, moved.DownlinkGBR)
		if err == nil {
			qos = &ie
		}
	}
	reply, err := createSuccessResponse(moved, acceptedCause, qos, parsed.pcoResponse, parsed.epcoResponse)
	if err != nil {
		// The PDN connection has moved; the new access retries its request.
		g.emit(Event{Severity: "error", Procedure: "handover", Peer: peer, Subscriber: moved.SubscriberKey, Message: "response construction failed: " + err.Error()})
		return failureResponse(gtpv2.MessageCreateSessionResponse, parsed.sgwControl.TEID, gtpv2.CauseSystemFailure, parsed.ebi), true
	}
	reply.Upsert(gtpv2.NewRecoveryIE(g.config.RecoveryCounter))
	if g.config.FQCSID && moved.Access == session.AccessS5 {
		reply.Upsert(g.ownConnectionSet())
	}
	g.counters.createAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "handover", Peer: peer, Subscriber: moved.SubscriberKey,
		Message: fmt.Sprintf("PDN connection handed over from %s to %s with its addresses kept; %d dedicated bearer(s) to set up again", current.Access, moved.Access, len(removed))})
	id := moved.ID
	if !gtptransport.AfterResponse(parent, func() {
		g.releasePreviousLeg(parent, id)
		g.recreateBearers(parent, id, removed)
	}) {
		// Not called from a request handler (tests): the release loop retries.
		go g.recreateBearers(parent, id, removed)
	}
	return reply, true
}

func familiesOf(s session.Session) uint8 {
	var families uint8
	if s.UEIPv4.IsValid() {
		families |= gtpv2.PDNTypeIPv4
	}
	if s.UEIPv6Prefix.IsValid() {
		families |= gtpv2.PDNTypeIPv6
	}
	return families
}

// recreateBearers sets the dedicated bearers of a handed-over PDN connection
// up again on its new access, with the same policy and QoS. A bearer the new
// access refuses is lost: its traffic stays on the default bearer.
func (g *Gateway) recreateBearers(ctx context.Context, id uint64, bearers []session.Bearer) {
	for _, bearer := range bearers {
		tft, err := gtpv2.ParseBearerTFT(bearer.TFT)
		if err == nil {
			opCtx, cancel := context.WithTimeout(ctx, g.OperationTimeout())
			_, err = g.CreateDedicatedBearer(opCtx, id, DedicatedBearerPlan{
				GxRuleName: bearer.GxRuleName, PolicyID: bearer.PolicyID, QCI: bearer.QCI, ARP: bearer.ARP,
				PreemptionCapable: bearer.PreemptionCapable, PreemptionVulnerable: bearer.PreemptionVulnerable,
				UplinkMBR: bearer.UplinkMBR, DownlinkMBR: bearer.DownlinkMBR, UplinkGBR: bearer.UplinkGBR, DownlinkGBR: bearer.DownlinkGBR,
				TFT: tft,
			})
			cancel()
		}
		if err != nil {
			g.counters.handoverBearersLost.Add(1)
			g.emit(Event{Severity: "warning", Procedure: "handover", Message: fmt.Sprintf("dedicated bearer (QCI %d) not set up again after handover: %v", bearer.QCI, err)})
			continue
		}
		g.counters.handoverBearersRestored.Add(1)
	}
}

// releasePreviousLeg asks the access a PDN connection left to release it:
// Delete Bearer Request for the leg's default bearer, which releases the
// whole PDN connection there (TS 29.274 clause 7.2.9.2), with cause #4 "RAT
// changed from 3GPP to Non-3GPP" towards an SGW and #10 "Access changed from
// Non-3GPP to 3GPP" towards an ePDG or TWAN. The leg is forgotten once its
// peer confirms or no longer knows it, or after legReleaseAttempts.
func (g *Gateway) releasePreviousLeg(ctx context.Context, id uint64) {
	s, ok := g.store.Find(id)
	if !ok || s.PreviousAccess == nil {
		g.legs.done(id)
		return
	}
	leg := *s.PreviousAccess
	attempt := g.legs.attempt(id)
	confirmed := g.sendLegRelease(ctx, s.PGWControl.TEID, leg)
	if !confirmed && attempt < legReleaseAttempts {
		return // retried by runLegReleases
	}
	if !confirmed {
		g.counters.legReleaseFailures.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "handover", Peer: netip.AddrPortFrom(leg.Control.IP, 2123), Subscriber: s.SubscriberKey,
			Message: fmt.Sprintf("%s leg left by a handover not confirmed released after %d attempts; forgotten", leg.Access, attempt)})
	}
	if err := g.forgetPreviousLeg(id, leg); err != nil && !errors.Is(err, session.ErrNotFound) {
		return
	}
	if confirmed {
		g.counters.legReleases.Add(1)
	}
}

// sendLegRelease sends one Delete Bearer Request for a left leg's default
// bearer and reports whether its peer confirmed the release.
func (g *Gateway) sendLegRelease(ctx context.Context, pgwTEID uint32, leg session.AccessLeg) bool {
	cause := gtpv2.CauseAccessChangedTo3GPP
	if leg.Access == session.AccessS5 {
		cause = gtpv2.CauseRATChangedToNon3GPP
	}
	linked, err := gtpv2.NewEBIIE(leg.EBI, 0)
	if err != nil {
		return false
	}
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: leg.Control.TEID},
		IEs:    []gtpv2.IE{linked, gtpv2.NewCauseIE(cause, 0)},
	}
	opCtx, cancel := context.WithTimeout(ctx, g.bearerTimeout())
	defer cancel()
	reply, err := g.s5.DoPatient(opCtx, netip.AddrPortFrom(leg.Control.IP, 2123), request)
	return err == nil && confirmedLegRelease(reply, pgwTEID, leg.EBI)
}

// confirmedLegRelease accepts the peer's confirmation for the leg's default
// bearer, or a correlated "context not found", meaning the peer released the
// leg on its own (the UE detached there).
func confirmedLegRelease(m gtpv2.Message, pgwTEID uint32, ebi uint8) bool {
	if m.Header.MessageType != gtpv2.MessageDeleteBearerResponse || !m.Header.HasTEID {
		return false
	}
	causeIE, ok := m.Find(gtpv2.IECause, 0)
	if !ok {
		return false
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return false
	}
	if cause.Value == gtpv2.CauseContextNotFound {
		return true
	}
	linked, ok := m.Find(gtpv2.IEEBI, 0)
	if !ok || m.Header.TEID != pgwTEID || cause.Value != gtpv2.CauseRequestAccepted {
		return false
	}
	got, err := linked.EBI()
	return err == nil && got == ebi
}

// forgetPreviousLeg clears the leg once it is released, unless a newer
// handover replaced it meanwhile.
func (g *Gateway) forgetPreviousLeg(id uint64, leg session.AccessLeg) error {
	g.legs.done(id)
	s, ok := g.store.Find(id)
	if !ok {
		return session.ErrNotFound
	}
	state := g.holdState(s)
	defer state.unlock()
	current, ok := state.refresh()
	if !ok || current.PreviousAccess == nil || *current.PreviousAccess != leg {
		return nil
	}
	_, err := g.store.Update(current.ID, current.Revision, func(n *session.Session) error {
		n.PreviousAccess = nil
		return nil
	})
	return err
}

// runLegReleases retries the releases of left legs, including those
// recovered from the WAL after a restart.
func (g *Gateway) runLegReleases(ctx context.Context) {
	ticker := time.NewTicker(legReleaseInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		for _, id := range g.legs.ids() {
			if ctx.Err() != nil {
				return
			}
			g.releasePreviousLeg(ctx, id)
		}
	}
}

// withDynamicPAA clears the requested address octets of a PAA, keeping its
// PDN type and IPv6 prefix length, so PDN type selection treats a handover's
// address request as a dynamic one (TS 29.274 clause 8.14).
func withDynamicPAA(request gtpv2.Message) gtpv2.Message {
	out := request.Clone()
	for index, ie := range out.IEs {
		if ie.Type != gtpv2.IEPAA || ie.Instance != 0 || len(ie.Value) < 1 {
			continue
		}
		start := 1
		if ie.Value[0]&0x07 != gtpv2.PDNTypeIPv4 {
			start = 2 // IPv6 prefix length
		}
		for i := start; i < len(ie.Value); i++ {
			out.IEs[index].Value[i] = 0
		}
	}
	return out
}
