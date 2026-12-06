package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var (
	ErrSessionNotFound = errors.New("pgwc: session not found")
	ErrBearerNotFound  = errors.New("pgwc: dedicated bearer not found")
	ErrBearerRejected  = errors.New("pgwc: dedicated bearer procedure rejected")
)

// DedicatedBearerPlan is the policy input for a PGW-initiated Create Bearer
// procedure. EBI zero asks the MME to assign an identity across all PDNs of
// the UE, including any served by other PGW-C instances.
type DedicatedBearerPlan struct {
	GxRuleName           []byte
	PolicyID             string
	EBI                  uint8
	QCI                  uint8
	ARP                  uint8
	PreemptionCapable    bool
	PreemptionVulnerable bool
	UplinkMBR            uint64
	DownlinkMBR          uint64
	UplinkGBR            uint64
	DownlinkGBR          uint64
	TFT                  gtpv2.TrafficFlowTemplate
}

type DedicatedBearerQoS struct {
	QCI                  uint8
	ARP                  uint8
	PreemptionCapable    bool
	PreemptionVulnerable bool
	UplinkMBR            uint64
	DownlinkMBR          uint64
	UplinkGBR            uint64
	DownlinkGBR          uint64
}

func (g *Gateway) CreateDedicatedBearer(parent context.Context, sessionID uint64, plan DedicatedBearerPlan) (session.Bearer, error) {
	g.counters.createBearerRequests.Add(1)
	accepted := false
	defer func() {
		if !accepted {
			g.counters.createBearerRejected.Add(1)
			g.counters.rejected.Add(1)
		}
	}()
	current, ok := g.store.Find(sessionID)
	if !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	defer g.bearerProcedures.Lock(current.ID)()
	state := g.holdState(current)
	defer state.unlock()
	current, ok = state.refreshActive()
	if !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	if c := current.BearerCommand; c != nil && (plan.EBI == 0 || c.EBI == plan.EBI) {
		return session.Bearer{}, ErrBearerRejected
	}
	if current.Switch != nil || current.RateCommand != nil {
		return session.Bearer{}, errSwitchPending
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		return session.Bearer{}, fmt.Errorf("%w: owning PGW-U is recovering", ErrBearerRejected)
	}
	defer releaseOwner()
	if g.releasingPolicy(current) || current.State != session.StateActive || len(current.DedicatedBearers) >= session.MaxDedicatedBearers {
		return session.Bearer{}, fmt.Errorf("%w: session is not active or has no bearer slots", ErrBearerRejected)
	}
	plan.PolicyID = strings.TrimSpace(plan.PolicyID)
	if plan.PolicyID != "" {
		if !session.ValidPolicyID(plan.PolicyID) {
			return session.Bearer{}, fmt.Errorf("%w: invalid policy identity", ErrBearerRejected)
		}
		for _, bearer := range current.DedicatedBearers {
			if bearer.PolicyID == plan.PolicyID {
				return session.Bearer{}, fmt.Errorf("%w: policy identity %q already exists", ErrBearerRejected, plan.PolicyID)
			}
		}
	}
	if g.config.PGWUQCI1UserIP != g.config.PGWUUserIP && len(current.DedicatedBearers) != 0 {
		return session.Bearer{}, fmt.Errorf("%w: this PGW-U supports one QCI 1 dedicated bearer per UE", ErrBearerRejected)
	}
	qos := DedicatedBearerQoS{
		QCI: plan.QCI, ARP: plan.ARP, PreemptionCapable: plan.PreemptionCapable, PreemptionVulnerable: plan.PreemptionVulnerable,
		UplinkMBR: plan.UplinkMBR, DownlinkMBR: plan.DownlinkMBR, UplinkGBR: plan.UplinkGBR, DownlinkGBR: plan.DownlinkGBR,
	}
	if err := validateDedicatedQoS(qos); err != nil {
		return session.Bearer{}, err
	}
	if _, known := gtpv2.NonGBRQCI(qos.QCI); !known && (current.APNAMBRUplinkBPS != 0 || current.APNAMBRDownlinkBPS != 0) {
		return session.Bearer{}, fmt.Errorf("%w: no configured resource type for QCI %d", ErrBearerRejected, qos.QCI)
	}
	rawTFT, err := gtpv2.MarshalBearerTFT(plan.TFT)
	if err != nil {
		return session.Bearer{}, err
	}
	canonicalTFT, err := gtpv2.ParseBearerTFT(rawTFT)
	if err != nil || canonicalTFT.Operation != gtpv2.TFTOperationCreate {
		return session.Bearer{}, fmt.Errorf("%w: dedicated bearer requires a create TFT", ErrBearerRejected)
	}
	uplinkPDRs, downlinkPDRs, err := directionalPDRCounts(canonicalTFT)
	if err != nil {
		return session.Bearer{}, err
	}
	if uplinkPDRs+downlinkPDRs > 64 {
		return session.Bearer{}, fmt.Errorf("%w: TFT expands beyond 64 PDRs", ErrBearerRejected)
	}
	if plan.EBI != 0 {
		if err := g.checkFreeDedicatedEBI(current, plan.EBI); err != nil {
			return session.Bearer{}, err
		}
	}
	rules, err := allocateBearerRuleIDs(current, uplinkPDRs, downlinkPDRs)
	if err != nil {
		return session.Bearer{}, err
	}
	localTEID, err := g.ids.allocateTEID()
	if err != nil {
		return session.Bearer{}, err
	}
	committed := false
	defer func() {
		if !committed {
			g.ids.release([]uint32{localTEID}, 0)
		}
	}()
	localIP, err := g.dedicatedUserIP(current.PGWUser.IP, qos.QCI)
	if err != nil {
		return session.Bearer{}, err
	}
	local := session.FTEID{TEID: localTEID, IP: localIP}
	chargingID, err := g.allocateChargingID()
	if err != nil {
		return session.Bearer{}, err
	}
	newBearer := session.Bearer{ChargingID: chargingID, PGWUser: local}
	request, err := createBearerRequest(current, plan.EBI, newBearer, qos, canonicalTFT)
	if err != nil {
		return session.Bearer{}, err
	}
	state.unlock()
	response, err := g.doBearerRequest(parent, current, request)
	state.relock()
	if err != nil {
		return session.Bearer{}, err
	}
	// The PDN may have been modified (Service Request) or deleted while the
	// SGW, MME and UE handled the request.
	if current, ok = state.refreshActive(); !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	ebi, remote, err := parseCreateBearerResponse(response, current, plan.EBI, local)
	if err != nil {
		return session.Bearer{}, err
	}
	// The response identifies the bearer. Never send Delete Bearer for a
	// conflicting identifier: it could belong to an existing PDN or policy.
	if err := g.checkFreeDedicatedEBI(current, ebi); err != nil {
		return session.Bearer{}, err
	}
	bearerPlan := pfcpclient.BearerPlan{
		Rules: rules,
		Local: pfcpclient.Tunnel{TEID: local.TEID, IP: local.IP}, Remote: pfcpclient.Tunnel{TEID: remote.TEID, IP: remote.IP},
		UplinkBitrate: qos.UplinkMBR, DownlinkBitrate: qos.DownlinkMBR, QCI: qos.QCI, ARP: qos.ARP, TFT: canonicalTFT,
		// Dedicated bearers of an online-charged PDN share its rating group.
		QuotaURR: g.bearerQuotaURR(current),
	}
	userSession := userPlaneSession(current)
	opCtx, cancel := g.operationContext(parent)
	err = g.plane(current).AddBearer(opCtx, &userSession, bearerPlan)
	cancel()
	if err != nil {
		g.bestEffortDeleteSGWBearer(parent, current, ebi)
		return session.Bearer{}, fmt.Errorf("install PGW-U dedicated bearer: %w", err)
	}
	installedPFCP := true
	rollback := func() {
		if installedPFCP {
			opCtx, cancel := g.operationContext(rollbackContext(parent))
			_ = g.plane(current).RemoveBearer(opCtx, &userSession, rules)
			cancel()
		}
		g.bestEffortDeleteSGWBearer(parent, current, ebi)
	}
	storedBearer := session.Bearer{
		ChargingID: chargingID, PolicyID: plan.PolicyID, EBI: ebi, QCI: qos.QCI, ARP: qos.ARP,
		PreemptionCapable: qos.PreemptionCapable, PreemptionVulnerable: qos.PreemptionVulnerable,
		UplinkMBR: qos.UplinkMBR, DownlinkMBR: qos.DownlinkMBR, UplinkGBR: qos.UplinkGBR, DownlinkGBR: qos.DownlinkGBR,
		SGWUser: remote, PGWUser: local, Rules: sessionRuleIDs(rules), TFT: append([]byte(nil), rawTFT...),
	}
	if g.config.ReportBearerLoss {
		storedBearer.GxRuleName = append([]byte(nil), plan.GxRuleName...)
	}
	updated, err := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
		if candidate.DedicatedBearers == nil {
			candidate.DedicatedBearers = make(map[uint8]session.Bearer)
		}
		if _, exists := candidate.DedicatedBearers[ebi]; exists {
			return fmt.Errorf("%w: EBI %d already exists", ErrBearerRejected, ebi)
		}
		candidate.DedicatedBearers[ebi] = storedBearer
		return nil
	})
	if err != nil {
		rollback()
		return session.Bearer{}, fmt.Errorf("commit PGW-C dedicated bearer: %w", err)
	}
	installedPFCP = false
	committed = true
	accepted = true
	g.counters.createBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "create-bearer", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: fmt.Sprintf("dedicated bearer EBI %d activated", ebi)})
	return updated.DedicatedBearers[ebi], nil
}

func (g *Gateway) UpdateDedicatedBearer(parent context.Context, sessionID uint64, ebi uint8, qos DedicatedBearerQoS) (session.Bearer, error) {
	return g.UpdateOwnedDedicatedBearer(parent, sessionID, ebi, "", qos)
}

// UpdateOwnedDedicatedBearer compares the expected policy under the same
// subscriber and session locks that protect EBI allocation and reuse.
func (g *Gateway) UpdateOwnedDedicatedBearer(parent context.Context, sessionID uint64, ebi uint8, policyID string, qos DedicatedBearerQoS) (session.Bearer, error) {
	return g.updateDedicatedBearer(parent, sessionID, ebi, policyID, qos, "", nil)
}

func (g *Gateway) updateDedicatedBearer(parent context.Context, sessionID uint64, ebi uint8, policyID string, qos DedicatedBearerQoS, gxID string, owner *DedicatedQoSOwner) (session.Bearer, error) {
	g.counters.updateBearerRequests.Add(1)
	accepted := false
	defer func() {
		if !accepted {
			g.counters.updateBearerRejected.Add(1)
			g.counters.rejected.Add(1)
		}
	}()
	if err := validateDedicatedQoS(qos); err != nil {
		return session.Bearer{}, err
	}
	current, ok := g.store.Find(sessionID)
	if !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	defer g.bearerProcedures.Lock(current.ID)()
	state := g.holdState(current)
	defer state.unlock()
	current, ok = state.refreshActive()
	if !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	if c := current.BearerCommand; c != nil && c.EBI == ebi {
		return session.Bearer{}, ErrBearerRejected
	}
	if current.Switch != nil || current.RateCommand != nil {
		return session.Bearer{}, errSwitchPending
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		if owner != nil {
			return session.Bearer{}, ErrAmendmentOwnerRecovering
		}
		return session.Bearer{}, fmt.Errorf("%w: owning PGW-U is recovering", ErrBearerRejected)
	}
	defer releaseOwner()
	bearer, ok := current.DedicatedBearers[ebi]
	if !ok || g.releasingPolicy(current) || (policyID != "" && bearer.PolicyID != policyID) {
		return session.Bearer{}, ErrBearerNotFound
	}
	if owner != nil {
		if current.GxSessionID != gxID || !g.GxDedicatedRulesAllowed(current.APN) || !owner.matches(current, bearer, qos) {
			return session.Bearer{}, ErrBearerNotFound
		}
		if bearerQoS(bearer) == qos {
			accepted = true
			g.counters.updateBearerAccepted.Add(1)
			return bearer, nil
		}
	}
	expectedUserIP, err := g.dedicatedUserIP(current.PGWUser.IP, qos.QCI)
	if err != nil {
		return session.Bearer{}, err
	}
	if bearer.PGWUser.IP.Unmap() != expectedUserIP {
		return session.Bearer{}, fmt.Errorf("%w: changing QCI would require a new PGW-U F-TEID", ErrBearerRejected)
	}
	request, err := updateBearerRequest(current, ebi, qos)
	if err != nil {
		return session.Bearer{}, err
	}
	rules := pfcpRuleIDs(bearer.Rules)
	userSession := userPlaneSession(current)
	opCtx, cancel := g.operationContext(parent)
	err = g.plane(current).UpdateBearerQoS(opCtx, &userSession, rules, qos.QCI, qos.ARP, qos.UplinkMBR, qos.DownlinkMBR)
	cancel()
	if err != nil {
		return session.Bearer{}, fmt.Errorf("update PGW-U dedicated bearer: %w", err)
	}
	rollbackPFCP := func() {
		if owner != nil {
			live, exists := state.refreshActive()
			if !exists || live.GxSessionID != gxID || live.DedicatedBearers[ebi].PGWUser != owner.Tunnel {
				return
			}
		}
		opCtx, cancel := g.operationContext(rollbackContext(parent))
		_ = g.plane(current).UpdateBearerQoS(opCtx, &userSession, rules, bearer.QCI, bearer.ARP, bearer.UplinkMBR, bearer.DownlinkMBR)
		cancel()
	}
	state.unlock()
	response, err := g.doBearerRequest(parent, current, request)
	state.relock()
	if err != nil {
		rollbackPFCP()
		return session.Bearer{}, err
	}
	if err := parseBearerResponse(response, current.PGWControl.TEID, ebi); err != nil {
		rollbackPFCP()
		return session.Bearer{}, err
	}
	if current, ok = state.refreshActive(); !ok {
		return session.Bearer{}, ErrSessionNotFound
	}
	updated, err := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
		changed, exists := candidate.DedicatedBearers[ebi]
		if !exists {
			return ErrBearerNotFound
		}
		changed.QCI, changed.ARP = qos.QCI, qos.ARP
		changed.PreemptionCapable, changed.PreemptionVulnerable = qos.PreemptionCapable, qos.PreemptionVulnerable
		changed.UplinkMBR, changed.DownlinkMBR = qos.UplinkMBR, qos.DownlinkMBR
		changed.UplinkGBR, changed.DownlinkGBR = qos.UplinkGBR, qos.DownlinkGBR
		candidate.DedicatedBearers[ebi] = changed
		return nil
	})
	if err != nil {
		rollbackPFCP()
		g.bestEffortUpdateSGWBearer(parent, current, bearer)
		return session.Bearer{}, fmt.Errorf("commit PGW-C bearer QoS: %w", err)
	}
	accepted = true
	g.counters.updateBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "update-bearer", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: fmt.Sprintf("dedicated bearer EBI %d updated", ebi)})
	return updated.DedicatedBearers[ebi], nil
}

func (g *Gateway) dedicatedUserIP(defaultIP netip.Addr, qci uint8) (netip.Addr, error) {
	if len(g.byUserIP) > 0 || g.config.PGWUQCI1UserIP == g.config.PGWUUserIP {
		return defaultIP, nil
	}
	if qci != 1 {
		return netip.Addr{}, fmt.Errorf("%w: configured dedicated user plane currently supports QCI 1 only", ErrBearerRejected)
	}
	return g.config.PGWUQCI1UserIP, nil
}

func (g *Gateway) DeleteDedicatedBearer(parent context.Context, sessionID uint64, ebi uint8) error {
	return g.DeleteOwnedDedicatedBearer(parent, sessionID, ebi, "")
}

// DeleteOwnedDedicatedBearer fences a policy delete against an EBI that has
// already been reassigned to another rule.
func (g *Gateway) DeleteOwnedDedicatedBearer(parent context.Context, sessionID uint64, ebi uint8, policyID string) error {
	g.counters.deleteBearerRequests.Add(1)
	accepted := false
	defer func() {
		if !accepted {
			g.counters.deleteBearerRejected.Add(1)
			g.counters.rejected.Add(1)
		}
	}()
	current, ok := g.store.Find(sessionID)
	if !ok {
		return ErrSessionNotFound
	}
	defer g.bearerProcedures.Lock(current.ID)()
	state := g.holdState(current)
	defer state.unlock()
	current, ok = state.refreshActive()
	if !ok {
		return ErrSessionNotFound
	}
	if c := current.BearerCommand; c != nil && c.EBI == ebi {
		return ErrBearerRejected
	}
	if current.Switch != nil || current.RateCommand != nil {
		return errSwitchPending
	}
	releaseOwner, ready := g.admitOwner(current)
	if !ready {
		return fmt.Errorf("%w: owning PGW-U is recovering", ErrBearerRejected)
	}
	defer releaseOwner()
	bearer, ok := current.DedicatedBearers[ebi]
	if !ok || g.releasingPolicy(current) || (policyID != "" && bearer.PolicyID != policyID) {
		return ErrBearerNotFound
	}
	rules := pfcpRuleIDs(bearer.Rules)
	userSession := userPlaneSession(current)
	opCtx, cancel := g.operationContext(parent)
	err := g.plane(current).RemoveBearer(opCtx, &userSession, rules)
	cancel()
	if err != nil {
		return fmt.Errorf("remove PGW-U dedicated bearer: %w", err)
	}
	restorePFCP := func() { g.bestEffortRestorePGWUBearer(parent, current, bearer) }
	request, err := deleteBearerRequest(current, ebi)
	if err != nil {
		restorePFCP()
		return err
	}
	state.unlock()
	response, err := g.doBearerRequest(parent, current, request)
	state.relock()
	if err != nil {
		restorePFCP()
		return err
	}
	if err := parseBearerResponse(response, current.PGWControl.TEID, ebi); err != nil {
		restorePFCP()
		return err
	}
	if current, ok = state.refreshActive(); !ok {
		// The whole PDN went away meanwhile, taking the bearer with it.
		g.ids.release([]uint32{bearer.PGWUser.TEID}, 0)
		accepted = true
		return nil
	}
	if _, err := g.store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
		if _, exists := candidate.DedicatedBearers[ebi]; !exists {
			return ErrBearerNotFound
		}
		delete(candidate.DedicatedBearers, ebi)
		return nil
	}); err != nil {
		restorePFCP()
		g.bestEffortCreateSGWBearer(parent, current, bearer)
		return fmt.Errorf("commit PGW-C bearer deletion: %w", err)
	}
	g.ids.release([]uint32{bearer.PGWUser.TEID}, 0)
	accepted = true
	g.counters.deleteBearerAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "delete-bearer", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: fmt.Sprintf("dedicated bearer EBI %d deleted", ebi)})
	return nil
}

func validateDedicatedQoS(qos DedicatedBearerQoS) error {
	if qos.QCI == 0 || qos.QCI == 255 || qos.ARP == 0 || qos.ARP > 15 {
		return fmt.Errorf("%w: invalid QCI/ARP", ErrBearerRejected)
	}
	const maxBitrate = uint64(^uint32(0)) * 1000
	for _, rate := range []uint64{qos.UplinkMBR, qos.DownlinkMBR, qos.UplinkGBR, qos.DownlinkGBR} {
		if rate%1000 != 0 || rate > maxBitrate {
			return fmt.Errorf("%w: bitrate must be whole kbps within PFCP's range", ErrBearerRejected)
		}
	}
	if qos.UplinkGBR > qos.UplinkMBR || qos.DownlinkGBR > qos.DownlinkMBR {
		return fmt.Errorf("%w: GBR exceeds MBR", ErrBearerRejected)
	}
	return nil
}

func directionalPDRCounts(tft gtpv2.TrafficFlowTemplate) (int, int, error) {
	plans, err := pfcpclient.SDFPlansFromTFT(tft)
	if err != nil {
		return 0, 0, err
	}
	uplink, downlink := 0, 0
	for _, plan := range plans {
		switch plan.Direction {
		case gtpv2.TFTDirectionUplink:
			uplink++
		case gtpv2.TFTDirectionDownlink:
			downlink++
		case gtpv2.TFTDirectionBidirectional:
			uplink++
			downlink++
		}
	}
	if uplink == 0 || downlink == 0 {
		return 0, 0, fmt.Errorf("%w: TFT must cover uplink and downlink", ErrBearerRejected)
	}
	return uplink, downlink, nil
}

func (g *Gateway) checkFreeDedicatedEBI(current session.Session, ebi uint8) error {
	if ebi < 5 || ebi > 15 || ebi == current.EBI {
		return fmt.Errorf("%w: invalid dedicated EBI %d", ErrBearerRejected, ebi)
	}
	if _, inUse := g.store.FindByAccessBearer(current.SubscriberKey, current.Access, ebi); inUse {
		return fmt.Errorf("%w: EBI %d already exists for this subscriber", ErrBearerRejected, ebi)
	}
	return nil
}

func allocateBearerRuleIDs(current session.Session, uplinkCount, downlinkCount int) (pfcpclient.RuleIDs, error) {
	usedPDR := map[uint16]bool{1: true, 2: true}
	usedFAR := map[uint32]bool{1: true, 2: true}
	usedQER := map[uint32]bool{1: true}
	usedURR := map[uint32]bool{1: true}
	for _, bearer := range current.DedicatedBearers {
		for _, id := range append(append([]uint16(nil), bearer.Rules.UplinkPDRs...), bearer.Rules.DownlinkPDRs...) {
			usedPDR[id] = true
		}
		usedFAR[bearer.Rules.UplinkFAR], usedFAR[bearer.Rules.DownlinkFAR] = true, true
		usedQER[bearer.Rules.QER], usedURR[bearer.Rules.URR] = true, true
	}
	pdrs, err := freePDRIDs(usedPDR, uplinkCount+downlinkCount)
	if err != nil {
		return pfcpclient.RuleIDs{}, err
	}
	fars, err := freeUint32IDs(usedFAR, 2)
	if err != nil {
		return pfcpclient.RuleIDs{}, err
	}
	qers, err := freeUint32IDs(usedQER, 1)
	if err != nil {
		return pfcpclient.RuleIDs{}, err
	}
	urrs, err := freeUint32IDs(usedURR, 1)
	if err != nil {
		return pfcpclient.RuleIDs{}, err
	}
	return pfcpclient.RuleIDs{
		UplinkPDRs: pdrs[:uplinkCount], DownlinkPDRs: pdrs[uplinkCount:],
		UplinkFAR: fars[0], DownlinkFAR: fars[1], QER: qers[0], URR: urrs[0],
	}, nil
}

func freePDRIDs(used map[uint16]bool, count int) ([]uint16, error) {
	out := make([]uint16, 0, count)
	for id := uint32(1); id <= uint32(^uint16(0)) && len(out) < count; id++ {
		if !used[uint16(id)] {
			out = append(out, uint16(id))
		}
	}
	if len(out) != count {
		return nil, fmt.Errorf("%w: PDR ID space exhausted", ErrBearerRejected)
	}
	return out, nil
}

func freeUint32IDs(used map[uint32]bool, count int) ([]uint32, error) {
	out := make([]uint32, 0, count)
	for id := uint64(1); id <= uint64(^uint32(0)) && len(out) < count; id++ {
		if !used[uint32(id)] {
			out = append(out, uint32(id))
		}
	}
	if len(out) != count {
		return nil, fmt.Errorf("%w: PFCP rule ID space exhausted", ErrBearerRejected)
	}
	return out, nil
}

func createBearerRequest(current session.Session, ebi uint8, bearer session.Bearer, qos DedicatedBearerQoS, tft gtpv2.TrafficFlowTemplate) (gtpv2.Message, error) {
	linked, err := gtpv2.NewEBIIE(current.EBI, 0)
	if err != nil {
		return gtpv2.Message{}, err
	}
	// The grouped EBI remains mandatory even when the MME must assign it.
	ebiIE := gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}}
	if ebi != 0 {
		ebiIE, err = gtpv2.NewEBIIE(ebi, 0)
		if err != nil {
			return gtpv2.Message{}, err
		}
	}
	tftIE, err := gtpv2.NewBearerTFTIE(0, tft)
	if err != nil {
		return gtpv2.Message{}, err
	}
	// S5/8-U PGW F-TEID is instance 1, S2b-U PGW instance 4, S2a-U PGW
	// instance 5 (TS 29.274 table 7.2.3-2).
	profile := profileOf(current.Access)
	user, err := gtpv2.NewFTEIDIE(profile.bearerLocalUser, gtpv2.EndpointFTEID(profile.localUser, bearer.PGWUser.TEID, bearer.PGWUser.IP))
	if err != nil {
		return gtpv2.Message{}, err
	}
	qosIE, err := newBearerQoSIE(qos)
	if err != nil {
		return gtpv2.Message{}, err
	}
	contextIE, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, tftIE, user, qosIE, chargingIDIE(bearer.EffectiveChargingID()))
	if err != nil {
		return gtpv2.Message{}, err
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: current.SGWControl.TEID},
		IEs:    []gtpv2.IE{linked, contextIE},
	}, nil
}

func updateBearerRequest(current session.Session, ebi uint8, qos DedicatedBearerQoS) (gtpv2.Message, error) {
	ebiIE, err := gtpv2.NewEBIIE(ebi, 0)
	if err != nil {
		return gtpv2.Message{}, err
	}
	qosIE, err := newBearerQoSIE(qos)
	if err != nil {
		return gtpv2.Message{}, err
	}
	contextIE, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, qosIE)
	if err != nil {
		return gtpv2.Message{}, err
	}
	// TS 29.274 tables 7.2.15-1/2: every Update Bearer Request carries
	// this PDN's authorized APN-AMBR, even when only a dedicated QCI changes.
	ambr, err := gtpv2.NewAMBRIE(0, current.APNAMBRUplinkBPS, current.APNAMBRDownlinkBPS)
	if err != nil {
		return gtpv2.Message{}, fmt.Errorf("%w: cannot encode the PDN's APN-AMBR: %v", ErrBearerRejected, err)
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: current.SGWControl.TEID},
		IEs:    []gtpv2.IE{contextIE, ambr},
	}, nil
}

func deleteBearerRequest(current session.Session, ebi uint8) (gtpv2.Message, error) {
	ebiIE, err := gtpv2.NewEBIIE(ebi, 1)
	if err != nil {
		return gtpv2.Message{}, err
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: current.SGWControl.TEID},
		IEs:    []gtpv2.IE{ebiIE},
	}, nil
}

func newBearerQoSIE(qos DedicatedBearerQoS) (gtpv2.IE, error) {
	ie, err := gtpv2.NewBearerQoSIEWithBitrates(0, qos.QCI, qos.ARP, qos.UplinkMBR, qos.DownlinkMBR, qos.UplinkGBR, qos.DownlinkGBR)
	if err != nil {
		return gtpv2.IE{}, err
	}
	// Keep the priority level (bits 6-3) and set PCI/PVI in the configured encoding.
	ie.Value[0] = ie.Value[0]&0x3c | gtpv2.PreemptionBits(qos.PreemptionCapable, qos.PreemptionVulnerable)
	return ie, nil
}

// bearerProcedureTimeout bounds an S5 Create, Update or Delete Bearer. It is
// longer than the SGW-C's own S11 wait so the SGW's answer, even a failure,
// always arrives before the PGW gives up.
const bearerProcedureTimeout = 12 * time.Second

// rollbackContext detaches a compensating step from the caller's deadline and
// cancellation; the step still applies its own procedure timeout. A forward
// step that failed because the caller's deadline ran out (the policy API
// request timeout, a Gx answer budget) would otherwise hand its rollback an
// already-expired context: the rollback fails at once and PGW-C, PGW-U and
// SGW-C disagree about the bearer. Seen on the live canary on 25 Nov 2026: a
// Delete Bearer timed out, the PGW-U rules stayed removed and PGW-C kept the
// policy. PGW-C commits a deletion only on the Delete Bearer Response
// (TS 23.401 5.4.4.1), so without one its PGW-U rules must be put back too.
func rollbackContext(parent context.Context) context.Context {
	return context.WithoutCancel(parent)
}

func (g *Gateway) bearerTimeout() time.Duration {
	if g.config.BearerProcedureTimeout > 0 {
		return g.config.BearerProcedureTimeout
	}
	return max(g.config.ProcedureTimeout, bearerProcedureTimeout)
}

// OperationTimeout is the end-to-end budget of one dedicated-bearer operation
// for a caller that bounds it, such as the policy API: the PGW-U change before
// the S5 request, the S5 bearer procedure, and the PGW-U change after it. A
// shorter caller deadline gives up while the SGW-C is still waiting on the MME
// (paging an ECM-IDLE UE, TS 23.401 5.4.1), so a late answer is lost and the
// SGW-C, MME and UE may keep a bearer that PGW-C has given up on.
func (g *Gateway) OperationTimeout() time.Duration {
	return g.bearerTimeout() + 2*g.config.ProcedureTimeout
}

// RollbackAllowance is the extra time a failed operation can take to undo its
// effects (one S5 bearer request and one PGW-U change). An HTTP write timeout
// must leave room for it on top of OperationTimeout.
func (g *Gateway) RollbackAllowance() time.Duration {
	return g.bearerTimeout() + g.config.ProcedureTimeout
}

func (g *Gateway) doBearerRequest(parent context.Context, current session.Session, request gtpv2.Message) (gtpv2.Message, error) {
	opCtx, cancel := context.WithTimeout(parent, g.bearerTimeout())
	defer cancel()
	if t := triggeredS5From(parent); t != nil && !t.attempted {
		// The first bearer request answers a Bearer Resource Command, on its
		// sequence number and with its PTI (TS 29.274 clauses 7.2.5, 7.6).
		t.attempted = true
		request = request.Clone()
		request.Upsert(t.pti)
		var response gtpv2.Message
		var err error
		switch request.Header.MessageType {
		case gtpv2.MessageCreateBearerRequest:
			response, err = g.s5.DoTriggeredCreateBearer(opCtx, t.peer, t.sequence, request)
		case gtpv2.MessageUpdateBearerRequest:
			response, err = g.s5.DoTriggeredUpdateBearer(opCtx, t.peer, t.sequence, request)
		default:
			response, err = g.s5.DoTriggeredDeleteBearer(opCtx, t.peer, t.sequence, request)
		}
		return response, err
	}
	response, err := g.s5.DoPatient(opCtx, bearerPeer(current), request)
	if err != nil {
		return gtpv2.Message{}, err
	}
	return response, nil
}

func parseCreateBearerResponse(response gtpv2.Message, current session.Session, expectedEBI uint8, local session.FTEID) (uint8, session.FTEID, error) {
	children, assigned, err := acceptedBearerContext(response, current.PGWControl.TEID, expectedEBI)
	if err != nil {
		return 0, session.FTEID{}, err
	}
	// TS 29.274 table 7.2.4-2: the access peer's user-plane F-TEID is S5/8-U
	// SGW instance 2, S2b-U ePDG instance 8 or S2a-U TWAN instance 10; the
	// echoed PGW F-TEID is instance 3, 9 or 11.
	profile := profileOf(current.Access)
	remoteIE, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, profile.bearerPeerUser)
	if !ok {
		return 0, session.FTEID{}, fmt.Errorf("%w: Create Bearer response omitted the %s user-plane F-TEID", ErrBearerRejected, current.Access)
	}
	remote, err := remoteIE.FTEID()
	remote = remote.InFamily(local.IP)
	if err != nil || remote.InterfaceType != profile.peerUser || !remote.UserAddress().IsValid() || remote.TEID == 0 {
		return 0, session.FTEID{}, fmt.Errorf("%w: invalid %s user-plane F-TEID", ErrBearerRejected, current.Access)
	}
	if returnedLocalIE, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, profile.bearerEchoPGW); ok {
		returnedLocal, err := returnedLocalIE.FTEID()
		returnedLocal = returnedLocal.InFamily(local.IP)
		if err != nil || returnedLocal.InterfaceType != profile.localUser || returnedLocal.TEID != local.TEID || returnedLocal.UserAddress().Unmap() != local.IP.Unmap() {
			return 0, session.FTEID{}, fmt.Errorf("%w: access peer returned the wrong PGW user-plane F-TEID", ErrBearerRejected)
		}
	}
	return assigned, session.FTEID{TEID: remote.TEID, IP: remote.UserAddress().Unmap()}, nil
}

func parseBearerResponse(response gtpv2.Message, expectedTEID uint32, expectedEBI uint8) error {
	_, _, err := acceptedBearerContext(response, expectedTEID, expectedEBI)
	return err
}

func acceptedBearerContext(response gtpv2.Message, expectedTEID uint32, expectedEBI uint8) ([]gtpv2.IE, uint8, error) {
	if !response.Header.HasTEID || response.Header.TEID != expectedTEID {
		return nil, 0, fmt.Errorf("%w: response has wrong PGW control TEID", ErrBearerRejected)
	}
	causeIE, ok := response.Find(gtpv2.IECause, 0)
	if !ok {
		return nil, 0, fmt.Errorf("%w: response omitted Cause IE", ErrBearerRejected)
	}
	cause, err := causeIE.Cause()
	if err != nil {
		return nil, 0, fmt.Errorf("%w: invalid response cause", ErrBearerRejected)
	}
	if cause.Value != gtpv2.CauseRequestAccepted {
		return nil, 0, fmt.Errorf("%w: GTP cause %d", ErrBearerRejected, cause.Value)
	}
	children, ebi, err := response.AcceptedBearerContext(expectedEBI)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %v", ErrBearerRejected, err)
	}
	return children, ebi, nil
}

func bearerPeer(current session.Session) netip.AddrPort {
	return netip.AddrPortFrom(current.SGWControl.IP.Unmap(), 2123)
}

func (g *Gateway) bestEffortDeleteSGWBearer(parent context.Context, current session.Session, ebi uint8) {
	request, err := deleteBearerRequest(current, ebi)
	if err != nil {
		return
	}
	var response gtpv2.Message
	response, err = g.doBearerRequest(rollbackContext(parent), current, request)
	if err == nil {
		err = parseBearerResponse(response, current.PGWControl.TEID, ebi)
	}
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "create-bearer-rollback", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: "could not remove provisional SGW bearer: " + err.Error()})
	}
}

func (g *Gateway) bestEffortUpdateSGWBearer(parent context.Context, current session.Session, bearer session.Bearer) {
	qos := DedicatedBearerQoS{
		QCI: bearer.QCI, ARP: bearer.ARP, PreemptionCapable: bearer.PreemptionCapable, PreemptionVulnerable: bearer.PreemptionVulnerable,
		UplinkMBR: bearer.UplinkMBR, DownlinkMBR: bearer.DownlinkMBR, UplinkGBR: bearer.UplinkGBR, DownlinkGBR: bearer.DownlinkGBR,
	}
	request, err := updateBearerRequest(current, bearer.EBI, qos)
	if err == nil {
		var response gtpv2.Message
		response, err = g.doBearerRequest(rollbackContext(parent), current, request)
		if err == nil {
			err = parseBearerResponse(response, current.PGWControl.TEID, bearer.EBI)
		}
	}
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "update-bearer-rollback", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: "could not restore SGW bearer QoS: " + err.Error()})
	}
}

func (g *Gateway) bestEffortRestorePGWUBearer(parent context.Context, current session.Session, bearer session.Bearer) {
	tft, err := gtpv2.ParseBearerTFT(bearer.TFT)
	if err == nil {
		userSession := userPlaneSession(current)
		kept := userSession.Bearers[:0]
		for _, installed := range userSession.Bearers {
			if installed.Rules.QER != bearer.Rules.QER {
				kept = append(kept, installed)
			}
		}
		userSession.Bearers = kept
		opCtx, cancel := g.operationContext(rollbackContext(parent))
		err = g.plane(current).AddBearer(opCtx, &userSession, pfcpclient.BearerPlan{
			Rules: pfcpRuleIDs(bearer.Rules),
			Local: pfcpclient.Tunnel{TEID: bearer.PGWUser.TEID, IP: bearer.PGWUser.IP}, Remote: pfcpclient.Tunnel{TEID: bearer.SGWUser.TEID, IP: bearer.SGWUser.IP},
			UplinkBitrate: bearer.UplinkMBR, DownlinkBitrate: bearer.DownlinkMBR, QCI: bearer.QCI, ARP: bearer.ARP, TFT: tft,
			QuotaURR: g.bearerQuotaURR(current),
		})
		cancel()
	}
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "delete-bearer-rollback", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: "could not restore PGW-U bearer: " + err.Error()})
	}
}

func (g *Gateway) bestEffortCreateSGWBearer(parent context.Context, current session.Session, bearer session.Bearer) {
	tft, err := gtpv2.ParseBearerTFT(bearer.TFT)
	if err != nil {
		return
	}
	qos := DedicatedBearerQoS{
		QCI: bearer.QCI, ARP: bearer.ARP, PreemptionCapable: bearer.PreemptionCapable, PreemptionVulnerable: bearer.PreemptionVulnerable,
		UplinkMBR: bearer.UplinkMBR, DownlinkMBR: bearer.DownlinkMBR, UplinkGBR: bearer.UplinkGBR, DownlinkGBR: bearer.DownlinkGBR,
	}
	request, err := createBearerRequest(current, bearer.EBI, bearer, qos, tft)
	if err == nil {
		var response gtpv2.Message
		response, err = g.doBearerRequest(rollbackContext(parent), current, request)
		if err == nil {
			_, _, err = parseCreateBearerResponse(response, current, bearer.EBI, bearer.PGWUser)
		}
	}
	if err != nil {
		g.emit(Event{Severity: "error", Procedure: "delete-bearer-rollback", Peer: bearerPeer(current), Subscriber: current.SubscriberKey, Message: "could not recreate SGW bearer: " + err.Error()})
	}
}
