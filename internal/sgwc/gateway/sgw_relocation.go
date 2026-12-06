package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	pfcptr "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

var errUnconfirmedTargetCleanup = errors.New("SGW-U cleanup unconfirmed, retain tunnel reservations")

type relocatedBearer struct {
	ebi      uint8
	pgw, enb session.FTEID
	qos      gtpv2.BearerQoS
}

type sgwRelocation struct {
	pgw     session.FTEID
	bearers []relocatedBearer
}

func relocationTunnel(ie gtpv2.IE, iface uint8, local netip.Addr) (session.FTEID, error) {
	f, err := ie.FTEID()
	f = f.InFamily(local)
	if err != nil || f.InterfaceType != iface || !f.UserAddress().IsValid() {
		return session.FTEID{}, ie.ValueError(errors.New("unsupported relocation F-TEID interface or transport family"))
	}
	return session.FTEID{TEID: f.TEID, IP: f.UserAddress()}, nil
}

// TS 23.401 §§5.3.3.1 and 5.5.1.1.3, TS 29.274 tables 7.2.1-1/-2:
// OI selects the immediate PGW switch. OI clear can be S1 handover preparation.
func (g *Gateway) parseSGWRelocation(request gtpv2.Message, parsed *createRequest) (*sgwRelocation, uint8, error) {
	pgw, ok := request.Find(gtpv2.IEFTEID, 1)
	if !ok {
		return nil, 0, nil
	}
	// S11 table 7.2.1-1 uses an address with zero TEID for ordinary initial
	// attach and UE-requested PDN connectivity. Only an existing tunnel is an anchor.
	if len(pgw.Value) >= 5 && binary.BigEndian.Uint32(pgw.Value[1:5]) == 0 {
		return nil, 0, nil
	}
	control, err := relocationTunnel(pgw, gtpv2.InterfaceS5S8PGWGTPC, g.config.S5Advertise)
	if err != nil {
		return nil, gtpv2.CauseMandatoryIEIncorrect, err
	}
	if !g.config.SGWRelocation {
		return nil, gtpv2.CauseServiceNotSupported, errors.New("SGW relocation disabled")
	}
	if control.IP != g.pgwControlForAPN(parsed.apn).Addr().Unmap() {
		return nil, gtpv2.CauseRequestRejected, errors.New("retained PGW differs from admitted APN route")
	}
	flags, ok := request.Find(gtpv2.IEIndication, 0)
	if !ok || len(flags.Value) == 0 || flags.Value[0]&indicationOperationMask == 0 {
		return nil, gtpv2.CauseServiceNotSupported, errors.New("deferred S1 handover relocation is not supported")
	}
	if _, ok := request.Find(gtpv2.IEBearerContext, 1); ok {
		return nil, gtpv2.CauseServiceNotSupported, errors.New("relocation with bearers marked for removal is not supported")
	}
	lbi, ok := request.Find(gtpv2.IEEBI, 0)
	if !ok {
		return nil, gtpv2.CauseConditionalIEMissing, gtpv2.MissingRequiredIE(request.IEs, gtpv2.IEReference{Type: gtpv2.IEEBI})
	}
	linked, err := lbi.EBI()
	if err != nil {
		return nil, gtpv2.CauseMandatoryIEIncorrect, err
	}
	handoff := &sgwRelocation{pgw: control}
	seen := map[uint8]bool{}
	for _, group := range gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0) {
		children, err := group.Children()
		if err != nil {
			return nil, gtpv2.CauseMandatoryIEIncorrect, err
		}
		ebiIE, eok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		qosIE, qok := gtpv2.FindIE(children, gtpv2.IEBearerQoS, 0)
		userIE, uok := gtpv2.FindIE(children, gtpv2.IEFTEID, 3)
		if !eok || !qok || !uok {
			return nil, gtpv2.CauseConditionalIEMissing, gtpv2.MissingRequiredIE(children, gtpv2.IEReference{Type: gtpv2.IEEBI}, gtpv2.IEReference{Type: gtpv2.IEBearerQoS}, gtpv2.IEReference{Type: gtpv2.IEFTEID, Instance: 3})
		}
		var b relocatedBearer
		b.ebi, err = ebiIE.EBI()
		if err != nil || seen[b.ebi] {
			return nil, gtpv2.CauseMandatoryIEIncorrect, errors.New("invalid or duplicate relocated EBI")
		}
		seen[b.ebi] = true
		b.qos, err = qosIE.BearerQoSDetails()
		if err != nil {
			return nil, gtpv2.CauseMandatoryIEIncorrect, err
		}
		b.pgw, err = relocationTunnel(userIE, gtpv2.InterfaceS5S8PGWGTPU, g.config.SGWUCoreIP)
		if err != nil {
			return nil, gtpv2.CauseMandatoryIEIncorrect, err
		}
		if enb, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, 0); ok {
			b.enb, err = relocationTunnel(enb, gtpv2.InterfaceS1UENodeBGTPU, g.config.SGWUAccessIP)
			if err != nil {
				return nil, gtpv2.CauseMandatoryIEIncorrect, err
			}
		}
		handoff.bearers = append(handoff.bearers, b)
		if b.ebi == linked {
			parsed.ebi, parsed.qos = linked, b.qos
		}
	}
	if !seen[linked] {
		return nil, gtpv2.CauseMandatoryIEIncorrect, errors.New("linked EBI absent from transferred bearer contexts")
	}
	return handoff, 0, nil
}

func (h *sgwRelocation) matches(current session.Session, parsed createRequest, header uint32) bool {
	if current.Relocation == "" || current.PGWControl != h.pgw || current.MMEControl.TEID != parsed.mmeControl.TEID || current.MMEControl.IP != parsed.mmeControl.UserAddress() ||
		header != 0 && header != current.S11Control.TEID || len(current.Bearers) != len(h.bearers) || !current.Bearers[parsed.ebi].Default {
		return false
	}
	for _, b := range h.bearers {
		stored, ok := current.Bearers[b.ebi]
		if !ok || stored.PGWUser != b.pgw || (b.enb.TEID != 0 && stored.ENBUser != b.enb) ||
			stored.QCI != b.qos.QCI || stored.ARP != b.qos.Priority ||
			stored.PreemptionCapable != b.qos.PreemptionCapable || stored.PreemptionVulnerable != b.qos.PreemptionVulnerable ||
			stored.UplinkMBR != b.qos.UplinkMBR || stored.DownlinkMBR != b.qos.DownlinkMBR ||
			stored.UplinkGBR != b.qos.UplinkGBR || stored.DownlinkGBR != b.qos.DownlinkGBR {
			return false
		}
	}
	return true
}

func (g *Gateway) prepareSGWRelocation(ctx context.Context, subscriber string, parsed createRequest, h *sgwRelocation, s11, s5, access, core uint32, cpSEID uint64, allocate func() (uint32, error)) (session.Session, error) {
	// The relocated PDN connection gets an SGW-U like a new one (TS 23.214
	// clause 5.12.3); the target's F-TEIDs name it from now on.
	plane, err := g.planes.choose(parsed.apn, ueLocation{})
	if err != nil {
		return session.Session{}, err
	}
	current := session.Session{
		SubscriberKey: subscriber, APN: parsed.apn, PDNType: parsed.pdnType, State: session.StateIdle,
		Relocation: session.RelocationPrepared, MMEControl: session.FTEID{TEID: parsed.mmeControl.TEID, IP: parsed.mmeControl.UserAddress()},
		S11Control: session.FTEID{TEID: s11, IP: g.config.S11Advertise}, S5Control: session.FTEID{TEID: s5, IP: g.config.S5Advertise},
		PGWControl: h.pgw, PFCPControlSEID: cpSEID, Bearers: map[uint8]session.Bearer{},
	}
	for _, item := range h.bearers {
		q := item.qos
		b := session.Bearer{EBI: item.ebi, Default: item.ebi == parsed.ebi, QCI: q.QCI, ARP: q.Priority, PreemptionCapable: q.PreemptionCapable, PreemptionVulnerable: q.PreemptionVulnerable,
			UplinkMBR: q.UplinkMBR, DownlinkMBR: q.DownlinkMBR, UplinkGBR: q.UplinkGBR, DownlinkGBR: q.DownlinkGBR,
			PGWUser: item.pgw, ENBUser: item.enb, State: session.BearerIdle,
			SGWUAccess: session.FTEID{TEID: access, IP: plane.AccessIP}, SGWUCore: session.FTEID{TEID: core, IP: plane.CoreIP},
			Rules: sessionRules(pfcpclient.DefaultRuleIDs)}
		if !b.Default {
			var err error
			b.SGWUAccess.TEID, err = allocate()
			if err != nil {
				return session.Session{}, err
			}
			b.SGWUCore.TEID, err = allocate()
			if err != nil {
				return session.Session{}, err
			}
			ids, err := allocateBearerRuleIDs(current)
			if err != nil {
				return session.Session{}, err
			}
			b.Rules = sessionRules(ids)
		}
		if b.ENBUser.TEID != 0 {
			b.State = session.BearerActive
			current.State = session.StateActive
		}
		current.Bearers[b.EBI] = b
	}
	plan, err := reconciliationPlan(current)
	if err != nil {
		return session.Session{}, err
	}
	op, cancel := g.operationContext(ctx)
	up, err := g.up.Establish(op, plan)
	cancel()
	if err != nil {
		// With no returned UP F-SEID, a lost Sxa reply cannot be deleted
		// safely. Reserve the IDs until a CP restart reconciles the worker.
		// The PGW still points to the source at this stage.
		if errors.Is(err, pfcptr.ErrTimeout) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return session.Session{}, errors.Join(errUnconfirmedTargetCleanup, err)
		}
		return session.Session{}, err
	}
	current.PFCPUserSEID = up.UPSEID
	stored, err := g.store.Create(current)
	if err != nil {
		op, cancel = g.operationContext(context.WithoutCancel(ctx))
		cleanup := g.up.Delete(op, up)
		cancel()
		if cleanup != nil {
			return session.Session{}, errors.Join(err, errUnconfirmedTargetCleanup, cleanup)
		}
		return session.Session{}, err
	}
	return stored, nil
}

func relocationFTEID(instance, iface uint8, t session.FTEID) (gtpv2.IE, error) {
	return gtpv2.NewFTEIDIE(instance, gtpv2.EndpointFTEID(iface, t.TEID, t.IP))
}

// TS 29.274 §§7.2.7–7.2.8: move the existing PGW-C tunnel and the
// remote S5-U end of each retained bearer. All assigned PGW IDs stay put.
func (g *Gateway) finishSGWRelocation(ctx context.Context, peer netip.AddrPort, request gtpv2.Message, current session.Session, h *sgwRelocation, firstAttempt bool) *gtpv2.Message {
	ebi := defaultBearer(current).EBI
	failed := func(cause uint8, reason error) *gtpv2.Message {
		g.reject("create-session", peer, "SGW relocation: "+reason.Error())
		return failureResponse(gtpv2.MessageCreateSessionResponse, current.MMEControl.TEID, cause, ebi)
	}
	local, err := relocationFTEID(0, gtpv2.InterfaceS11SGWGTPC, current.S11Control)
	if err != nil {
		return failed(gtpv2.CauseSystemFailure, err)
	}
	reply := &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse, TEID: current.MMEControl.TEID},
		IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), local, gtpv2.NewRecoveryIE(g.config.RecoveryCounter)}}
	sender, err := relocationFTEID(0, gtpv2.InterfaceS5S8SGWGTPC, current.S5Control)
	if err != nil {
		return failed(gtpv2.CauseSystemFailure, err)
	}
	modify := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: current.PGWControl.TEID}, IEs: []gtpv2.IE{sender, gtpv2.NewRecoveryIE(g.config.RecoveryCounter)}}
	for _, typ := range []uint8{gtpv2.IERATType, gtpv2.IEServingNetwork, gtpv2.IEULI, gtpv2.IEUETimeZone} {
		if i, ok := request.Find(typ, 0); ok {
			modify.IEs = append(modify.IEs, i.Clone())
		}
	}
	expected := make([]modifyBearerItem, 0, len(h.bearers))
	for _, b := range h.bearers {
		stored := current.Bearers[b.ebi]
		bid, _ := gtpv2.NewEBIIE(b.ebi, 0)
		user, err := relocationFTEID(1, gtpv2.InterfaceS5S8SGWGTPU, stored.SGWUCore)
		if err != nil {
			return failed(gtpv2.CauseSystemFailure, err)
		}
		group, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bid, user)
		if err != nil {
			return failed(gtpv2.CauseSystemFailure, err)
		}
		modify.IEs = append(modify.IEs, group)
		expected = append(expected, modifyBearerItem{ebi: b.ebi})
		access, err := relocationFTEID(0, gtpv2.InterfaceS1USGWGTPU, stored.SGWUAccess)
		if err != nil {
			return failed(gtpv2.CauseSystemFailure, err)
		}
		group, err = gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, bid, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), access)
		if err != nil {
			return failed(gtpv2.CauseSystemFailure, err)
		}
		reply.IEs = append(reply.IEs, group)
	}
	if current.Relocation == session.RelocationCommitted {
		return reply
	}
	op, cancel := g.operationContext(ctx)
	response, err := g.s5.Do(op, g.pgwControlForAPN(current.APN), modify)
	cancel()
	if err != nil {
		// The PGW may have already moved the PDN. Reuse these IDs on a new MME transaction.
		return failed(transportCause(err), err)
	}
	cause, err := messageCause(response)
	if err != nil || response.Header.MessageType != gtpv2.MessageModifyBearerResponse ||
		response.Header.TEID != current.S5Control.TEID && !(cause == gtpv2.CauseContextNotFound && response.Header.TEID == 0) {
		return failed(gtpv2.CauseInvalidReplyFromPeer, errors.New("uncorrelated PGW Modify Bearer response"))
	}
	if cause > gtpv2.CauseRequestAccepted && cause < 64 {
		return failed(gtpv2.CauseInvalidReplyFromPeer, errors.New("partially confirmed PGW transfer, retain target for retry"))
	}
	if cause == gtpv2.CauseRequestAccepted {
		bearerCause, err := modifyBearerResponseCause(response, expected)
		if err != nil || bearerCause != gtpv2.CauseRequestAccepted || len(gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)) != len(expected) {
			return failed(gtpv2.CauseInvalidReplyFromPeer, errors.New("incomplete PGW bearer confirmation"))
		}
	}
	if cause != gtpv2.CauseRequestAccepted {
		// After an ambiguous earlier attempt, a transient rejection is no
		// evidence that the PGW still routes to the source. Only an absent
		// anchor is definitive then. Never issue a Delete Session to the PGW.
		if cause == gtpv2.CauseContextNotFound || firstAttempt && cause != gtpv2.CauseSystemFailure {
			if err := g.releasePDN(ctx, current); err != nil {
				return failed(gtpv2.CauseSystemFailure, err)
			}
		}
		return failed(cause, fmt.Errorf("PGW Modify Bearer cause %d", cause))
	}
	_, err = g.store.Update(current.ID, current.Revision, func(next *session.Session) error { next.Relocation = session.RelocationCommitted; return nil })
	if err != nil {
		return failed(gtpv2.CauseSystemFailure, err)
	}
	g.recordRelayed(current.ID, request.IEs)
	g.counters.createAccepted.Add(1)
	g.emit(Event{Severity: "info", Procedure: "sgw-relocation", Peer: peer, Subscriber: current.SubscriberKey, Message: "retained PGW accepted target SGW control and user-plane tunnels"})
	return reply
}
