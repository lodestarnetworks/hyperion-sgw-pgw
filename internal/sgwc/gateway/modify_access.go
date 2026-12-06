package gateway

import (
	"context"
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func (g *Gateway) modifyAccessBearers(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	if !g.config.ModifyAccessBearers {
		return g.unsupportedResponse(request, true)
	}
	g.counters.modifyRequests.Add(1)
	r := g.modifyBearer(ctx, peer, request)
	r.Header.MessageType = gtpv2.MessageModifyAccessBearersResponse
	// Table 7.2.25-1 echoes bearers marked for removal even when the
	// request must fall back to a PGW-coordinated per-PDN procedure.
	if cause, err := messageCause(*r); err == nil {
		for _, group := range gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 1) {
			children, err := group.Children()
			if err != nil {
				continue
			}
			id, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
			if !ok {
				continue
			}
			out, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 1, id, gtpv2.NewCauseIE(cause, 0))
			if err == nil {
				r.IEs = append(r.IEs, out)
			}
		}
	}
	return r
}

// TS 29.274 §11.2.2. Only Echo changes support. An Echo without Node
// Features withdraws all support. Diagnostic Echo on an ephemeral port
// does not change a serving MME's negotiation.
func (g *Gateway) observeMMEFeatures(peer netip.AddrPort, msg gtpv2.Message) {
	if msg.Header.MessageType != gtpv2.MessageEchoRequest && msg.Header.MessageType != gtpv2.MessageEchoResponse {
		return
	}
	if g.s11NodeFeatures() == 0 || peer.Port() != gtpControlPort || !g.allowedMME(peer.Addr().Unmap()) {
		return
	}
	ip := peer.Addr().Unmap()
	features, ok := msg.Find(gtpv2.IENodeFeatures, 0)
	var mask uint8
	if ok && len(features.Value) > 0 {
		mask = features.Value[0] & g.s11NodeFeatures()
	}
	if g.config.PGWRestartNotification {
		recovery, found := msg.Find(gtpv2.IERecovery, 0)
		counter, err := recovery.Recovery()
		g.recoveryMu.Lock()
		current, known := g.recovery[peerKey{0, ip}]
		if found && err == nil && known && current == counter {
			if mask&gtpv2.NodeFeaturePRN != 0 {
				g.prnPeers.Store(ip, counter)
			} else {
				g.prnPeers.Delete(ip)
			}
		}
		g.recoveryMu.Unlock()
	}
	if mask&gtpv2.NodeFeatureMABR != 0 {
		g.mabrPeers.Store(ip, struct{}{})
		return
	}
	g.mabrPeers.Delete(ip)
}

// TS 29.274 §§7.2.24–7.2.25. Preflight the entire live S11 context under
// its ownership and PDN locks before any PFCP change or S5 transaction.
func (g *Gateway) accessModifyCause(req gtpv2.Message, owned []session.Session, items []modifyBearerItem, requiresPerPDN bool) uint8 {
	const fallback = gtpv2.CauseModificationsNotLimitedToS1U
	if requiresPerPDN {
		return fallback
	}
	if _, remove := req.Find(gtpv2.IEBearerContext, 1); remove {
		return fallback
	}
	// CFSI permits changing a local TEID. This profile keeps the existing
	// TEID. Other flags can signal ISR, S11-U, or a PGW-side procedure.
	filtered := req
	if flags, ok := req.Find(gtpv2.IEIndication, 0); ok {
		for i, b := range flags.Value {
			if i == 1 {
				b &^= 0x20
			}
			if b != 0 {
				return fallback
			}
		}
		filtered.IEs = gtpv2.RemoveIE(req.IEs, gtpv2.IEIndication, 0)
	}
	known := make(map[uint8]bool)
	for _, pdn := range owned {
		if pdn.Relocation == session.RelocationPrepared || pdn.State != session.StateIdle && pdn.State != session.StateActive || g.relay.needsRelay(pdn.ID, filtered) {
			return fallback
		}
		for ebi, b := range pdn.Bearers {
			if b.State != session.BearerActive && b.State != session.BearerIdle {
				return fallback
			}
			known[ebi] = true
		}
	}
	for _, item := range items {
		if !known[item.ebi] {
			return gtpv2.CauseContextNotFound
		}
		children, _ := item.grouped.Children()
		if _, s11u := gtpv2.FindIE(children, gtpv2.IEFTEID, 1); s11u {
			return fallback
		}
	}
	if len(items) != len(known) {
		return fallback
	}
	return gtpv2.CauseRequestAccepted
}
