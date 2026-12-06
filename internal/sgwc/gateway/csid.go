package gateway

import (
	"context"
	"net/netip"
	"sync"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Partial failure handling with PDN connection sets (TS 23.007 clauses 16
// and 17, TS 29.274 clauses 7.9.1 to 7.9.4, backlog G11/G12). Each node
// groups its PDN connections into connection sets (CSIDs) that may fail
// together, and tells its peers the sets in Create Session. When a set fails,
// its owner sends Delete PDN Connection Set Request, and every peer deletes
// the PDN connections of that set and passes the news on.
//
// This SGW-C is a single process whose PDN connections all fail together, so
// it owns one connection set. It learns the MME's set of each PDN connection
// from Create Session and Modify Bearer, and the PGW's from the Create
// Session Response. Those associations are runtime state: the session WAL
// decodes strictly and must stay readable by older releases, so a PDN
// connection created before an SGW-C restart belongs to no peer set until it
// is re-created.

const sgwConnectionSet uint16 = 1

type csidTable struct {
	mu  sync.Mutex
	mme map[uint64]gtpv2.FQCSID
	pgw map[uint64]gtpv2.FQCSID
}

func (t *csidTable) set(side uint8, id uint64, f gtpv2.FQCSID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	target := &t.mme
	if side == 1 {
		target = &t.pgw
	}
	if *target == nil {
		*target = make(map[uint64]gtpv2.FQCSID)
	}
	(*target)[id] = f
}

func (t *csidTable) get(side uint8, id uint64) (gtpv2.FQCSID, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if side == 1 {
		f, ok := t.pgw[id]
		return f, ok
	}
	f, ok := t.mme[id]
	return f, ok
}

func (t *csidTable) forget(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.mme, id)
	delete(t.pgw, id)
}

// match lists the PDN connections whose peer set on side shares a set with
// failed.
func (t *csidTable) match(side uint8, failed gtpv2.FQCSID) []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	sets := t.mme
	if side == 1 {
		sets = t.pgw
	}
	var ids []uint64
	for id, f := range sets {
		if f.Shares(failed) {
			ids = append(ids, id)
		}
	}
	return ids
}

// ownConnectionSet is this SGW's FQ-CSID as seen on S11 (side 0) or S5.
func (g *Gateway) ownConnectionSet(side uint8) gtpv2.IE {
	addr := g.config.S11Advertise
	if side == 1 {
		addr = g.config.S5Advertise
	}
	ie, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDSGWInstance, gtpv2.FQCSIDForAddress(addr, sgwConnectionSet))
	return ie
}

// connectionSetIE returns a valid FQ-CSID IE of the given instance.
func connectionSetIE(m gtpv2.Message, instance uint8) (gtpv2.IE, gtpv2.FQCSID, bool) {
	ie, ok := m.Find(gtpv2.IEFQCSID, instance)
	if !ok {
		return gtpv2.IE{}, gtpv2.FQCSID{}, false
	}
	f, err := ie.FQCSID()
	return ie, f, err == nil
}

// recordCreateConnectionSets stores the peers' sets of a new PDN connection
// and adds the PGW's and this SGW's sets to the answer for the MME (TS 29.274
// table 7.2.2-1).
func (g *Gateway) recordCreateConnectionSets(id uint64, request, pgwResponse gtpv2.Message, response *gtpv2.Message) {
	if !g.config.FQCSID {
		return
	}
	if _, f, ok := connectionSetIE(request, gtpv2.FQCSIDMMEInstance); ok {
		g.csids.set(0, id, f)
	}
	if ie, f, ok := connectionSetIE(pgwResponse, gtpv2.FQCSIDPGWResponse); ok {
		g.csids.set(1, id, f)
		response.Upsert(ie)
	}
	response.Upsert(g.ownConnectionSet(0))
}

// createConnectionSets adds the MME's set and this SGW's set to the S5 Create
// Session Request (TS 29.274 table 7.2.1-1).
func (g *Gateway) createConnectionSets(request gtpv2.Message, toPGW *gtpv2.Message) {
	if !g.config.FQCSID {
		return
	}
	if ie, _, ok := connectionSetIE(request, gtpv2.FQCSIDMMEInstance); ok {
		toPGW.Upsert(ie)
	}
	toPGW.Upsert(g.ownConnectionSet(1))
}

// deleteConnectionSet handles Delete PDN Connection Set Request from an MME
// (side 0, MME-FQ-CSID) or a PGW (side 1, PGW-FQ-CSID): the PDN connections of
// the failed set are released here, and the peer on the other side is told
// (TS 23.007 clause 17).
func (g *Gateway) deleteConnectionSet(parent context.Context, peer netip.AddrPort, request gtpv2.Message, side uint8) *gtpv2.Message {
	instance := gtpv2.FQCSIDMMEInstance
	if side == 1 {
		instance = gtpv2.FQCSIDPGWInstance
	}
	ie, failed, ok := connectionSetIE(request, instance)
	if !g.config.FQCSID || !ok || !request.Header.HasTEID || request.Header.TEID != 0 {
		g.counters.rejected.Add(1)
		return gtptransport.DeclineConnectionSet(request, 0, g.config.RecoveryCounter)
	}
	g.counters.csidDeletes.Add(1)
	purged := make([]session.Session, 0)
	for _, id := range g.csids.match(side, failed) {
		unlock := g.locks.lock(id)
		latest, found := g.store.Find(id)
		owner := found && (side == 0 && latest.MMEControl.IP.Unmap() == peer.Addr().Unmap() || side == 1 && latest.PGWControl.IP.Unmap() == peer.Addr().Unmap())
		if owner && latest.Relocation != session.RelocationPrepared && g.releasePDN(parent, latest) == nil {
			purged = append(purged, latest)
		}
		unlock()
	}
	g.counters.csidReleasedPDNs.Add(uint64(len(purged)))
	g.emit(Event{Severity: "warning", Procedure: "partial-failure", Peer: peer, Message: "peer connection set failed; PDN connections released"})
	go g.forwardConnectionSet(context.Background(), side, purged, ie)
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeletePDNConnectionSetResponse},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
	}
}

// forwardConnectionSet passes a failed set to each peer on the other side:
// the PGWs after an MME set failed, the MMEs after a PGW set failed. A peer
// that refuses Delete PDN Connection Set is told PDN by PDN instead.
func (g *Gateway) forwardConnectionSet(ctx context.Context, side uint8, purged []session.Session, failed gtpv2.IE) {
	byPeer := make(map[netip.AddrPort][]session.Session)
	for _, pdn := range purged {
		target := g.pgwControlForAPN(pdn.APN)
		if side == 1 {
			target = netip.AddrPortFrom(pdn.MMEControl.IP.Unmap(), gtpControlPort)
		}
		byPeer[target] = append(byPeer[target], pdn)
	}
	for target, pdns := range byPeer {
		message := gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeletePDNConnectionSetRequest},
			IEs:    []gtpv2.IE{failed, gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
		}
		endpoint := g.s5
		if side == 1 {
			endpoint = g.s11
		}
		opCtx, cancel := g.operationContext(ctx)
		response, err := endpoint.Do(opCtx, target, message)
		cancel()
		if cause, causeErr := messageCause(response); err == nil && causeErr == nil && cause == gtpv2.CauseRequestAccepted {
			continue
		}
		// The peer on side lost the PDN connections; tell the other one.
		g.notifyAfterPeerLoss(ctx, side, pdns, "a peer partial failure")
	}
}

// updateMMEConnectionSet records the MME set a Modify Bearer Request carries
// after an MME change, and tells each PGW with Update PDN Connection Set
// (TS 23.007 clause 16, TS 29.274 clause 7.9.3).
func (g *Gateway) updateMMEConnectionSet(request gtpv2.Message) {
	if !g.config.FQCSID {
		return
	}
	ie, f, ok := connectionSetIE(request, gtpv2.FQCSIDMMEInstance)
	if !ok {
		return
	}
	var changed []session.Session
	for _, pdn := range g.store.FindAllByS11TEID(request.Header.TEID) {
		if old, known := g.csids.get(0, pdn.ID); known && old.Shares(f) && len(old.CSIDs) == len(f.CSIDs) {
			continue
		}
		g.csids.set(0, pdn.ID, f)
		changed = append(changed, pdn)
	}
	if len(changed) == 0 {
		return
	}
	go func() {
		for _, pdn := range changed {
			update := gtpv2.Message{
				Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdatePDNConnectionSetRequest, TEID: pdn.PGWControl.TEID},
				IEs:    []gtpv2.IE{ie, g.ownConnectionSet(1)},
			}
			opCtx, cancel := g.operationContext(context.Background())
			response, err := g.s5.Do(opCtx, g.pgwControlForAPN(pdn.APN), update)
			cancel()
			if err != nil {
				g.counters.csidUpdateFailures.Add(1)
				continue
			}
			if _, pgwSet, ok := connectionSetIE(response, gtpv2.FQCSIDPGWResponse); ok {
				g.csids.set(1, pdn.ID, pgwSet)
			}
		}
	}()
}
