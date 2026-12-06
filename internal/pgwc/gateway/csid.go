package gateway

import (
	"net/netip"
	"sync"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Partial failure handling with PDN connection sets on the PGW (TS 23.007
// clauses 16 and 17, TS 29.274 clauses 7.9.1 to 7.9.4). This PGW-C owns one
// connection set, sent as PGW-FQ-CSID in each Create Session Response. It
// learns the MME's and SGW's sets of each PDN connection from Create Session
// and Update PDN Connection Set. When the SGW reports a failed MME or SGW set
// with Delete PDN Connection Set, the matching PDN connections are withdrawn
// as after an SGW restart. The peer sets are runtime state; see the SGW-C.

const pgwConnectionSet uint16 = 1

type csidTable struct {
	mu       sync.Mutex
	mme, sgw map[uint64]gtpv2.FQCSID
}

func (t *csidTable) set(instance uint8, id uint64, f gtpv2.FQCSID) {
	t.mu.Lock()
	defer t.mu.Unlock()
	target := &t.mme
	if instance == gtpv2.FQCSIDSGWInstance {
		target = &t.sgw
	}
	if *target == nil {
		*target = make(map[uint64]gtpv2.FQCSID)
	}
	(*target)[id] = f
}

func (t *csidTable) forget(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.mme, id)
	delete(t.sgw, id)
}

func (t *csidTable) match(instance uint8, failed gtpv2.FQCSID) []uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	sets := t.mme
	if instance == gtpv2.FQCSIDSGWInstance {
		sets = t.sgw
	}
	var ids []uint64
	for id, f := range sets {
		if f.Shares(failed) {
			ids = append(ids, id)
		}
	}
	return ids
}

func (g *Gateway) ownConnectionSet() gtpv2.IE {
	ie, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDPGWResponse, gtpv2.FQCSIDForAddress(g.config.S5Advertise, pgwConnectionSet))
	return ie
}

// recordConnectionSets stores the MME and SGW sets a request carries for a
// PDN connection.
func (g *Gateway) recordConnectionSets(id uint64, request gtpv2.Message) {
	for _, instance := range []uint8{gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDSGWInstance} {
		if ie, ok := request.Find(gtpv2.IEFQCSID, instance); ok {
			if f, err := ie.FQCSID(); err == nil {
				g.csids.set(instance, id, f)
			}
		}
	}
}

// connectionSet answers Delete and Update PDN Connection Set Request.
func (g *Gateway) connectionSet(peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	if !g.config.FQCSID {
		g.counters.rejected.Add(1)
		teid := uint32(0)
		if request.Header.MessageType == gtpv2.MessageUpdatePDNConnectionSetRequest {
			teid = g.sgwReplyTEID(peer, request.Header.TEID)
		}
		return gtptransport.DeclineConnectionSet(request, teid, g.config.RecoveryCounter)
	}
	if request.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest {
		return g.deleteConnectionSet(peer, request)
	}
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	sgwSet, hasSGW := request.Find(gtpv2.IEFQCSID, gtpv2.FQCSIDSGWInstance)
	_, sgwErr := sgwSet.FQCSID()
	if !ok || current.SGWControl.IP.Unmap() != peer.Addr().Unmap() || !hasSGW || sgwErr != nil {
		g.counters.rejected.Add(1)
		teid := uint32(0)
		if ok {
			teid = current.SGWControl.TEID
		}
		return gtptransport.DeclineConnectionSet(request, teid, g.config.RecoveryCounter)
	}
	g.recordConnectionSets(current.ID, request)
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdatePDNConnectionSetResponse, TEID: current.SGWControl.TEID},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), g.ownConnectionSet(), gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
	}
}

// deleteConnectionSet withdraws the PDN connections of the requesting SGW
// whose MME set (instance 0) or SGW set (instance 1) failed.
func (g *Gateway) deleteConnectionSet(peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	var failed gtpv2.FQCSID
	instance := uint8(255)
	for _, candidate := range []uint8{gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDSGWInstance} {
		if ie, ok := request.Find(gtpv2.IEFQCSID, candidate); ok {
			if f, err := ie.FQCSID(); err == nil && instance == 255 {
				failed, instance = f, candidate
			}
		}
	}
	sgw := peer.Addr().Unmap()
	gate := g.peers[sgw]
	if instance == 255 || !request.Header.HasTEID || request.Header.TEID != 0 || gate == nil {
		g.counters.rejected.Add(1)
		return gtptransport.DeclineConnectionSet(request, 0, g.config.RecoveryCounter)
	}
	gate.Lock()
	marked := 0
	for _, id := range g.csids.match(instance, failed) {
		unlock := g.locks.lock(id)
		live, ok := g.store.Find(id)
		if ok && live.State != session.StateDeleting && live.SGWControl.IP == sgw {
			if _, err := g.store.Update(live.ID, live.Revision, func(n *session.Session) error { n.State = session.StateDeleting; return nil }); err == nil {
				g.withdrawals[live.PGWUser.IP].Store(live.ID, struct{}{})
				marked++
			}
		}
		unlock()
	}
	gate.Unlock()
	g.counters.connectionSetDeletes.Add(1)
	g.counters.connectionSetPDNs.Add(uint64(marked))
	g.emit(Event{Severity: "warning", Procedure: "partial-failure", Peer: peer, Message: "peer connection set failed; PDN connections withdrawn"})
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeletePDNConnectionSetResponse},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), gtpv2.NewRecoveryIE(g.config.RecoveryCounter)},
	}
}
