package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Indirect data forwarding for an S1-based handover (TS 23.401 clause
// 5.5.1.2.2, TS 29.274 clauses 7.2.18 to 7.2.21). When the source and target
// eNodeBs have no direct forwarding path, the source eNodeB forwards the
// downlink packets it still holds through tunnels on this SGW. Create Indirect
// Data Forwarding Tunnel allocates them and Delete Indirect Data Forwarding
// Tunnel releases them. This SGW forwards only for UEs it already serves: the
// request names the UE by its S11 context. Forwarding for a UE anchored on
// another SGW (a zero header TEID) is declined.
//
// The tunnels are runtime state. They are not journaled: a handover lasts
// seconds, and an SGW-C restart in the middle only costs the packets in
// flight, as a handover without forwarding would.

// forwardingPlane is implemented by the SGW-U client. A user plane without it
// offers no indirect forwarding.
type forwardingPlane interface {
	AddForwarding(context.Context, *pfcpclient.Session, []pfcpclient.Forwarding) error
	RemoveForwarding(context.Context, *pfcpclient.Session, []pfcpclient.Forwarding) error
}

// defaultIndirectForwardingHold bounds tunnels whose MME never sends Delete
// Indirect Data Forwarding Tunnel. The MME releases them itself once its own
// handover timer expires; this is only a backstop.
const defaultIndirectForwardingHold = 2 * time.Minute

// Forwarding rule IDs sit far above the bearer rule slots (at most 512), one
// pair per EBI and direction, so they never collide within a PFCP session.
func forwardingPDRID(ebi uint8, uplink bool) uint16 {
	id := 0xf000 + uint16(ebi)*2
	if uplink {
		id++
	}
	return id
}

func forwardingFARID(ebi uint8, uplink bool) uint32 {
	return 0xf0000 + uint32(forwardingPDRID(ebi, uplink)-0xf000)
}

type forwardingUE struct {
	subscriber string
	generation uint64
	// pdns holds the installed tunnels by PDN session ID.
	pdns map[uint64][]pfcpclient.Forwarding
}

// forwardingTable owns the installed tunnels by the UE's S11 TEID. Taking an
// entry out transfers the duty to remove its tunnels and free their TEIDs.
type forwardingTable struct {
	mu   sync.Mutex
	next uint64
	ues  map[uint32]*forwardingUE
}

func (t *forwardingTable) put(s11 uint32, subscriber string, pdns map[uint64][]pfcpclient.Forwarding) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ues == nil {
		t.ues = make(map[uint32]*forwardingUE)
	}
	t.next++
	t.ues[s11] = &forwardingUE{subscriber: subscriber, generation: t.next, pdns: pdns}
	return t.next
}

// take removes the UE's tunnels, or only those of one generation when
// generation is not zero.
func (t *forwardingTable) take(s11 uint32, generation uint64) *forwardingUE {
	t.mu.Lock()
	defer t.mu.Unlock()
	ue := t.ues[s11]
	if ue == nil || generation != 0 && ue.generation != generation {
		return nil
	}
	delete(t.ues, s11)
	return ue
}

func (t *forwardingTable) subscriber(s11 uint32) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	ue := t.ues[s11]
	if ue == nil {
		return "", false
	}
	return ue.subscriber, true
}

// dropSession removes the tunnels of a deleted PDN connection. Its PFCP
// session, and with it the forwarding rules, is already gone.
func (t *forwardingTable) dropSession(id uint64) []pfcpclient.Forwarding {
	t.mu.Lock()
	defer t.mu.Unlock()
	for s11, ue := range t.ues {
		tunnels, ok := ue.pdns[id]
		if !ok {
			continue
		}
		delete(ue.pdns, id)
		if len(ue.pdns) == 0 {
			delete(t.ues, s11)
		}
		return tunnels
	}
	return nil
}

func (t *forwardingTable) tunnels() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	var count uint64
	for _, ue := range t.ues {
		for _, tunnels := range ue.pdns {
			count += uint64(len(tunnels))
		}
	}
	return count
}

// forwardingItem is one Bearer Context of a Create Indirect Data Forwarding
// Tunnel Request. targets holds the downlink [0] and uplink [1] destinations.
type forwardingItem struct {
	ebi     uint8
	cause   uint8
	targets [2]*pfcpclient.Tunnel
	local   [2]uint32
}

// parseForwardingRequest reads the Bearer Contexts of TS 29.274 table
// 7.2.18-2. The downlink destination is the target eNodeB (instance 0) or,
// when the target is behind another SGW, that SGW (instance 1); the uplink
// destination likewise (instances 4 and 5). SGSN, RNC and MME forwarding
// endpoints do not occur in an S1-based handover. A bearer without a usable
// destination is refused on its own; a missing or repeated EBI refuses the
// message.
func parseForwardingRequest(request gtpv2.Message, access netip.Addr) ([]forwardingItem, uint8) {
	groups := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
	if len(groups) == 0 {
		return nil, gtpv2.CauseMandatoryIEMissing
	}
	items := make([]forwardingItem, 0, len(groups))
	seen := make(map[uint8]bool, len(groups))
	for _, group := range groups {
		children, err := group.Children()
		if err != nil {
			return nil, gtpv2.CauseMandatoryIEIncorrect
		}
		ebiIE, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		if !ok {
			return nil, gtpv2.CauseMandatoryIEMissing
		}
		ebi, err := ebiIE.EBI()
		if err != nil || ebi < 5 || ebi > 15 || seen[ebi] {
			return nil, gtpv2.CauseMandatoryIEIncorrect
		}
		seen[ebi] = true
		item := forwardingItem{ebi: ebi}
		for direction, instances := range [2][2]uint8{{0, 1}, {4, 5}} {
			for _, instance := range instances {
				ie, present := gtpv2.FindIE(children, gtpv2.IEFTEID, instance)
				if !present {
					continue
				}
				target, err := forwardingTarget(ie, access)
				if err != nil {
					item.cause = gtpv2.CauseMandatoryIEIncorrect
				} else {
					item.targets[direction] = &target
				}
				break
			}
		}
		if item.cause == 0 && item.targets[0] == nil && item.targets[1] == nil {
			item.cause = gtpv2.CauseConditionalIEMissing
		}
		items = append(items, item)
	}
	return items, 0
}

// forwardingTarget takes the F-TEID address in the SGW-U access family; the
// SGW-U forwards from its access address.
func forwardingTarget(ie gtpv2.IE, access netip.Addr) (pfcpclient.Tunnel, error) {
	f, err := ie.FTEID()
	if err != nil {
		return pfcpclient.Tunnel{}, err
	}
	address := f.IPv4
	if !access.Unmap().Is4() {
		address = f.IPv6
	}
	if f.TEID == 0 || !address.IsValid() || address.IsUnspecified() || address.IsMulticast() {
		return pfcpclient.Tunnel{}, errors.New("forwarding F-TEID has no usable address in the access family")
	}
	return pfcpclient.Tunnel{TEID: f.TEID, IP: address.Unmap()}, nil
}

func (g *Gateway) indirectForwardingHold() time.Duration {
	if g.config.IndirectForwardingHold > 0 {
		return g.config.IndirectForwardingHold
	}
	return defaultIndirectForwardingHold
}

// createIndirectForwarding answers Create Indirect Data Forwarding Tunnel
// Request (TS 29.274 clause 7.2.18).
func (g *Gateway) createIndirectForwarding(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	const responseType = gtpv2.MessageCreateIndirectDataForwardingTunnelResponse
	plane, supported := g.up.(forwardingPlane)
	if !g.config.IndirectForwarding || !supported {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true)
	}
	g.counters.forwardingRequests.Add(1)
	reject := func(teid uint32, cause uint8, reason string) *gtpv2.Message {
		g.counters.forwardingRejected.Add(1)
		g.reject("indirect-forwarding", peer, reason)
		return failureResponse(responseType, teid, cause, 0)
	}
	if request.Header.TEID == 0 {
		return reject(0, gtpv2.CauseServiceNotSupported, "indirect forwarding for a UE this SGW does not serve")
	}
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		return reject(0, gtpv2.CauseContextNotFound, "unknown S11 TEID")
	}
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(contexts[len(contexts)-1].SubscriberKey))
	defer unlockSubscriber()
	contexts = g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		return reject(0, gtpv2.CauseContextNotFound, "unknown S11 TEID")
	}
	control := contexts[len(contexts)-1]
	if peer.Addr().Unmap() != control.MMEControl.IP.Unmap() {
		return reject(control.MMEControl.TEID, gtpv2.CauseContextNotFound, "MME does not own S11 context")
	}
	mmeTEID := control.MMEControl.TEID
	items, cause := parseForwardingRequest(request, g.config.SGWUAccessIP)
	if cause != 0 {
		return reject(mmeTEID, cause, "malformed bearer contexts")
	}
	// A new request replaces the tunnels of an earlier handover attempt.
	if previous := g.forwarding.take(request.Header.TEID, 0); previous != nil {
		g.removeForwarding(parent, previous.pdns)
	}
	owner := make(map[uint8]session.Session)
	for _, current := range contexts {
		for ebi := range current.Bearers {
			owner[ebi] = current
		}
	}
	plans := make(map[uint64][]pfcpclient.Forwarding)
	order := make([]uint64, 0, len(contexts))
	for index := range items {
		item := &items[index]
		if item.cause != 0 {
			continue
		}
		current, ok := owner[item.ebi]
		if !ok {
			item.cause = gtpv2.CauseContextNotFound
			continue
		}
		var tunnels []pfcpclient.Forwarding
		for direction, target := range item.targets {
			if target == nil {
				continue
			}
			teid, err := g.ids.allocateTEID()
			if err != nil {
				item.cause = gtpv2.CauseNoResourcesAvailable
				break
			}
			uplink := direction == 1
			item.local[direction] = teid
			tunnels = append(tunnels, pfcpclient.Forwarding{
				PDR: forwardingPDRID(item.ebi, uplink), FAR: forwardingFARID(item.ebi, uplink), QCI: current.Bearers[item.ebi].QCI,
				Local: pfcpclient.Tunnel{TEID: teid, IP: g.accessIP(current)}, Remote: *target,
			})
		}
		if item.cause != 0 {
			g.releaseForwardingTEIDs(tunnels)
			item.local = [2]uint32{}
			continue
		}
		if _, planned := plans[current.ID]; !planned {
			order = append(order, current.ID)
		}
		plans[current.ID] = append(plans[current.ID], tunnels...)
	}
	installed := make(map[uint64][]pfcpclient.Forwarding, len(order))
	for position, id := range order {
		unlock := g.locks.lock(id)
		current, ok := g.store.Find(id)
		err := errors.New("PDN connection deleted")
		if ok {
			userSession := pfcpSession(current)
			opCtx, cancel := g.operationContext(parent)
			err = plane.AddForwarding(opCtx, &userSession, plans[id])
			cancel()
		}
		unlock()
		if err != nil {
			// All or nothing: the MME cannot hand over half a UE's bearers.
			g.removeForwarding(parent, installed)
			for _, rest := range order[position:] {
				g.releaseForwardingTEIDs(plans[rest])
			}
			return reject(mmeTEID, gtpv2.CauseSystemFailure, "SGW-U forwarding rules failed: "+err.Error())
		}
		installed[id] = plans[id]
	}
	if len(installed) != 0 {
		s11 := request.Header.TEID
		generation := g.forwarding.put(s11, control.SubscriberKey, installed)
		time.AfterFunc(g.indirectForwardingHold(), func() { g.expireForwarding(s11, generation) })
	}
	return g.forwardingResponse(peer, control, items, len(installed))
}

// forwardingResponse builds Create Indirect Data Forwarding Tunnel Response
// (TS 29.274 table 7.2.19-2): per bearer its cause and the S1-U SGW F-TEIDs
// for downlink (instance 0) and uplink (instance 4) data forwarding.
func (g *Gateway) forwardingResponse(peer netip.AddrPort, control session.Session, items []forwardingItem, pdns int) *gtpv2.Message {
	accepted, tunnels := 0, 0
	first := uint8(0)
	contexts := make([]gtpv2.IE, 0, len(items))
	for _, item := range items {
		cause := item.cause
		if cause == 0 {
			cause = gtpv2.CauseRequestAccepted
			accepted++
		} else if first == 0 {
			first = cause
		}
		ebiIE, _ := gtpv2.NewEBIIE(item.ebi, 0)
		children := []gtpv2.IE{ebiIE, gtpv2.NewCauseIE(cause, 0)}
		if cause == gtpv2.CauseRequestAccepted {
			for direction, spec := range [2]struct{ instance, iface uint8 }{
				{0, gtpv2.InterfaceSGWDLForwardingGTPU}, {4, gtpv2.InterfaceSGWULForwardingGTPU},
			} {
				if item.local[direction] == 0 {
					continue
				}
				f, err := gtpv2.NewFTEIDIE(spec.instance, gtpv2.EndpointFTEID(spec.iface, item.local[direction], g.accessIP(control)))
				if err == nil {
					children = append(children, f)
					tunnels++
				}
			}
		}
		grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err == nil {
			contexts = append(contexts, grouped)
		}
	}
	cause := gtpv2.CauseRequestAccepted
	switch {
	case accepted == 0:
		cause = first
		g.counters.forwardingRejected.Add(1)
	case accepted < len(items):
		cause = gtpv2.CauseRequestAcceptedPartially
	}
	g.emit(Event{Severity: "info", Procedure: "indirect-forwarding", Peer: peer, Subscriber: control.SubscriberKey,
		Message: fmt.Sprintf("indirect forwarding: %d of %d bearers, %d tunnels on %d PDN connections", accepted, len(items), tunnels, pdns)})
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateIndirectDataForwardingTunnelResponse, TEID: control.MMEControl.TEID},
		IEs:    append([]gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}, contexts...),
	}
}

// deleteIndirectForwarding answers Delete Indirect Data Forwarding Tunnel
// Request (TS 29.274 clause 7.2.20). It is accepted when no tunnels remain,
// so a retransmission or a request after the backstop timer also succeeds.
func (g *Gateway) deleteIndirectForwarding(parent context.Context, peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	const responseType = gtpv2.MessageDeleteIndirectDataForwardingTunnelResponse
	if _, supported := g.up.(forwardingPlane); !g.config.IndirectForwarding || !supported {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request, true)
	}
	contexts := g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		g.reject("indirect-forwarding", peer, "unknown S11 TEID")
		return failureResponse(responseType, 0, gtpv2.CauseContextNotFound, 0)
	}
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(contexts[len(contexts)-1].SubscriberKey))
	defer unlockSubscriber()
	contexts = g.store.FindAllByS11TEID(request.Header.TEID)
	if len(contexts) == 0 {
		return failureResponse(responseType, 0, gtpv2.CauseContextNotFound, 0)
	}
	control := contexts[len(contexts)-1]
	if peer.Addr().Unmap() != control.MMEControl.IP.Unmap() {
		g.reject("indirect-forwarding", peer, "MME does not own S11 context")
		return failureResponse(responseType, control.MMEControl.TEID, gtpv2.CauseContextNotFound, 0)
	}
	if ue := g.forwarding.take(request.Header.TEID, 0); ue != nil {
		g.removeForwarding(parent, ue.pdns)
	}
	return successResponse(responseType, control.MMEControl.TEID, 0)
}

// expireForwarding removes tunnels the MME never deleted.
func (g *Gateway) expireForwarding(s11 uint32, generation uint64) {
	subscriber, ok := g.forwarding.subscriber(s11)
	if !ok {
		return
	}
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(subscriber))
	defer unlockSubscriber()
	ue := g.forwarding.take(s11, generation)
	if ue == nil {
		return
	}
	g.counters.forwardingExpired.Add(1)
	g.removeForwarding(context.Background(), ue.pdns)
	g.emit(Event{Severity: "warning", Procedure: "indirect-forwarding", Subscriber: ue.subscriber,
		Message: fmt.Sprintf("indirect forwarding tunnels removed after %s without Delete Indirect Data Forwarding Tunnel", g.indirectForwardingHold())})
}

// removeForwarding removes tunnels from their PDN connections and frees their
// TEIDs. A PDN connection deleted meanwhile took its rules with it.
func (g *Gateway) removeForwarding(parent context.Context, pdns map[uint64][]pfcpclient.Forwarding) {
	plane, _ := g.up.(forwardingPlane)
	for id, tunnels := range pdns {
		unlock := g.locks.lock(id)
		current, ok := g.store.Find(id)
		if ok && plane != nil {
			userSession := pfcpSession(current)
			opCtx, cancel := g.operationContext(parent)
			err := plane.RemoveForwarding(opCtx, &userSession, tunnels)
			cancel()
			if err != nil {
				g.emit(Event{Severity: "warning", Procedure: "indirect-forwarding", Subscriber: current.SubscriberKey,
					Message: "SGW-U kept indirect forwarding rules: " + err.Error()})
			}
		}
		unlock()
		g.releaseForwardingTEIDs(tunnels)
	}
}

func (g *Gateway) releaseForwardingTEIDs(tunnels []pfcpclient.Forwarding) {
	for _, tunnel := range tunnels {
		g.ids.releaseTEIDs(tunnel.Local.TEID)
	}
}
