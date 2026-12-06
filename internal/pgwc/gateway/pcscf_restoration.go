package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// P-CSCF restoration (TS 23.380 clause 5.4; PCO container 0x0012 "P-CSCF
// re-selection support", TS 24.008 clause 10.5.6.3). When a P-CSCF fails, the
// UEs registered through it have no IMS service until they register again
// through another one. The PGW hands each affected UE a new P-CSCF list:
//   - a UE that announced re-selection support in its PDN connection request
//     gets the list in the PCO of an Update Bearer Request for its default
//     bearer (TS 29.274 table 7.2.15-2) and registers again;
//   - any other UE has its PDN connection released with cause #8
//     "Reactivation requested", and reconnects with a fresh list.
//
// Two triggers start it: the MME's Modify Bearer Request with the PCRI flag
// (HSS-based restoration, TS 23.380 clause 5.4.2, relayed by the SGW), and an
// operator through the policy API, who can also name the failed P-CSCF. The
// PCRF-based trigger (Gx PCSCF-Restoration-Indication) is not built.

// pcscfSupport is what a UE asked for in the PCO of its PDN connection
// request: re-selection support, the P-CSCF address families it requested,
// and whether it used ePCO. It is kept in memory only, because the session
// WAL decodes strictly and must stay readable by older releases. After a
// PGW-C restart every UE counts as not supporting re-selection, so its PDN
// connection is released instead of updated, which is still correct.
type pcscfSupport struct {
	reselect, ipv4, ipv6, extended bool
}

func (s pcscfSupport) merge(o pcscfSupport) pcscfSupport {
	return pcscfSupport{reselect: s.reselect || o.reselect, ipv4: s.ipv4 || o.ipv4, ipv6: s.ipv6 || o.ipv6, extended: s.extended || o.extended}
}

// requestedPCSCF reads a UE's PCO request. The PDN type limits the address
// families, as in the Create Session Response.
func requestedPCSCF(pco gtpv2.PCO, pdnType uint8, extended bool) pcscfSupport {
	out := pcscfSupport{extended: extended}
	for _, c := range pco.Containers {
		switch c.ID {
		case gtpv2.PCOContainerPCSCFReselect:
			out.reselect = true
		case gtpv2.PCOContainerPCSCFIPv4:
			out.ipv4 = out.ipv4 || pdnType&gtpv2.PDNTypeIPv4 != 0
		case gtpv2.PCOContainerPCSCFIPv6:
			out.ipv6 = out.ipv6 || pdnType&gtpv2.PDNTypeIPv6 != 0
		}
	}
	return out
}

// pcscfTable holds pcscfSupport per PDN connection. Every new PDN connection
// overwrites its entry, so an identifier can never inherit another UE's
// support; entries of deleted sessions are pruned once the table grows well
// past the live session count.
type pcscfTable struct {
	mu      sync.Mutex
	entries map[uint64]pcscfSupport
}

func (t *pcscfTable) store(id uint64, s pcscfSupport, live int, alive func(uint64) bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = make(map[uint64]pcscfSupport)
	}
	t.entries[id] = s
	if len(t.entries) > 2*live+1024 {
		for id := range t.entries {
			if !alive(id) {
				delete(t.entries, id)
			}
		}
	}
}

func (t *pcscfTable) load(id uint64) pcscfSupport {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.entries[id]
}

func (g *Gateway) recordPCSCFSupport(id uint64, s pcscfSupport) {
	if !g.config.PCSCFRestoration {
		return
	}
	g.pcscf.store(id, s, g.store.Count(), func(id uint64) bool {
		_, ok := g.store.Find(id)
		return ok
	})
}

// PCSCFOutcome is the result of one P-CSCF restoration.
type PCSCFOutcome string

const (
	PCSCFUpdated       PCSCFOutcome = "updated"        // new list sent in an Update Bearer Request
	PCSCFReleased      PCSCFOutcome = "released"       // PDN connection released, reactivation requested
	PCSCFNotApplicable PCSCFOutcome = "not-applicable" // the APN has no P-CSCF
	PCSCFDisabled      PCSCFOutcome = "disabled"       // pcscf_restoration is off
	PCSCFGone          PCSCFOutcome = "gone"           // no such active PDN connection
	PCSCFBusy          PCSCFOutcome = "busy"           // another procedure owns the PDN; retry
	PCSCFFailed        PCSCFOutcome = "failed"         // the SGW did not confirm
)

// RestorePCSCF restores the P-CSCF of PDN connection id. failed names P-CSCF
// addresses to leave out of the new list; when that leaves the UE nothing in
// a family it asked for, its PDN connection is released instead.
func (g *Gateway) RestorePCSCF(ctx context.Context, id uint64, failed []netip.Addr) PCSCFOutcome {
	if !g.config.PCSCFRestoration {
		return PCSCFDisabled
	}
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	s, ok := g.store.Find(id)
	if !ok {
		return PCSCFGone
	}
	hold := g.holdState(s)
	s, ok = hold.refreshActive()
	hold.unlock()
	if !ok {
		return PCSCFGone
	}
	if s.Switch != nil || s.RateCommand != nil {
		return PCSCFBusy
	}
	profile := g.profiles[s.APN]
	if len(profile.PCSCFIPv4)+len(profile.PCSCFIPv6) == 0 {
		return PCSCFNotApplicable
	}
	release, ready := g.admitOwner(s)
	if !ready {
		return PCSCFBusy
	}
	defer release()
	support := g.pcscf.load(id)
	ipv4 := withoutAddresses(profile.PCSCFIPv4, failed)
	ipv6 := withoutAddresses(profile.PCSCFIPv6, failed)
	outcome := PCSCFFailed
	if support.reselect && (support.ipv4 || support.ipv6) && (!support.ipv4 || len(ipv4) > 0) && (!support.ipv6 || len(ipv6) > 0) {
		if g.sendPCSCFList(ctx, s, support, ipv4, ipv6) {
			outcome = PCSCFUpdated
		}
	} else if g.releaseForReactivation(ctx, s, hold) {
		outcome = PCSCFReleased
	}
	event := Event{Severity: "info", Procedure: "pcscf-restoration", Peer: bearerPeer(s)}
	switch outcome {
	case PCSCFUpdated:
		g.counters.pcscfUpdates.Add(1)
		event.Message = "new P-CSCF list sent to the UE"
	case PCSCFReleased:
		g.counters.pcscfReleases.Add(1)
		event.Message = "PDN connection released for reactivation with a new P-CSCF list"
	default:
		g.counters.pcscfFailures.Add(1)
		event.Severity, event.Message = "warning", "P-CSCF restoration not confirmed by the SGW"
	}
	g.emit(event)
	return outcome
}

func withoutAddresses(list, failed []netip.Addr) []netip.Addr {
	return slices.DeleteFunc(slices.Clone(list), func(a netip.Addr) bool {
		return slices.ContainsFunc(failed, func(f netip.Addr) bool { return f.Unmap() == a.Unmap() })
	})
}

// sendPCSCFList sends the new list in an Update Bearer Request for the default
// bearer, encoded as at PDN connection setup (PCO or ePCO).
func (g *Gateway) sendPCSCFList(ctx context.Context, s session.Session, support pcscfSupport, ipv4, ipv6 []netip.Addr) bool {
	request := gtpv2.PCO{Extension: true}
	var profile gtpv2.PCOResponseProfile
	if support.ipv4 {
		request.Containers = append(request.Containers, gtpv2.PCOContainer{ID: gtpv2.PCOContainerPCSCFIPv4})
		profile.PCSCFIPv4 = ipv4
	}
	if support.ipv6 {
		request.Containers = append(request.Containers, gtpv2.PCOContainer{ID: gtpv2.PCOContainerPCSCFIPv6})
		profile.PCSCFIPv6 = ipv6
	}
	pco, err := gtpv2.BuildPCOResponse(request, profile)
	if err != nil {
		return false
	}
	encode := gtpv2.NewPCOIE
	if support.extended {
		encode = gtpv2.NewEPCOIE
	}
	pcoIE, err := encode(0, pco)
	if err != nil {
		return false
	}
	ebi, err := gtpv2.NewEBIIE(s.EBI, 0)
	if err != nil {
		return false
	}
	bearer, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, pcoIE)
	if err != nil {
		return false
	}
	reply, err := g.doBearerRequest(ctx, s, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: s.SGWControl.TEID}, IEs: []gtpv2.IE{bearer}})
	if err != nil || reply.Header.MessageType != gtpv2.MessageUpdateBearerResponse {
		return false
	}
	return parseBearerResponse(reply, s.PGWControl.TEID, s.EBI) == nil
}

// releaseForReactivation releases the PDN connection with Delete Bearer
// Request for its default bearer and cause #8 (TS 29.274 clause 7.2.9.2).
// Once the SGW confirms, the PDN is withdrawn here as after an SGW restart:
// marked durably, then the per-worker withdrawal loop ends the Gx session,
// removes the PGW-U session and frees the UE address.
func (g *Gateway) releaseForReactivation(ctx context.Context, s session.Session, hold *stateHold) bool {
	linked, err := gtpv2.NewEBIIE(s.EBI, 0)
	if err != nil {
		return false
	}
	reply, err := g.doBearerRequest(ctx, s, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: s.SGWControl.TEID},
		IEs: []gtpv2.IE{linked, gtpv2.NewCauseIE(gtpv2.CauseReactivationRequested, 0)}})
	if err != nil || !confirmedLinkedRelease(reply, s) {
		return false
	}
	hold.relock()
	defer hold.unlock()
	current, ok := hold.refresh()
	if !ok || current.SGWControl != s.SGWControl || current.PFCPUserSEID != s.PFCPUserSEID || current.State == session.StateDeleting {
		return true // already replaced, deleted or being withdrawn
	}
	if _, err := g.store.Update(current.ID, current.Revision, func(n *session.Session) error { n.State = session.StateDeleting; return nil }); err != nil {
		return false
	}
	g.withdrawals[current.PGWUser.IP].Store(current.ID, struct{}{})
	return true
}

// pcscfTriggerDelay lets the SGW finish the Modify Bearer procedure that
// carried PCRI before the restoration's own bearer request reaches it.
const pcscfTriggerDelay = time.Second

// queuePCSCFRestoration starts restoration for a PDN connection whose Modify
// Bearer Request carried the PCRI flag. It runs after the Modify Bearer
// Response; a full queue drops the request and counts a failure.
func (g *Gateway) queuePCSCFRestoration(current session.Session, request gtpv2.Message) {
	if g.pcscfQueue == nil || !gtpv2.PCSCFRestorationIndicated(request) {
		return
	}
	select {
	case g.pcscfQueue <- current.ID:
	default:
		g.counters.pcscfFailures.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "pcscf-restoration", Message: fmt.Sprintf("restoration queue full (%d); PCRI request dropped", cap(g.pcscfQueue))})
	}
}

// runPCSCFRestorations works through queued restorations, retrying a PDN that
// another procedure holds twice more.
func (g *Gateway) runPCSCFRestorations(ctx context.Context) {
	wait := func(d time.Duration) bool {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	for {
		var id uint64
		select {
		case <-ctx.Done():
			return
		case id = <-g.pcscfQueue:
		}
		if !wait(pcscfTriggerDelay) {
			return
		}
		for attempt := 0; g.RestorePCSCF(ctx, id, nil) == PCSCFBusy && attempt < 2; attempt++ {
			if !wait(2 * time.Second) {
				return
			}
		}
	}
}
