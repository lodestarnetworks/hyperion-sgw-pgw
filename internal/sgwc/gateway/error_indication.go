package gateway

import (
	"context"
	"errors"
	"fmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Request causes from TS 29.274 table 8.4-1.
const (
	// causeErrorIndicationReceived is "Error Indication received from
	// RNC/eNodeB/S4-SGSN/MME", carried by a DDN that an Error Indication
	// triggered (TS 29.274 table 7.2.11.1-1).
	causeErrorIndicationReceived uint8 = 6
	// causeTemporarilyRejectedHandover (#110) answers a DDN while the MME runs
	// a TAU or handover; the request stays pending (TS 23.401 clause 5.3.4.3).
	causeTemporarilyRejectedHandover uint8 = 110
)

// HandleErrorIndication switches the reported access tunnel to buffering. A
// delayed report for a tunnel replaced by a handover has no effect.
func (g *Gateway) HandleErrorIndication(ctx context.Context, report pfcpclient.ErrorIndication) error {
	current, ok := g.store.FindByPFCPControlSEID(report.CPSEID)
	if !ok {
		return nil
	}
	unlockSubscriber := g.subscriberLocks.lock(subscriberLockKey(current.SubscriberKey))
	defer unlockSubscriber()
	unlock := g.locks.lock(current.ID)
	defer unlock()
	current, ok = g.store.Find(current.ID)
	if !ok || current.PFCPControlSEID != report.CPSEID || current.PFCPUserSEID != report.UPSEID || current.State != session.StateActive {
		return nil
	}
	var affected session.Bearer
	for _, bearer := range current.Bearers {
		if bearer.State != session.BearerActive || bearer.ENBUser.TEID != report.Remote.TEID || bearer.ENBUser.IP != report.Remote.IP {
			continue
		}
		if affected.EBI != 0 {
			return errors.New("error indication matches multiple access tunnels")
		}
		affected = bearer
	}
	if affected.EBI == 0 {
		return nil
	}
	up := pfcpSession(current)
	op, cancel := g.operationContext(ctx)
	err := g.up.DeactivateBearer(op, &up, pfcpRules(affected))
	cancel()
	if err != nil {
		return err
	}
	_, err = g.store.Update(current.ID, current.Revision, func(next *session.Session) error {
		affected.State = session.BearerIdle
		affected.ENBUser = session.FTEID{}
		next.Bearers[affected.EBI] = affected
		for _, bearer := range next.Bearers {
			if bearer.State == session.BearerActive {
				return nil
			}
		}
		next.State = session.StateIdle
		return nil
	})
	if err != nil {
		op, cancel = g.operationContext(ctx)
		defer cancel()
		return errors.Join(err, g.up.ActivateBearer(op, &up, pfcpRules(affected), report.Remote))
	}
	g.emit(Event{Severity: "info", Procedure: "error-indication", Subscriber: current.SubscriberKey,
		Message: fmt.Sprintf("access tunnel for EBI %d switched to buffering", affected.EBI)})
	// The MME is told at once, not only when downlink data next arrives. The
	// PFCP report is answered first: the SGW-U is waiting for that answer, and
	// the MME may take seconds. The session lock held here orders the
	// notification after this commit.
	go g.notifyErrorIndication(context.WithoutCancel(ctx), current.ID, affected.EBI)
	return nil
}

// notifyErrorIndication sends the Downlink Data Notification that TS 23.007
// clause 21.7 asks for after an eNodeB Error Indication. It carries cause #6, so
// an MME following clause 22 releases S1 and pages the UE even if no downlink
// data is waiting. The VectorCore MME ignores the cause and acknowledges a DDN
// for a UE it believes is connected, which is harmless. Nothing is sent if a
// Modify Bearer restored the bearer in the meantime.
func (g *Gateway) notifyErrorIndication(ctx context.Context, sessionID uint64, ebi uint8) {
	unlock := g.locks.lock(sessionID)
	current, ok := g.store.Find(sessionID)
	unlock()
	if !ok {
		return
	}
	bearer, exists := current.Bearers[ebi]
	if !exists || bearer.State != session.BearerIdle || current.MMEControl.TEID == 0 || !pfcp.EndpointAddress(current.MMEControl.IP) {
		return
	}
	ebiIE, err := gtpv2.NewEBIIE(ebi, 0)
	if err != nil {
		return
	}
	arp, err := gtpv2.NewARPIE(0, bearer.ARP, bearer.PreemptionCapable, bearer.PreemptionVulnerable)
	if err != nil {
		return
	}
	destination := netip.AddrPortFrom(current.MMEControl.IP.Unmap(), gtpControlPort)
	g.counters.ddnRequests.Add(1)
	tracking := g.paging.start(current.ID, ebi, bearer.QCI, time.Now())
	keepTracking := false
	defer func() {
		if tracking && !keepTracking {
			g.paging.cancel(current.ID, ebi)
		}
	}()
	opCtx, cancel := g.operationContext(ctx)
	response, err := g.s11.Do(opCtx, destination, gtpv2.Message{
		Header: gtpv2.Header{
			Version: gtpv2.Version, HasTEID: true,
			MessageType: gtpv2.MessageDownlinkDataNotification, TEID: current.MMEControl.TEID,
		},
		IEs: []gtpv2.IE{gtpv2.NewCauseIE(causeErrorIndicationReceived, 0), ebiIE, arp},
	})
	cancel()
	if err != nil {
		g.counters.ddnRejected.Add(1)
		g.emit(Event{Severity: "warning", Procedure: "error-indication", Peer: destination, Subscriber: current.SubscriberKey,
			Message: "Downlink Data Notification after an Error Indication failed: " + err.Error()})
		return
	}
	fallback, err := g.acceptMMEResponseTEID(response, current, "error-indication", destination)
	if err != nil {
		g.counters.ddnRejected.Add(1)
		return
	}
	if fallback {
		g.counters.ddnPeerTEIDFallbacks.Add(1)
	}
	causeIE, ok := response.Find(gtpv2.IECause, 0)
	if !ok {
		g.counters.ddnRejected.Add(1)
		return
	}
	cause, err := causeIE.Cause()
	switch {
	case err == nil && cause.Value == gtpv2.CauseRequestAccepted:
		g.counters.ddnAccepted.Add(1)
		keepTracking = true
		g.emit(Event{Severity: "info", Procedure: "error-indication", Peer: destination, Subscriber: current.SubscriberKey,
			Message: fmt.Sprintf("MME acknowledged the Downlink Data Notification (cause Error Indication received) for EBI %d", ebi)})
	case err == nil && cause.Value == causeTemporarilyRejectedHandover:
		keepTracking = true
	default:
		g.counters.ddnRejected.Add(1)
	}
}
