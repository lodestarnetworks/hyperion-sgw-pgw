package gateway

import (
	"net/netip"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// changeNotification answers Change Notification Request on S5 (TS 29.274
// clauses 7.3.14 and 7.3.15). The MME sends it, through the SGW, when the UE's
// location, CSG or RAT changes and this PGW asked for such reports (Change
// Reporting Action, TS 23.401 clause 5.9.2). A reported location goes to the
// PCRF when it subscribed to location changes.
func (g *Gateway) changeNotification(peer netip.AddrPort, request gtpv2.Message) *gtpv2.Message {
	if !g.config.ChangeNotification {
		g.counters.rejected.Add(1)
		return g.unsupportedResponse(request)
	}
	reply := func(teid uint32, cause uint8) *gtpv2.Message {
		ies := []gtpv2.IE{gtpv2.NewCauseIE(cause, 0)}
		// Table 7.3.15-1: the response identifies the UE as the request did.
		if imsi, ok := request.Find(gtpv2.IEIMSI, 0); ok && cause == gtpv2.CauseRequestAccepted {
			ies = append(ies, imsi)
		} else if mei, ok := request.Find(gtpv2.IEMEI, 0); ok && cause == gtpv2.CauseRequestAccepted {
			ies = append(ies, mei)
		}
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationResponse, TEID: teid}, IEs: ies}
	}
	current, ok := g.store.FindByControlTEID(request.Header.TEID)
	if !ok || current.State == session.StateDeleting || current.SGWControl.IP.Unmap() != peer.Addr().Unmap() {
		g.reject("change-notification", peer, "unknown PGW S5-C TEID")
		return reply(0, gtpv2.CauseContextNotFound)
	}
	if _, ok := request.Find(gtpv2.IERATType, 0); !ok {
		g.reject("change-notification", peer, "RAT Type missing")
		return reply(current.SGWControl.TEID, gtpv2.CauseMandatoryIEMissing)
	}
	g.counters.changeNotifications.Add(1)
	g.reportLocation(current, request)
	g.reportAccess(current, request)
	return reply(current.SGWControl.TEID, gtpv2.CauseRequestAccepted)
}

// reportLocation passes the E-UTRAN location in a Change Notification or
// Modify Bearer Request to the PCRF, when this PDN connection's Gx session
// asked for it. The policy peer decides; nothing here waits for the PCRF.
func (g *Gateway) reportLocation(current session.Session, request gtpv2.Message) {
	g.notifyLocation(current, request)
	reporter, ok := g.config.PolicyPeer.(LocationReporter)
	if !g.config.ChangeNotification || !ok || current.GxSessionID == "" {
		return
	}
	uli, ok := request.Find(gtpv2.IEULI, 0)
	if !ok {
		return
	}
	location := uli.InitialEUTRANLocation()
	if len(location) == 0 {
		return
	}
	if err := reporter.ReportLocation(current.GxSessionID, location); err != nil {
		g.emit(Event{Severity: "warning", Procedure: "location-report", Subscriber: current.SubscriberKey, Message: "location report not queued: " + err.Error()})
		return
	}
	g.counters.locationReports.Add(1)
}

// AccessReporter is implemented by a policy peer that reports RAT type and UE
// time zone changes to the PCRF (TS 29.212 clause 5.3.7, RAT_CHANGE and
// UE_TIME_ZONE_CHANGE). rat is the GTP RAT type, 0 when absent; timeZone the
// UE Time Zone value (TS 29.274 clause 8.44), nil when absent. Reporting never
// waits for the PCRF.
type AccessReporter interface {
	ReportAccess(sessionID string, rat uint8, timeZone []byte) error
}

// reportAccess passes the RAT type and UE time zone of a Modify Bearer or
// Change Notification Request to the policy peer, which reports only
// changes the PCRF subscribed to.
func (g *Gateway) reportAccess(current session.Session, request gtpv2.Message) {
	reporter, ok := g.config.PolicyPeer.(AccessReporter)
	if !ok || current.GxSessionID == "" {
		return
	}
	access := policyAccess(request.IEs, gtpv2.FTEID{}, false)
	if access.RAT == 0 && access.TimeZone == nil {
		return
	}
	if err := reporter.ReportAccess(current.GxSessionID, access.RAT, access.TimeZone); err != nil {
		g.emit(Event{Severity: "warning", Procedure: "access-report", Subscriber: current.SubscriberKey, Message: "access change not queued: " + err.Error()})
	}
}
