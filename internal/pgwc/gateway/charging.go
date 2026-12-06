package gateway

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// CreditRequest exists only while a Create Session Request is handled. The
// raw identities go to the online charging client, which sends only those the
// operator enabled; nothing here reaches the session WAL or an event.
type CreditRequest struct {
	CPSEID           uint64
	ChargingID       uint32
	APN              string
	EBI, PDNType     uint8
	IMSI             string
	MSISDN, IMEISV   string
	SubscriberKey    string
	IPv4             netip.Addr
	IPv6             netip.Prefix
	SGW, PGW         netip.Addr
	RAT              uint8
	ServingPLMN      string
	TimeZone         []byte
	UserLocationInfo []byte
}

// CreditGrant says how to build a new PDN's charging rules.
type CreditGrant struct {
	// Charged is false when the APN is not online charged or the OCS said
	// credit control does not apply.
	Charged bool
	// Quotas are the online-charging URRs (TS 29.244 clause 5.2.2.2) and
	// QuotaURR the one every bearer of the PDN is charged to.
	Quotas   []pfcpclient.Quota
	QuotaURR uint32
}

// CreditControl is online charging (Gy, TS 32.299) for PDN connections. The
// gateway calls it without holding striped locks.
type CreditControl interface {
	// Initiate opens credit control before the PGW-U session exists, so the
	// grants are in place before the first packet (TS 32.251 5.2.2.1).
	Initiate(context.Context, CreditRequest) (CreditGrant, error)
	Commit(cpSEID uint64)
	Abandon(cpSEID uint64)
	Released(cpSEID uint64)
	// Rebuild returns the charging rules for re-creating a live PDN's
	// PGW-U session, every quota closed: the old session's unreported usage
	// may be lost, so new units come only from a re-authorisation.
	Rebuild(cpSEID uint64) (quotas []pfcpclient.Quota, urr uint32, charged bool)
	// BearerURR is the URR a new dedicated bearer is charged to, or zero.
	BearerURR(cpSEID uint64) uint32
	// Reauthorise asks the OCS for new units after a rebuild.
	Reauthorise(cpSEID uint64)
	// Usage takes the PGW-U's usage reports for a PDN.
	Usage(cpSEID uint64, reports []usagereport.Report)
}

// ErrCreditDenied is a correlated refusal of credit for a new PDN.
var ErrCreditDenied = errors.New("gy: OCS denied credit")

// creditRequest gathers the CCR-I context from the Create Session Request.
func (g *Gateway) creditRequest(parsed createRequest, request gtpv2.Message, subscriber string, cpSEID uint64, chargingID uint32, ipv4 netip.Addr, ipv6 netip.Prefix) CreditRequest {
	access := policyAccess(request.IEs, parsed.sgwControl, true)
	sgw := access.SGWIPv4
	if !sgw.IsValid() {
		sgw = access.SGWIPv6
	}
	return CreditRequest{
		CPSEID: cpSEID, ChargingID: chargingID, APN: parsed.apn, EBI: parsed.ebi, PDNType: parsed.pdnType,
		IMSI: parsed.imsi, MSISDN: access.MSISDN, IMEISV: access.IMEISV, SubscriberKey: subscriber,
		IPv4: ipv4, IPv6: ipv6, SGW: sgw, PGW: g.config.S5Advertise,
		RAT: access.RAT, ServingPLMN: access.ServingPLMN, TimeZone: access.TimeZone,
		UserLocationInfo: access.InitialEUTRANLocation(),
	}
}

// bearerQuotaURR is the URR a dedicated bearer of current is charged to.
func (g *Gateway) bearerQuotaURR(current session.Session) uint32 {
	if g.config.Credit == nil {
		return 0
	}
	return g.config.Credit.BearerURR(current.PFCPControlSEID)
}

// chargingRebuild adds a charged PDN's rules to a PGW-U re-establishment,
// every quota closed until the OCS re-authorises. It reports whether the PDN
// is charged.
func (g *Gateway) chargingRebuild(plan *pfcpclient.Establishment, current session.Session) bool {
	if g.config.Credit == nil {
		return false
	}
	quotas, urr, charged := g.config.Credit.Rebuild(current.PFCPControlSEID)
	if !charged {
		return false
	}
	plan.Quotas, plan.QuotaURR = quotas, urr
	for index := range plan.AdditionalBearers {
		plan.AdditionalBearers[index].QuotaURR = urr
	}
	return true
}

type quotaPlane interface {
	UpdateQuotas(context.Context, *pfcpclient.Session, []pfcpclient.Quota) error
}

type usagePlane interface {
	QueryUsage(context.Context, pfcpclient.Session, ...uint32) ([]usagereport.Report, error)
}

// ApplyCreditQuota re-provisions a PDN's online-charging URRs with new units
// (PFCP Update URR, TS 29.244 clause 5.2.2.2).
func (g *Gateway) ApplyCreditQuota(ctx context.Context, cpSEID uint64, quotas []pfcpclient.Quota) error {
	current, ok := g.store.FindByPFCPControlSEID(cpSEID)
	if !ok {
		return ErrSessionNotFound
	}
	plane, ok := g.plane(current).(quotaPlane)
	if !ok {
		return errors.New("pgwc: PGW-U cannot update charging quotas")
	}
	userSession := userPlaneSession(current)
	op, cancel := g.operationContext(ctx)
	defer cancel()
	return plane.UpdateQuotas(op, &userSession, quotas)
}

// QueryUsage asks the PGW-U for the usage of every URR of a PDN now; the
// reports reach the charging functions through the PFCP client.
func (g *Gateway) QueryUsage(ctx context.Context, cpSEID uint64) error {
	return g.QueryCreditUsage(ctx, cpSEID, nil)
}

// QueryCreditUsage asks the PGW-U for the URRs' usage now (Query URR); the
// reports reach CreditControl.Usage through the PFCP client.
func (g *Gateway) QueryCreditUsage(ctx context.Context, cpSEID uint64, urrIDs []uint32) error {
	current, ok := g.store.FindByPFCPControlSEID(cpSEID)
	if !ok {
		return ErrSessionNotFound
	}
	plane, ok := g.plane(current).(usagePlane)
	if !ok {
		return errors.New("pgwc: PGW-U cannot report usage on demand")
	}
	op, cancel := g.operationContext(ctx)
	defer cancel()
	_, err := plane.QueryUsage(op, userPlaneSession(current), urrIDs...)
	return err
}

// ReleaseCreditPDN ends a PDN connection for online charging: the final units
// are used up, the OCS aborted the session or refused more credit (RFC 4006
// section 5.6). The PGW-U session goes first, so its final usage reaches
// charging, then the SGW gets a Delete Bearer Request with the linked EBI
// (TS 29.274 clause 7.2.9.2), as for a Gx session release.
func (g *Gateway) ReleaseCreditPDN(ctx context.Context, cpSEID uint64) error {
	found, ok := g.store.FindByPFCPControlSEID(cpSEID)
	if !ok {
		return nil
	}
	id := found.ID
	defer g.policyReleases.Lock(id)()
	defer g.bearerProcedures.Lock(id)()
	hold := g.holdState(found)
	s, ok := hold.refresh()
	hold.unlock()
	if !ok || s.PFCPControlSEID != cpSEID {
		return nil
	}
	if s.Switch != nil || s.RateCommand != nil {
		return errSwitchPending
	}
	release, ready := g.admitOwner(s)
	if !ready {
		return errors.New("pgwc: charging release owner recovering")
	}
	defer release()
	if err := g.removePolicyPlane(ctx, s); err != nil {
		return err
	}
	if s.State != session.StateDeleting {
		if err := g.releaseLinkedBearer(ctx, s); err != nil {
			return err
		}
	}
	state := g.holdState(s)
	defer state.unlock()
	live, ok := state.refresh()
	if !ok || live.PFCPControlSEID != cpSEID {
		return nil
	}
	if live.SGWControl != s.SGWControl || live.PFCPUserSEID != s.PFCPUserSEID {
		return errors.New("pgwc: charging release owner changed")
	}
	if err := g.store.Delete(live.ID, live.Revision); err != nil {
		return err
	}
	g.releaseResources(live)
	g.emit(Event{Severity: "info", Procedure: "credit-release", Message: "PDN released by online charging"})
	return nil
}

// PDNCharging describes a created PDN connection to the accounting and
// charging-record functions. It holds no subscriber identity.
type PDNCharging struct {
	// ID is the PDN's generation in the session store (with Started it
	// names the RADIUS accounting session).
	ID                                   uint64
	CPSEID                               uint64
	ChargingID                           uint32
	APN                                  string
	EBI, PDNType                         uint8
	SubscriberKey                        string
	IPv4                                 netip.Addr
	IPv6                                 netip.Prefix
	SGW, PGW                             netip.Addr
	RAT                                  uint8
	ServingPLMN                          string
	TimeZone                             []byte
	UserLocationInfo                     []byte
	QCI, ARP                             uint8
	APNAMBRUplinkBPS, APNAMBRDownlinkBPS uint64
	Started                              time.Time
}

// ChargingObserver follows PDN connections for RADIUS accounting and
// charging records. The raw identities are handed over once, at the start,
// and only to observers; neither call may block on the network.
type ChargingObserver interface {
	PDNStarted(PDNCharging, identity.Identities)
	PDNEnded(cpSEID uint64)
}

// notifyStarted tells the observers about a committed PDN connection.
func (g *Gateway) notifyStarted(parsed createRequest, request gtpv2.Message, stored session.Session) {
	if len(g.config.ChargingObservers) == 0 {
		return
	}
	credit := g.creditRequest(parsed, request, stored.SubscriberKey, stored.PFCPControlSEID,
		session.EffectiveChargingID(stored.ChargingID, stored.PGWUser.TEID), stored.UEIPv4, stored.UEIPv6Prefix)
	pdn := PDNCharging{
		ID: stored.ID, CPSEID: credit.CPSEID, ChargingID: credit.ChargingID, APN: credit.APN, EBI: credit.EBI, PDNType: credit.PDNType,
		SubscriberKey: credit.SubscriberKey, IPv4: credit.IPv4, IPv6: credit.IPv6, SGW: credit.SGW, PGW: credit.PGW,
		RAT: credit.RAT, ServingPLMN: credit.ServingPLMN, TimeZone: credit.TimeZone, UserLocationInfo: credit.UserLocationInfo,
		QCI: stored.QCI, ARP: stored.ARP, APNAMBRUplinkBPS: stored.APNAMBRUplinkBPS, APNAMBRDownlinkBPS: stored.APNAMBRDownlinkBPS,
		Started: stored.CreatedAt,
	}
	ids := identity.Identities{IMSI: credit.IMSI, MSISDN: credit.MSISDN, IMEISV: credit.IMEISV}
	for _, observer := range g.config.ChargingObservers {
		observer.PDNStarted(pdn, ids)
	}
}

// ChargingChangeObserver is an optional ChargingObserver that closes CDR
// containers when a PDN's QoS or user location changes (TS 32.251 clause
// 5.1.2.2.1). Neither call may block on the network.
type ChargingChangeObserver interface {
	PDNQoSChanged(cpSEID uint64, qci, arp uint8, apnAMBRUplinkBPS, apnAMBRDownlinkBPS uint64)
	PDNLocationChanged(cpSEID uint64, location []byte)
}

func (g *Gateway) notifyQoS(s session.Session) {
	for _, observer := range g.config.ChargingObservers {
		if changes, ok := observer.(ChargingChangeObserver); ok {
			changes.PDNQoSChanged(s.PFCPControlSEID, s.QCI, s.ARP, s.APNAMBRUplinkBPS, s.APNAMBRDownlinkBPS)
		}
	}
}

// notifyLocation passes the ULI of a Modify Bearer Request or Change
// Notification (TS 29.274 clause 8.21) to the change observers.
func (g *Gateway) notifyLocation(s session.Session, request gtpv2.Message) {
	if len(g.config.ChargingObservers) == 0 {
		return
	}
	uli, ok := request.Find(gtpv2.IEULI, 0)
	if !ok || len(uli.Value) == 0 {
		return
	}
	for _, observer := range g.config.ChargingObservers {
		if changes, ok := observer.(ChargingChangeObserver); ok {
			changes.PDNLocationChanged(s.PFCPControlSEID, uli.Value)
		}
	}
}
