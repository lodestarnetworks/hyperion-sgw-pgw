package gateway

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/charging/identity"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// PDNCharging describes a created PDN connection to the SGW-CDR recorder
// (TS 32.251 clause 5.1.2.2.2). It holds no subscriber identity.
type PDNCharging struct {
	// CPSEID is the PDN's Sxa CP-SEID, the key of its SGW-U usage reports.
	CPSEID uint64
	// ChargingID is the PGW's (TS 29.274 clause 8.29); with PGW it joins
	// the SGW-CDR to the PGW-CDR.
	ChargingID                           uint32
	APN                                  string
	PDNType                              uint8
	SubscriberKey                        string
	IPv4                                 netip.Addr
	IPv6                                 netip.Prefix
	SGW, MME, PGW                        netip.Addr
	RAT                                  uint8
	TimeZone                             []byte
	UserLocationInfo                     []byte
	QCI, ARP                             uint8
	APNAMBRUplinkBPS, APNAMBRDownlinkBPS uint64
	Started                              time.Time
}

// ChargingObserver follows PDN connections for SGW-CDRs. The raw identities
// are handed over once, at the start, and only to observers; no call may
// block on the network. A PDN's end reaches the recorder from the session
// store, which every release path goes through.
type ChargingObserver interface {
	PDNStarted(PDNCharging, identity.Identities)
	PDNLocationChanged(cpSEID uint64, location []byte)
}

// notifyChargingStarted tells the observers about a committed PDN
// connection, with what the MME's Create Session Request and the PGW's
// response say about it.
func (g *Gateway) notifyChargingStarted(parsed createRequest, request, pgwResponse gtpv2.Message, stored session.Session) {
	if len(g.config.ChargingObservers) == 0 {
		return
	}
	pdn := PDNCharging{
		CPSEID: stored.PFCPControlSEID, ChargingID: responseChargingID(pgwResponse, parsed.ebi),
		APN: stored.APN, PDNType: stored.PDNType, SubscriberKey: stored.SubscriberKey,
		SGW: stored.S5Control.IP, MME: stored.MMEControl.IP, PGW: stored.PGWControl.IP,
		QCI: parsed.qos.QCI, ARP: parsed.qos.Priority, Started: stored.CreatedAt,
	}
	if paa := singleIE(pgwResponse.IEs, gtpv2.IEPAA); paa != nil {
		pdn.IPv4, pdn.IPv6, _ = gtpv2.ParsePeerPAA(*paa)
	}
	if ambr := singleIE(pgwResponse.IEs, gtpv2.IEAMBR); ambr != nil {
		pdn.APNAMBRUplinkBPS, pdn.APNAMBRDownlinkBPS, _ = ambr.AMBR()
	}
	ids := identity.Identities{IMSI: parsed.imsi}
	if number := singleIE(request.IEs, gtpv2.IEMSISDN); number != nil {
		ids.MSISDN, _ = number.MSISDN()
	}
	if mei := singleIE(request.IEs, gtpv2.IEMEI); mei != nil {
		ids.IMEISV, _ = mei.IMEISV()
	}
	if rat := singleIE(request.IEs, gtpv2.IERATType); rat != nil && len(rat.Value) >= 1 {
		pdn.RAT = rat.Value[0]
	}
	// TS 29.274 clause 8.44: known fields precede any extension octets.
	if zone := singleIE(request.IEs, gtpv2.IEUETimeZone); zone != nil && len(zone.Value) >= 2 {
		if offset, dst := zone.Value[0], zone.Value[1]&3; offset>>4 <= 9 && dst != 3 {
			pdn.TimeZone = []byte{offset, dst}
		}
	}
	if uli := singleIE(request.IEs, gtpv2.IEULI); uli != nil {
		pdn.UserLocationInfo = append([]byte(nil), uli.Value...)
	}
	for _, observer := range g.config.ChargingObservers {
		observer.PDNStarted(pdn, ids)
	}
}

// notifyChargingLocation passes the ULI of an accepted Modify Bearer Request
// (TS 29.274 clause 7.2.7 and 8.21) to the observers, for each PDN it
// modified.
func (g *Gateway) notifyChargingLocation(request gtpv2.Message, groups []modifyBearerGroup) {
	if len(g.config.ChargingObservers) == 0 {
		return
	}
	uli := singleIE(request.IEs, gtpv2.IEULI)
	if uli == nil || len(uli.Value) == 0 {
		return
	}
	for _, group := range groups {
		for _, observer := range g.config.ChargingObservers {
			observer.PDNLocationChanged(group.current.PFCPControlSEID, uli.Value)
		}
	}
}

// responseChargingID reads the Charging ID (TS 29.274 clause 8.29) of the
// default bearer from a PGW Create Session Response; zero when absent.
func responseChargingID(response gtpv2.Message, ebi uint8) uint32 {
	for _, bearer := range gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0) {
		children, err := bearer.Children()
		if err != nil {
			continue
		}
		id := singleIE(children, gtpv2.IEEBI)
		if id == nil || len(id.Value) < 1 || id.Value[0]&0x0f != ebi {
			continue
		}
		if charging := singleIE(children, gtpv2.IEChargingID); charging != nil && len(charging.Value) == 4 {
			return binary.BigEndian.Uint32(charging.Value)
		}
	}
	return 0
}

// singleIE returns the one instance-0 IE of a type, nil when absent or
// repeated.
func singleIE(ies []gtpv2.IE, kind uint8) *gtpv2.IE {
	var match *gtpv2.IE
	for index := range ies {
		if ies[index].Type == kind && ies[index].Instance == 0 {
			if match != nil {
				return nil
			}
			match = &ies[index]
		}
	}
	return match
}

// QueryUsage sends Query URR (TS 29.244 clause 7.5.4.10) to the SGW-U
// that owns the PDN's stored tunnel addresses. UP-SEIDs are local to each
// peer, including after an SGW-C restart.
func (g *Gateway) QueryUsage(ctx context.Context, cpSEID uint64) error {
	current, ok := g.store.FindByPFCPControlSEID(cpSEID)
	if !ok {
		return session.ErrNotFound
	}
	owner := g.planes.of(current)
	if owner == nil {
		return errors.New("sgwc: no SGW-U owns the PDN")
	}
	plane, ok := owner.Plane.(interface {
		QueryUsage(context.Context, pfcpclient.Session, ...uint32) ([]usagereport.Report, error)
	})
	if !ok {
		return errors.New("sgwc: SGW-U cannot report usage on demand")
	}
	op, cancel := g.operationContext(ctx)
	defer cancel()
	_, err := plane.QueryUsage(op, pfcpSession(current))
	return err
}
