package epc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// WLANAccessConfig drives a running PGW-C and PGW-U as an ePDG (S2b) or a
// trusted WLAN access network (S2a). Both transfer one G-PDU each way.
type WLANAccessConfig struct {
	TrustedWLAN  bool           // set for S2a; the EPDG fields then configure the synthetic TWAN
	EPDGControl  netip.AddrPort // ePDG GTPv2-C socket; port 2123 to receive PGW requests
	PGWControl   netip.AddrPort // PGW-C S5/S2b-C socket
	EPDGUser     netip.AddrPort // ePDG S2b-U socket, port 2152
	ExternalUser netip.AddrPort // a host on the PGW-U's SGi side
	IMSI, APN    string
	EBI          uint8
	EPDGTEID     uint32
	Timeout      time.Duration
	Transport    gtptransport.Config
}

type WLANAccessResult struct {
	UEIPv4                    string  `json:"ueIpv4"`
	PGWUser                   string  `json:"pgwS2bUser,omitempty"`
	PGWS2aUser                string  `json:"pgwS2aUser,omitempty"`
	PCSCF                     int     `json:"pcscfAddresses"`
	CreateSessionMilliseconds float64 `json:"createSessionMilliseconds"`
	UplinkMilliseconds        float64 `json:"uplinkMilliseconds"`
	DownlinkMilliseconds      float64 `json:"downlinkMilliseconds"`
	DeleteSessionMilliseconds float64 `json:"deleteSessionMilliseconds"`
}

// These are the peer's expectations for attach over untrusted or trusted
// WLAN (TS 23.402 clauses 7 and 16.2 and TS 29.274 clause 7.2.1).
type wlanWireProfile struct {
	name                                       string
	peerControl, peerUser, pgwControl, pgwUser uint8
	requestUser, responseUser                  uint8
	encodeOptions                              func(uint8, gtpv2.PCO) (gtpv2.IE, error)
}

func wlanProfile(trusted bool) wlanWireProfile {
	if trusted {
		return wlanWireProfile{
			name: "S2a", peerControl: gtpv2.InterfaceS2aTWANGTPC, peerUser: gtpv2.InterfaceS2aTWANGTPU,
			pgwControl: gtpv2.InterfaceS2aPGWGTPC, pgwUser: gtpv2.InterfaceS2aPGWGTPU,
			requestUser: 6, responseUser: 5, encodeOptions: gtpv2.NewPCOIE,
		}
	}
	return wlanWireProfile{
		name: "S2b", peerControl: gtpv2.InterfaceS2bePDGGTPC, peerUser: gtpv2.InterfaceS2bUePDGGTPU,
		pgwControl: gtpv2.InterfaceS2bPGWGTPC, pgwUser: gtpv2.InterfaceS2bUPGWGTPU,
		requestUser: 5, responseUser: 4, encodeOptions: gtpv2.NewAPCOIE,
	}
}

func RunWLANAccess(ctx context.Context, config WLANAccessConfig) (WLANAccessResult, error) {
	if config.EBI < 5 || config.EBI > 15 || config.EPDGTEID == 0 || config.Timeout <= 0 {
		return WLANAccessResult{}, errors.New("WLAN access: EBI, ePDG TEID and timeout are required")
	}
	control, err := gtptransport.Listen(config.EPDGControl, func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error) { return nil, nil }, config.Transport)
	if err != nil {
		return WLANAccessResult{}, err
	}
	defer control.Close()
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() { _ = control.Serve(serveCtx) }()
	user, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(config.EPDGUser))
	if err != nil {
		return WLANAccessResult{}, err
	}
	defer user.Close()
	external, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(config.ExternalUser))
	if err != nil {
		return WLANAccessResult{}, err
	}
	defer external.Close()

	profile := wlanProfile(config.TrustedWLAN)
	imsi, err := gtpv2.NewIMSIIE(config.IMSI)
	if err != nil {
		return WLANAccessResult{}, err
	}
	apn, err := gtpv2.NewAPNIE(config.APN)
	if err != nil {
		return WLANAccessResult{}, err
	}
	pdn, _ := gtpv2.NewPDNTypeIE(0, gtpv2.PDNTypeIPv4)
	paa, _ := gtpv2.NewPAAIPv4IE(0, netip.IPv4Unspecified())
	ambr, _ := gtpv2.NewAMBRIE(0, 50_000_000, 50_000_000)
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: profile.peerControl, TEID: config.EPDGTEID, IPv4: config.EPDGControl.Addr()})
	ebi, _ := gtpv2.NewEBIIE(config.EBI, 0)
	qos, _ := gtpv2.NewBearerQoSIE(0, 5, 8)
	accessUser, _ := gtpv2.NewFTEIDIE(profile.requestUser, gtpv2.FTEID{InterfaceType: profile.peerUser, TEID: config.EPDGTEID + 1, IPv4: config.EPDGUser.Addr()})
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos, accessUser)
	options, _ := profile.encodeOptions(0, gtpv2.PCO{Extension: true, Containers: []gtpv2.PCOContainer{{ID: gtpv2.PCOContainerPCSCFIPv4}, {ID: gtpv2.PCOContainerDNSServerIPv4}}})
	started := time.Now()
	response, err := do(ctx, config.Timeout, control, config.PGWControl, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest},
		IEs:    []gtpv2.IE{imsi, apn, {Type: gtpv2.IERATType, Value: []byte{gtpv2.RATTypeWLAN}}, pdn, paa, ambr, sender, bearer, options},
	})
	if err != nil {
		return WLANAccessResult{}, fmt.Errorf("%s Create Session: %w", profile.name, err)
	}
	if err := accepted(response); err != nil {
		return WLANAccessResult{}, fmt.Errorf("%s Create Session: %w", profile.name, err)
	}
	result := WLANAccessResult{CreateSessionMilliseconds: milliseconds(time.Since(started))}
	pgwControl, err := findFTEID(response.IEs, 1)
	if err != nil || pgwControl.InterfaceType != profile.pgwControl {
		return result, fmt.Errorf("%s PGW control F-TEID: %v", profile.name, err)
	}
	children, err := bearerChildren(response)
	if err != nil {
		return result, err
	}
	pgwUser, err := findFTEID(children, profile.responseUser)
	if err != nil || pgwUser.InterfaceType != profile.pgwUser {
		return result, fmt.Errorf("%s-U PGW F-TEID: %v", profile.name, err)
	}
	paaIE, ok := response.Find(gtpv2.IEPAA, 0)
	if !ok {
		return result, fmt.Errorf("%s Create Session Response without PAA", profile.name)
	}
	ue, err := paaIE.PAAIPv4()
	if err != nil {
		return result, err
	}
	result.UEIPv4 = ue.String()
	pgwAddress := netip.AddrPortFrom(pgwUser.IPv4, 2152).String()
	if config.TrustedWLAN {
		result.PGWS2aUser = pgwAddress
	} else {
		result.PGWUser = pgwAddress
	}
	if optionsIE, ok := response.Find(options.Type, 0); ok {
		if answer, err := optionsIE.DownlinkPCO(); err == nil {
			for _, c := range answer.Containers {
				if c.ID == gtpv2.PCOContainerPCSCFIPv4 {
					result.PCSCF++
				}
			}
		}
	}

	uplinkPayload := []byte("lodestar-wlan-uplink")
	packet, err := buildIPv4UDP(ue, config.ExternalUser.Addr(), serviceUplinkPort, config.ExternalUser.Port(), uplinkPayload)
	if err != nil {
		return result, err
	}
	started = time.Now()
	if err := sendGPDU(user, netip.AddrPortFrom(pgwUser.IPv4, 2152), pgwUser.TEID, packet); err != nil {
		return result, fmt.Errorf("%s-U uplink send: %w", profile.name, err)
	}
	if err := receiveExternalUDP(external, ue, serviceUplinkPort, uplinkPayload, config.Timeout); err != nil {
		return result, fmt.Errorf("%s-U uplink receive: %w", profile.name, err)
	}
	result.UplinkMilliseconds = milliseconds(time.Since(started))
	downlinkPayload := []byte("lodestar-wlan-downlink")
	started = time.Now()
	if _, err := external.WriteToUDPAddrPort(downlinkPayload, netip.AddrPortFrom(ue, serviceUplinkPort)); err != nil {
		return result, fmt.Errorf("%s-U downlink send: %w", profile.name, err)
	}
	if err := receiveServiceDownlink(user, config.EPDGTEID+1, config.ExternalUser.Addr(), ue, config.ExternalUser.Port(), serviceUplinkPort, downlinkPayload, config.Timeout); err != nil {
		return result, fmt.Errorf("%s-U downlink receive: %w", profile.name, err)
	}
	result.DownlinkMilliseconds = milliseconds(time.Since(started))

	started = time.Now()
	response, err = do(ctx, config.Timeout, control, config.PGWControl, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: pgwControl.TEID},
		IEs:    []gtpv2.IE{ebi},
	})
	if err != nil {
		return result, fmt.Errorf("%s Delete Session: %w", profile.name, err)
	}
	if err := accepted(response); err != nil {
		return result, fmt.Errorf("%s Delete Session: %w", profile.name, err)
	}
	result.DeleteSessionMilliseconds = milliseconds(time.Since(started))
	return result, nil
}
