// Package s6b implements the PGW end of the GTPv2 WLAN authorization
// procedures in TS 29.273 sections 9.1.2.2-5 and 9.2.2.
package s6b

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx"
)

const application = 16777272
const gtpv2Supported = 0x0000400000000000 // TS 29.273 section 5.2.3.3
const authorizeOnly = 2

//go:embed dictionary.xml
var dictionary []byte

// go-diameter indexes application-specific AVP types before it starts its
// socket readers. Loading this immutable dictionary during init avoids any
// mutation while readers are running. The client CER advertises only S6b.
func init() {
	if err := dict.Default.Load(bytes.NewReader(dictionary)); err != nil {
		panic(err)
	}
}

var invalidAnswer = errors.New("s6b: unexpected AAA response")

func one(m *diam.Message, code uint32) *diam.AVP {
	var found *diam.AVP
	for _, a := range m.AVP {
		if a.Code == code && a.VendorID == 0 {
			if found != nil {
				return nil
			}
			found = a
		}
	}
	return found
}
func textAVP(m *diam.Message, code uint32) string {
	a := one(m, code)
	if a == nil {
		return ""
	}
	return string(a.Data.Serialize())
}
func hasField(m *diam.Message, code, vendor uint32) bool {
	for _, a := range m.AVP {
		if a.Code == code && a.VendorID == vendor {
			return true
		}
	}
	return false
}
func number(m *diam.Message, code uint32) uint32 {
	a := one(m, code)
	if a != nil {
		switch n := a.Data.(type) {
		case datatype.Unsigned32:
			return uint32(n)
		case datatype.Enumerated:
			return uint32(n)
		}
	}
	return 0
}

func baseRequest(a *gx.Association, code uint32, id, nai string) *diam.Message {
	m := a.NewRequest(code)
	m.Header.CommandFlags |= diam.ProxiableFlag
	m.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id)))
	cfg := a.Identity()
	m.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
	m.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
	m.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
	m.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(nai))
	return m
}

// aa sends the PGW identity as a fully qualified name and address, so the
// response can authorize this specific PGW and APN (table 9.1.2.2.1/1).
func aa(ctx context.Context, a *gx.Association, id, nai, apn string, pgw netip.Addr) error {
	m := baseRequest(a, diam.AA, id, nai)
	m.NewAVP(avp.AuthRequestType, avp.Mbit, 0, datatype.Enumerated(authorizeOnly))
	m.NewAVP(avp.ServiceSelection, avp.Mbit, 0, datatype.UTF8String(apn))
	m.NewAVP(avp.MIP6FeatureVector, avp.Mbit, 0, datatype.Unsigned64(gtpv2Supported))
	cfg := a.Identity()
	m.NewAVP(avp.MIP6AgentInfo, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
		diam.NewAVP(avp.MIPHomeAgentAddress, avp.Mbit, 0, datatype.Address(net.IP(pgw.AsSlice()))),
		diam.NewAVP(avp.MIPHomeAgentHost, avp.Mbit, 0, &diam.GroupedAVP{AVP: []*diam.AVP{
			diam.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm)),
			diam.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost)),
		}}),
	}})
	ans, err := a.Exchange(ctx, m)
	if err != nil {
		return err
	}
	if err = checkAnswer(ans, diam.AA, id); err != nil {
		return err
	}
	if hasField(ans, avp.ExperimentalResult, 0) {
		// TS 29.273 section 10.3 uses 3GPP experimental results for
		// subscriber, RAT, roaming and APN denials.
		x := one(ans, avp.ExperimentalResult)
		if x != nil && !hasField(ans, avp.ResultCode, 0) {
			if g, ok := x.Data.(*diam.GroupedAVP); ok {
				group := &diam.Message{AVP: g.AVP}
				if number(group, avp.VendorID) == 10415 {
					switch number(group, avp.ExperimentalResultCode) {
					case 5001, 5003, 5004, 5450, 5451, 5452:
						return gateway.ErrAccessDenied
					}
				}
			}
		}
		return invalidAnswer
	}
	switch number(ans, avp.ResultCode) {
	case diam.AuthorizationRejected, diam.AuthenticationRejected:
		return gateway.ErrAccessDenied
	case diam.Success:
		// Do not extend service beyond an AAA-imposed lifetime or silently
		// ignore a downloaded policy this GTPv2-only profile cannot apply.
		if ans.Header.CommandFlags&diam.ErrorFlag != 0 || hasField(ans, avp.SessionTimeout, 0) || hasField(ans, avp.AuthorizationLifetime, 0) || hasField(ans, avp.APNConfiguration, 10415) {
			return invalidAnswer
		}
		if number(ans, avp.AuthApplicationID) != application || number(ans, avp.AuthRequestType) != authorizeOnly {
			return invalidAnswer
		}
		// An AAA server need not echo the feature vector, but one that does
		// must not withhold GTPv2 mobility (TS 29.273 clause 5.2.3.3).
		f := one(ans, avp.MIP6FeatureVector)
		if f == nil {
			return nil
		}
		if flags, ok := f.Data.(datatype.Unsigned64); ok && uint64(flags)&gtpv2Supported != 0 {
			return nil
		}
	}
	return invalidAnswer
}
func checkAnswer(ans *diam.Message, code uint32, id string) error {
	if ans == nil || ans.Header.ApplicationID != application || ans.Header.CommandCode != code || ans.Header.CommandFlags&diam.RequestFlag != 0 || textAVP(ans, avp.SessionID) != id {
		return invalidAnswer
	}
	return nil
}

// terminate sends an STR for the exact session. An AAA server that already
// released it can return UNKNOWN_SESSION_ID when the previous STA was lost.
func terminate(ctx context.Context, a *gx.Association, id, nai string, cause gateway.AccessTerminationCause) error {
	m := baseRequest(a, diam.SessionTermination, id, nai)
	m.NewAVP(avp.TerminationCause, avp.Mbit, 0, datatype.Enumerated(cause))
	ans, err := a.Exchange(ctx, m)
	if err != nil {
		return err
	}
	if err = checkAnswer(ans, diam.SessionTermination, id); err != nil {
		return err
	}
	result := number(ans, avp.ResultCode)
	if result != diam.Success && result != diam.UnknownSessionID {
		return invalidAnswer
	}
	return nil
}

// permanentNAI is the IMSI-based NAI of TS 23.003 clause 19.3 with the EPC
// realm nai.epc.mnc<MNC>.mcc<MCC>.3gppnetwork.org (clause 19.3.2), without
// the EAP method digit, which only the ePDG or TWAN knows. A private
// non-roaming deployment supplies its 5 or 6 digit home PLMN explicitly;
// the 2/3 digit MNC cannot be inferred from the IMSI alone.
func permanentNAI(imsi, plmn string) (string, error) {
	if len(imsi) > 15 || len(imsi) <= len(plmn) || len(plmn) != 5 && len(plmn) != 6 || !strings.HasPrefix(imsi, plmn) {
		return "", gateway.ErrAccessDenied
	}
	for _, v := range imsi {
		if v < '0' || v > '9' {
			return "", gateway.ErrAccessDenied
		}
	}
	mnc := plmn[3:]
	if len(mnc) == 2 {
		mnc = "0" + mnc
	}
	return imsi + "@nai.epc.mnc" + mnc + ".mcc" + plmn[:3] + ".3gppnetwork.org", nil
}
