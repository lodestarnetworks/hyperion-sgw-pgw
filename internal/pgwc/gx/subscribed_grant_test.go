package gx

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

func TestInitialGrantCanRetainSubscribedQoS(t *testing.T) {
	const id = "test-pgw;01234567890123456789012345678901"
	requested := gateway.PolicyRequest{APN: "ims", QoS: gateway.PolicyQoS{QCI: 5, ARP: 8, PreemptionVulnerable: true}, APNAMBRUplinkBPS: 4000000, APNAMBRDownlinkBPS: 8000000}
	allowed := config.GxPeer{RetainSubscribedQoS: true}
	defaultGrant := policyGroup(1049, qosValue(avp.QoSClassIdentifier, 5), policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 8)))
	ambrGrant := policyGroup(avp.QoSInformation, qosValue(1041, 2000000), qosValue(1040, 3000000))
	grant := func(r gateway.PolicyRequest, c config.GxPeer, fields ...*diam.AVP) (gateway.PolicyGrant, error) {
		reply := answerCredit(creditReceived{msg: creditRequest(c, id, r.APN, creditInitial, 0)}, c)
		for _, a := range fields {
			reply.AddAVP(a)
		}
		return grantFor(reply, id, r, c)
	}
	for _, tc := range []struct {
		name   string
		fields []*diam.AVP
		ul, dl uint64
	}{
		{"both absent", nil, 4000000, 8000000},
		{"default absent", []*diam.AVP{ambrGrant}, 2000000, 3000000},
		{"aggregate absent", []*diam.AVP{defaultGrant}, 4000000, 8000000},
		{"both supplied", []*diam.AVP{defaultGrant, ambrGrant}, 2000000, 3000000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := grant(requested, allowed, tc.fields...)
			if err != nil || got.SessionID != id || got.DefaultQoS != nil || got.UplinkBPS != tc.ul || got.DownlinkBPS != tc.dl {
				t.Fatalf("unexpected grant %+v, %v", got, err)
			}
			if len(tc.fields) < 2 {
				if _, err := grant(requested, config.GxPeer{}, tc.fields...); err == nil {
					t.Fatal("strict local profile accepted an absent grant")
				}
			}
		})
	}
	for name, fields := range map[string][]*diam.AVP{
		"empty default":                 {policyGroup(1049), ambrGrant},
		"one bandwidth direction":       {policyGroup(avp.QoSInformation, qosValue(1040, 3000000))},
		"empty aggregate":               {policyGroup(avp.QoSInformation)},
		"duplicate default":             {defaultGrant, defaultGrant},
		"duplicate aggregate":           {ambrGrant, ambrGrant},
		"unconsumed conditional policy": {policyGroup(2840)},
		"unhandled dedicated rule":      {policyGroup(avp.ChargingRuleInstall)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := grant(requested, allowed, fields...); err == nil {
				t.Fatal("incomplete, ambiguous or unsupported policy accepted")
			}
		})
	}
	for _, rate := range []uint64{0, 1201, uint64(math.MaxUint32)*1000 + 1000} {
		r := requested
		r.APNAMBRUplinkBPS = rate
		if _, err := grant(r, allowed, defaultGrant); err == nil {
			t.Fatalf("accepted unusable retained rate %d", rate)
		}
	}
	r := requested
	r.QoS.QCI = 1
	if _, err := grant(r, allowed, ambrGrant); err == nil {
		t.Fatal("defaulted to GBR on a default bearer")
	}
	r = requested
	r.QoS.ARP = 0
	if _, err := grant(r, allowed, ambrGrant); err == nil {
		t.Fatal("defaulted to invalid ARP")
	}
	mapped := allowed
	mapped.PredefinedDefaultRules = map[string]config.PredefinedDefaultRule{"ims": {Name: "baseline", QCI: 5, ARP: 8}}
	if _, err := grant(requested, mapped); err == nil {
		t.Fatal("omission bypassed the predefined rule profile")
	}
}

func TestRetainingSubscribedQoSStillRequiresPCRFAuthorization(t *testing.T) {
	const id = "test-pgw;01234567890123456789012345678901"
	req := gateway.PolicyRequest{APN: "internet", QoS: gateway.PolicyQoS{QCI: 9, ARP: 8}, APNAMBRUplinkBPS: 1000000, APNAMBRDownlinkBPS: 2000000}
	cfg := config.GxPeer{RetainSubscribedQoS: true}
	request := creditRequest(cfg, id, req.APN, creditInitial, 0)
	denied := answerCredit(creditReceived{msg: request}, cfg)
	for i, a := range denied.AVP {
		if a.Code == avp.ResultCode && a.VendorID == 0 {
			denied.AVP[i] = diam.NewAVP(avp.ResultCode, avp.Mbit, 0, datatype.Unsigned32(5003))
		}
	}
	if _, err := grantFor(denied, id, req, cfg); !errors.Is(err, gateway.ErrPolicyDenied) {
		t.Fatalf("authorization-denied answer returned %v", err)
	}
	granted := answerCredit(creditReceived{msg: request}, cfg)
	if _, err := grantFor(granted, id+"other", req, cfg); err == nil {
		t.Fatal("uncorrelated answer authorized a PDN")
	}
}

func TestRetainedQoSOptionPreservesStateIdentity(t *testing.T) {
	c := config.PGWC{Gx: &config.GxPeer{OriginHost: "test", PeerHost: "pcrf"}}
	before, err := config.PGWCStateIdentity(c)
	if err != nil {
		t.Fatal(err)
	}
	c.Gx.RetainSubscribedQoS = true
	after, err := config.PGWCStateIdentity(c)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("admission preference changed recorded state identity: %v", err)
	}
}
