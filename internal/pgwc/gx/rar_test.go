package gx

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type ruleControl struct {
	eligibility               map[string]bool
	current                   session.Session
	creates, updates, deletes int
	reject                    bool
	plan                      gateway.DedicatedBearerPlan
}

func (f *ruleControl) GxDedicatedRulesAllowed(apn string) bool {
	if f.eligibility != nil {
		return f.eligibility[apn]
	}
	return apn == "ims"
}

func (f *ruleControl) CreateDedicatedBearer(_ context.Context, id uint64, p gateway.DedicatedBearerPlan) (session.Bearer, error) {
	f.creates++
	if f.reject || id != f.current.ID || !session.ValidPolicyID(p.PolicyID) {
		return session.Bearer{}, errors.New("refused")
	}
	raw, err := gtpv2.MarshalBearerTFT(p.TFT)
	if err != nil {
		return session.Bearer{}, err
	}
	f.plan = p
	b := session.Bearer{EBI: 7, PolicyID: p.PolicyID, QCI: p.QCI, ARP: p.ARP, PreemptionCapable: p.PreemptionCapable, PreemptionVulnerable: p.PreemptionVulnerable, UplinkMBR: p.UplinkMBR, DownlinkMBR: p.DownlinkMBR, UplinkGBR: p.UplinkGBR, DownlinkGBR: p.DownlinkGBR, TFT: raw}
	f.current.DedicatedBearers[7] = b
	return b, nil
}
func (f *ruleControl) UpdateOwnedDedicatedBearer(_ context.Context, id uint64, ebi uint8, policy string, q gateway.DedicatedBearerQoS) (session.Bearer, error) {
	f.updates++
	b := f.current.DedicatedBearers[ebi]
	if f.reject || f.current.ID != id || b.PolicyID != policy {
		return session.Bearer{}, errors.New("refused")
	}
	b.QCI, b.ARP = q.QCI, q.ARP
	b.PreemptionCapable, b.PreemptionVulnerable = q.PreemptionCapable, q.PreemptionVulnerable
	b.UplinkMBR, b.DownlinkMBR = q.UplinkMBR, q.DownlinkMBR
	b.UplinkGBR, b.DownlinkGBR = q.UplinkGBR, q.DownlinkGBR
	f.current.DedicatedBearers[ebi] = b
	return b, nil
}
func (f *ruleControl) DeleteOwnedDedicatedBearer(_ context.Context, id uint64, ebi uint8, policy string) error {
	f.deletes++
	if f.reject || f.current.ID != id || f.current.DedicatedBearers[ebi].PolicyID != policy {
		return errors.New("refused")
	}
	delete(f.current.DedicatedBearers, ebi)
	return nil
}
func policyAVP(code uint32, value datatype.Type) *diam.AVP {
	return diam.NewAVP(code, avp.Vbit|avp.Mbit, vendor, value)
}
func policyGroup(code uint32, values ...*diam.AVP) *diam.AVP {
	return policyAVP(code, &diam.GroupedAVP{AVP: values})
}
func qosValue(code uint32, rate uint32) *diam.AVP { return policyAVP(code, datatype.Unsigned32(rate)) }
func mediaRAR(id, local, peer string, ul uint32, remove bool) *diam.Message {
	arp := policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 14), policyAVP(avp.PreemptionCapability, datatype.Enumerated(1)), policyAVP(avp.PreemptionVulnerability, datatype.Enumerated(0)))
	return mediaRARWithARP(id, local, peer, ul, remove, arp)
}

func mediaRARWithARP(id, local, peer string, ul uint32, remove bool, arp *diam.AVP) *diam.Message {
	m := diam.NewRequest(diam.ReAuth, application, nil)
	m.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
	name := policyAVP(avp.ChargingRuleName, datatype.OctetString("rx-bedcafe-1"))
	if remove {
		m.AddAVP(policyGroup(avp.ChargingRuleRemove, name))
		return m
	}
	flow := func(d uint32, fd string) *diam.AVP {
		return policyGroup(avp.FlowInformation, policyAVP(avp.FlowDescription, datatype.IPFilterRule(fd)), policyAVP(avp.FlowDirection, datatype.Enumerated(d)))
	}
	qos := policyGroup(avp.QoSInformation, policyAVP(avp.QoSClassIdentifier, datatype.Enumerated(1)), arp, qosValue(avp.MaxRequestedBandwidthDL, 128000), qosValue(avp.MaxRequestedBandwidthUL, ul), qosValue(avp.GuaranteedBitrateDL, 128000), qosValue(avp.GuaranteedBitrateUL, ul))
	m.AddAVP(policyGroup(avp.ChargingRuleInstall, policyGroup(avp.ChargingRuleDefinition, name, flow(1, "permit out 17 from "+peer+" 41001 to "+local+" 50004"), flow(2, "permit in 17 from "+local+" 50004 to "+peer+" 41001"), policyAVP(avp.FlowStatus, datatype.Enumerated(2)), qos, qosValue(avp.Precedence, 40))))
	return m
}
func ruleFixture() (*ruleControl, RuleHandler) {
	f := &ruleControl{current: session.Session{ID: 42, APN: "ims", EBI: 5, GxSessionID: "pgw.fixture;42", State: session.StateActive, UEIPv4: netip.MustParseAddr("10.46.0.2"), UEIPv6Prefix: netip.MustParsePrefix("fd42:1::/64"), DedicatedBearers: map[uint8]session.Bearer{8: {EBI: 8, PolicyID: "other-policy"}}}}
	return f, newRuleHandler(f, func(id string) (session.Session, bool) { return f.current, true })
}
func TestWireRARVoiceReplayAndAcknowledgement(t *testing.T) {
	for _, pair := range [][2]string{{"fd42:1::bb", "fd42:77::3"}, {"10.46.0.2", "10.1.66.3"}} {
		t.Run(pair[0], func(t *testing.T) {
			f, h := ruleFixture()
			id := f.current.GxSessionID
			run := func(m *diam.Message, want uint32) {
				t.Helper()
				b, err := m.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				wire, err := diam.ReadMessage(bytes.NewReader(b), dict.Default)
				if err != nil {
					t.Fatal(err)
				}
				if code := h(context.Background(), id, wire); code != want {
					t.Fatalf("result %d want %d", code, want)
				}
			}
			install := mediaRAR(id, pair[0], pair[1], 128000, false)
			f.reject = true
			run(install, diam.UnableToComply)
			f.reject = false
			run(install, diam.Success)
			// An equivalent rule can omit both optional ARP flags.
			arp := policyGroup(avp.AllocationRetentionPriority, qosValue(avp.PriorityLevel, 14))
			implicit := mediaRARWithARP(id, pair[0], pair[1], 128000, false, arp)
			run(implicit, diam.Success)
			filter, err := f.plan.TFT.Filters[1].IP()
			if err != nil || filter.LocalAddress != netip.MustParseAddr(pair[0]) || filter.RemoteAddress != netip.MustParseAddr(pair[1]) || filter.LocalPortLow != 50004 || filter.RemotePortLow != 41001 || filter.Direction != gtpv2.TFTDirectionUplink || f.plan.QCI != 1 || f.plan.ARP != 14 || f.plan.PreemptionCapable || !f.plan.PreemptionVulnerable {
				t.Fatalf("bad granted policy: %+v %+v %v", f.plan, filter, err)
			}
			run(mediaRAR(id, pair[0], pair[1], 64000, false), diam.Success)
			if f.creates != 2 || f.updates != 1 {
				t.Fatalf("unexpected operation counts %+v", f)
			}
			remove := mediaRAR(id, pair[0], pair[1], 128000, true)
			f.reject = true
			run(remove, diam.UnableToComply)
			if len(f.current.DedicatedBearers) != 2 {
				t.Fatal("rejected remove mutated state")
			}
			f.reject = false
			run(remove, diam.Success)
			run(remove, diam.Success)
			if f.deletes != 2 || f.current.DedicatedBearers[8].PolicyID != "other-policy" {
				t.Fatal("remove crossed ownership")
			}
		})
	}
}
func TestRARRejectsStaleUnsupportedAndForeignRulesBeforeChange(t *testing.T) {
	f, h := ruleFixture()
	sid := f.current.GxSessionID
	m := func() *diam.Message { return mediaRAR(sid, "fd42:1::a", "fd42:77::3", 128000, false) }
	check := func(id string, msg *diam.Message) {
		t.Helper()
		if res := h(context.Background(), id, msg); res == diam.Success {
			t.Fatal("unexpected RAA success")
		}
	}
	check("different session", m())
	check(sid, mediaRAR(sid, "fd42:2::a", "fd42:77::3", 128000, false))
	check(sid, mediaRAR(sid, "fd42:1::a", "any", 128000, false))
	check(sid, mediaRAR(sid, "fd42:1::a", "fd42:1::b", 128000, false))
	check(sid, mediaRAR(sid, "fd42:1::a", "fd42:77::3", 123456, false))
	unsupported := m()
	g := children(unsupported.AVP, avp.ChargingRuleInstall)
	g[0].Data.(*diam.GroupedAVP).AVP = append(g[0].Data.(*diam.GroupedAVP).AVP, qosValue(avp.RatingGroup, 42))
	check(sid, unsupported)
	duplicate := m()
	outer := singleAVP(duplicate.AVP, avp.ChargingRuleInstall, vendor).Data.(*diam.GroupedAVP)
	outer.AVP = append(outer.AVP, outer.AVP[0])
	check(sid, duplicate)
	f.current.APN = "internet"
	check(sid, m())
	f.current.APN = "ims"
	f.current.GxSessionID = "superseded"
	check(sid, m())
	if f.creates+f.updates+f.deletes != 0 {
		t.Fatal("unauthorized gateway operation")
	}
}

func TestProfileRARAdmissionAndOwnedCleanup(t *testing.T) {
	f, h := ruleFixture()
	id := f.current.GxSessionID
	f.current.APN = "dispatch"
	install := mediaRAR(id, "10.46.0.2", "10.1.66.3", 128000, false)
	remove := mediaRAR(id, "10.46.0.2", "10.1.66.3", 0, true)
	ctx := context.Background()
	if h(ctx, id, install) != diam.AuthorizationRejected {
		t.Fatal("new profile acquired an implicit policy grant")
	}
	f.eligibility = map[string]bool{"dispatch": true}
	if h(ctx, id, install) != diam.Success || f.creates != 1 {
		t.Fatal("eligible profile failed to install")
	}
	f.eligibility["dispatch"] = false
	if h(ctx, id, install) != diam.AuthorizationRejected || f.creates != 1 {
		t.Fatal("disabled profile admitted another operation")
	}
	if h(ctx, id, remove) != diam.Success || f.deletes != 1 || f.current.DedicatedBearers[8].PolicyID != "other-policy" {
		t.Fatal("disabled profile could not safely remove its owned rule")
	}
	if h(ctx, id, remove) != diam.AuthorizationRejected {
		t.Fatal("disabled profile admitted an unrelated removal")
	}
}

func TestMediaRARKeepsRequestedGBRClass(t *testing.T) {
	f, h := ruleFixture()
	id := f.current.GxSessionID
	for _, qci := range []uint32{2, 3, 4, 1, 9, 65, 0} {
		m := mediaRAR(id, "10.46.0.2", "10.1.66.3", 128000, false)
		def := children(children(m.AVP, avp.ChargingRuleInstall), avp.ChargingRuleDefinition)
		singleAVP(children(def, avp.QoSInformation), avp.QoSClassIdentifier, vendor).Data = datatype.Enumerated(qci)
		wire, err := m.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := diam.ReadMessage(bytes.NewReader(wire), dict.Default)
		if err != nil {
			t.Fatal(err)
		}
		result := h(context.Background(), id, decoded)
		if qci >= 1 && qci <= 4 {
			bearer := f.current.DedicatedBearers[7]
			if result != diam.Success || uint32(bearer.QCI) != qci || bearer.UplinkGBR != 128000 || bearer.ARP != 14 {
				t.Fatal(qci, result, bearer)
			}
		} else if result != diam.InvalidAVPValue || f.current.DedicatedBearers[7].QCI != 1 {
			t.Fatal(qci, result)
		}
	}
}
