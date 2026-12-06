package gx

import (
	"bytes"
	"context"

	"encoding/binary"

	"errors"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/keyedlock"
	"hash/maphash"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

type bearerController interface {
	GxDedicatedRulesAllowed(string) bool
	CreateDedicatedBearer(context.Context, uint64, gateway.DedicatedBearerPlan) (session.Bearer, error)
	UpdateOwnedDedicatedBearer(context.Context, uint64, uint8, string, gateway.DedicatedBearerQoS) (session.Bearer, error)
	DeleteOwnedDedicatedBearer(context.Context, uint64, uint8, string) error
}

type ruleMode uint8

const (
	synchronousRule ruleMode = iota
	validateQueuedRule
	applyQueuedRule
)

func NewRuleHandler(control *gateway.Gateway, lookup func(string) (session.Session, bool)) RuleHandler {
	return newRuleHandler(control, lookup)
}

func newRuleHandler(control bearerController, lookup func(string) (session.Session, bool)) RuleHandler {
	return ruleHandler(control, lookup, synchronousRule)
}

func ruleHandler(control bearerController, lookup func(string) (session.Session, bool), mode ruleMode) RuleHandler {
	inspect := inspectRule(control, lookup, mode)
	return func(ctx context.Context, id string, m *diam.Message) uint32 { return inspect(ctx, id, m, nil) }
}

type ruleInspector func(context.Context, string, *diam.Message, *gateway.DedicatedQoSOwner) uint32

func inspectRule(control bearerController, lookup func(string) (session.Session, bool), mode ruleMode) ruleInspector {
	validate := mode == validateQueuedRule
	// One lock per Gx session: a Re-Auth that waits for paging and the UE must
	// not hold up Re-Auths for other subscribers, as a striped lock would.
	var sessions keyedlock.Set
	seed := maphash.MakeSeed()
	return func(ctx context.Context, id string, m *diam.Message, capture *gateway.DedicatedQoSOwner) uint32 {
		if m == nil || id == "" || string(singleValue(m.AVP, avp.SessionID, 0)) != id {
			return diam.UnknownSessionID
		}
		defer sessions.Lock(maphash.String(seed, id))()
		if ctx.Err() != nil {
			return diam.UnableToComply
		}
		current, ok := lookup(id)
		if !ok || current.ID == 0 || current.GxSessionID != id || current.State != session.StateActive {
			return diam.UnknownSessionID
		}
		eligible := control.GxDedicatedRulesAllowed(current.APN)
		if current.DefaultRule.Owner == "" && !eligible && singleAVP(m.AVP, avp.ChargingRuleRemove, vendor) == nil {
			return diam.AuthorizationRejected
		}
		var operation *diam.AVP
		for _, a := range m.AVP {
			if a == nil {
				return diam.InvalidAVPValue
			}
			if rarEnvelopeField(a) {
				continue
			}
			if a.VendorID != vendor || operation != nil || (a.Code != avp.ChargingRuleInstall && a.Code != avp.ChargingRuleRemove) {
				return diam.AVPUnsupported
			}
			operation = a
		}
		if operation == nil {
			return diam.MissingAVP
		}
		g, ok := operation.Data.(*diam.GroupedAVP)
		if !ok || len(g.AVP) != 1 || g.AVP[0] == nil || g.AVP[0].VendorID != vendor {
			// Multiple independent bearer procedures cannot commit atomically.
			return diam.InvalidAVPValue
		}
		// A predefined catch-all belongs to the default bearer. Only the
		// name negotiated at CCR-I may open or close its actual Sxb QER.
		if g.AVP[0].Code == avp.ChargingRuleName && current.DefaultRule.Owner != "" {
			name := singleValue(g.AVP, avp.ChargingRuleName, vendor)
			if len(name) == 0 || len(name) > 255 {
				return diam.InvalidAVPValue
			}
			if key := ruleID(id, name); key == current.DefaultRule.Owner {
				gates, ok := control.(interface {
					SetOwnedDefaultRule(context.Context, uint64, string, bool) error
				})
				if !ok {
					return diam.UnableToComply
				}
				if !validate {
					err := gates.SetOwnedDefaultRule(ctx, current.ID, key, operation.Code == avp.ChargingRuleInstall)
					if errors.Is(err, gateway.ErrDefaultGatePending) {
						return diam.TooBusy
					}
					if err != nil {
						return diam.UnableToComply
					}
				}
				return diam.Success
			}
		}
		var definition []*diam.AVP
		if operation.Code == avp.ChargingRuleInstall {
			definition = children(g.AVP, avp.ChargingRuleDefinition)
			if len(definition) == 0 || !allPolicyFields(definition, avp.ChargingRuleName, avp.FlowInformation, avp.FlowStatus, avp.QoSInformation, avp.Precedence) {
				return diam.InvalidAVPValue
			}
		} else {
			definition = g.AVP
		}
		name := singleValue(definition, avp.ChargingRuleName, vendor)
		if len(name) == 0 || len(name) > 255 {
			return diam.InvalidAVPValue
		}
		policyID := ruleID(id, name)
		if policyID == current.DefaultRule.Owner {
			return diam.InvalidAVPValue
		}
		var installed session.Bearer
		for _, b := range current.DedicatedBearers {
			if b.PolicyID == policyID {
				if installed.EBI != 0 || b.EBI < 5 || b.EBI > 15 || b.EBI == current.EBI {
					return diam.UnableToComply
				}
				installed = b
			}
		}
		// A profile disabled after provisioning must still release its own
		// rule. A different APN or policy owner cannot remove that bearer.
		if !eligible && (operation.Code != avp.ChargingRuleRemove || installed.EBI == 0) {
			return diam.AuthorizationRejected
		}
		if operation.Code == avp.ChargingRuleRemove {
			if current.DefaultRule.Owner != "" && installed.EBI == 0 {
				return diam.InvalidAVPValue
			}
			if installed.EBI != 0 && !validate {
				if err := control.DeleteOwnedDedicatedBearer(ctx, current.ID, installed.EBI, policyID); err != nil {
					slog.WarnContext(ctx, "Gx dedicated bearer operation failed", "operation", "delete", "error", err)
					return diam.UnableToComply
				}
			}
			// An absent named rule is already removed from this IP-CAN session.
			return diam.Success
		}
		qos, ok := mediaQoS(definition)
		allowSparse := mode == synchronousRule || validate && capture != nil
		tft, valid := mediaRuleTFT(definition, current, installed, allowSparse)
		if !ok || !valid {
			return diam.InvalidAVPValue
		}
		if installed.EBI == 0 {
			if validate {
				return diam.Success
			}
			plan := gateway.DedicatedBearerPlan{GxRuleName: name, PolicyID: policyID, QCI: qos.QCI, ARP: qos.ARP, PreemptionCapable: qos.PreemptionCapable, PreemptionVulnerable: qos.PreemptionVulnerable, UplinkMBR: qos.UplinkMBR, DownlinkMBR: qos.DownlinkMBR, UplinkGBR: qos.UplinkGBR, DownlinkGBR: qos.DownlinkGBR, TFT: tft}
			if _, err := control.CreateDedicatedBearer(ctx, current.ID, plan); err != nil {
				slog.WarnContext(ctx, "Gx dedicated bearer operation failed", "operation", "create", "error", err)
				return diam.UnableToComply
			}
		} else {
			raw, err := gtpv2.MarshalBearerTFT(tft)
			if err != nil || !bytes.Equal(raw, installed.TFT) {
				return diam.UnableToComply
			}
			if validate && capture != nil && qosOnly(definition) {
				*capture = gateway.DedicatedQoSOwner{Session: current.ID, Revision: current.Revision, EBI: installed.EBI, Tunnel: installed.PGWUser}
				if !capture.Valid() {
					return diam.UnableToComply
				}
			}
			previous := gateway.DedicatedBearerQoS{QCI: installed.QCI, ARP: installed.ARP, PreemptionCapable: installed.PreemptionCapable, PreemptionVulnerable: installed.PreemptionVulnerable, UplinkMBR: installed.UplinkMBR, DownlinkMBR: installed.DownlinkMBR, UplinkGBR: installed.UplinkGBR, DownlinkGBR: installed.DownlinkGBR}
			if previous != qos && !validate {
				if _, err := control.UpdateOwnedDedicatedBearer(ctx, current.ID, installed.EBI, policyID, qos); err != nil {
					slog.WarnContext(ctx, "Gx dedicated bearer operation failed", "operation", "update", "error", err)
					return diam.UnableToComply
				}
			}
		}
		return diam.Success
	}
}

func ruleID(id string, name []byte) string { return session.GxRuleID(id, name) }

func allPolicyFields(values []*diam.AVP, codes ...uint32) bool {
	for _, a := range values {
		if a == nil || a.VendorID != vendor || a.Data == nil || !slices.Contains(codes, a.Code) {
			return false
		}
	}
	return true
}

func mediaQoS(def []*diam.AVP) (gateway.DedicatedBearerQoS, bool) {
	var out gateway.DedicatedBearerQoS
	q := children(def, avp.QoSInformation)
	arp := children(q, avp.AllocationRetentionPriority)
	qos, valid := parsePolicyQoS(q)
	if !allPolicyFields(q, avp.QoSClassIdentifier, avp.AllocationRetentionPriority, avp.MaxRequestedBandwidthDL, avp.MaxRequestedBandwidthUL, avp.GuaranteedBitrateDL, avp.GuaranteedBitrateUL) ||
		!allPolicyFields(arp, avp.PriorityLevel, avp.PreemptionCapability, avp.PreemptionVulnerability) ||
		!valid || qos.QCI > 4 {
		return out, false
	}
	out.QCI, out.ARP = qos.QCI, qos.ARP
	out.PreemptionCapable, out.PreemptionVulnerable = qos.PreemptionCapable, qos.PreemptionVulnerable
	for _, v := range []struct {
		code   uint32
		target *uint64
	}{
		{avp.MaxRequestedBandwidthUL, &out.UplinkMBR}, {avp.MaxRequestedBandwidthDL, &out.DownlinkMBR},
		{avp.GuaranteedBitrateUL, &out.UplinkGBR}, {avp.GuaranteedBitrateDL, &out.DownlinkGBR},
	} {
		rate := uintValue(q, v.code, vendor)
		if rate < 1000 || rate%1000 != 0 {
			return out, false
		}
		*v.target = uint64(rate)
	}
	return out, out.UplinkGBR <= out.UplinkMBR && out.DownlinkGBR <= out.DownlinkMBR
}

// TS 29.212 §4.5.2.0 keeps absent attributes on an existing named PCC rule.
// A QoS-only amendment inherits the committed classifier, its precedence and
// enabled flow status. A queued amendment needs a captured owner generation.
func mediaRuleTFT(def []*diam.AVP, current session.Session, installed session.Bearer, allowSparse bool) (gtpv2.TrafficFlowTemplate, bool) {
	if allowSparse && installed.EBI != 0 && qosOnly(def) {
		tft, err := gtpv2.ParseBearerTFT(installed.TFT)
		return tft, err == nil && tft.Operation == gtpv2.TFTOperationCreate && len(tft.Filters) > 0
	}
	if uintValue(def, avp.FlowStatus, vendor) != 2 {
		return gtpv2.TrafficFlowTemplate{}, false
	}
	return voiceTFT(def, current)
}

func voiceTFT(def []*diam.AVP, current session.Session) (gtpv2.TrafficFlowTemplate, bool) {
	tft := gtpv2.TrafficFlowTemplate{Operation: gtpv2.TFTOperationCreate}
	base := uintValue(def, avp.Precedence, vendor)
	if base < 0 || base > 255 {
		return tft, false
	}
	var uplink, downlink bool
	for _, a := range def {
		if a.Code != avp.FlowInformation {
			continue
		}
		g, ok := a.Data.(*diam.GroupedAVP)
		index := len(tft.Filters)
		if !ok || !allPolicyFields(g.AVP, avp.FlowDirection, avp.FlowDescription) || index >= 15 || base+int64(index) > 255 {
			return tft, false
		}
		dir := uintValue(g.AVP, avp.FlowDirection, vendor)
		if dir != int64(gtpv2.TFTDirectionUplink) && dir != int64(gtpv2.TFTDirectionDownlink) {
			return tft, false
		}
		flow := string(singleValue(g.AVP, avp.FlowDescription, vendor))
		// The serving PCRF may leave "permit in" untouched or flip the
		// endpoint order into "permit out" while retaining Flow-Direction.
		if strings.HasPrefix(flow, "permit in ") {
			fields := strings.Split(flow, " ")
			if dir != int64(gtpv2.TFTDirectionUplink) || len(fields) != 9 || fields[3] != "from" || fields[6] != "to" {
				return tft, false
			}
			fields[1] = "out"
			fields[4], fields[5], fields[7], fields[8] = fields[7], fields[8], fields[4], fields[5]
			flow = strings.Join(fields, " ")
		}
		d, err := pfcp.ParseIPFlowDescription(flow)
		remote, local := d.SourcePrefix.Addr(), d.DestinationPrefix.Addr()
		hostPort := func(v pfcp.PortRange) bool { return v.Present && v.Low > 0 && v.High == v.Low }
		if err != nil || d.Protocol != 17 || !local.IsGlobalUnicast() || !remote.IsGlobalUnicast() || local == remote ||
			d.SourcePrefix.Bits() != remote.BitLen() || d.DestinationPrefix.Bits() != local.BitLen() || !hostPort(d.SourcePort) || !hostPort(d.DestinationPort) {
			return tft, false
		}
		owns := func(ip netip.Addr) bool {
			return ip == current.UEIPv4 || (current.UEIPv6Prefix.Bits() == 64 && current.UEIPv6Prefix.Contains(ip))
		}
		if !owns(local) || owns(remote) {
			return tft, false
		}
		filter := gtpv2.PacketFilter{ID: uint8(index + 1), Direction: gtpv2.TFTDirection(dir), Precedence: uint8(base + int64(index))}
		filter.Components = []gtpv2.PacketFilterComponent{
			hostComponent(remote, false), hostComponent(local, true),
			{Type: gtpv2.TFTComponentProtocol, Value: []byte{17}},
			{Type: gtpv2.TFTComponentSingleLocalPort, Value: binary.BigEndian.AppendUint16(nil, d.DestinationPort.Low)},
			{Type: gtpv2.TFTComponentSingleRemotePort, Value: binary.BigEndian.AppendUint16(nil, d.SourcePort.Low)},
		}
		tft.Filters = append(tft.Filters, filter)
		uplink = uplink || filter.Direction == gtpv2.TFTDirectionUplink
		downlink = downlink || filter.Direction == gtpv2.TFTDirectionDownlink
	}
	return tft, uplink && downlink
}

func hostComponent(addr netip.Addr, local bool) gtpv2.PacketFilterComponent {
	kind := gtpv2.TFTComponentIPv4RemoteAddress
	value := addr.AsSlice()
	if addr.Is4() {
		if local {
			kind = gtpv2.TFTComponentIPv4LocalAddress
		}
		value = append(value, 255, 255, 255, 255)
	} else {
		kind = gtpv2.TFTComponentIPv6RemotePrefix
		if local {
			kind = gtpv2.TFTComponentIPv6LocalPrefix
		}
		value = append(value, 128)
	}
	return gtpv2.PacketFilterComponent{Type: kind, Value: value}
}
