package gx

import (
	"bytes"
	"crypto/sha256"
	"slices"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
)

// TS 29.212 sections 5.3.2, 5.3.3 and 5.6.4 allow repeated rule groups
// and repeated rule entries within a group. Bound the whole durable request.
const maxRulesPerRAR = 16

func rarEnvelopeField(a *diam.AVP) bool {
	if a.VendorID != 0 {
		return false
	}
	switch a.Code {
	case avp.SessionID, avp.AuthApplicationID, avp.ReAuthRequestType, avp.OriginHost, avp.OriginRealm, avp.DestinationHost, avp.DestinationRealm, avp.OriginStateID, avp.RouteRecord, avp.ProxyInfo:
		return true
	}
	return false
}

func splitRuleRequest(m *diam.Message) (*diam.Message, []ruleWork, uint32) {
	envelope := *m
	envelope.AVP = nil
	var rules []ruleWork
	names := make(map[string]bool)
	total := 0
	for _, group := range m.AVP {
		if group == nil || group.Data == nil {
			return nil, nil, diam.InvalidAVPValue
		}
		if group.VendorID != vendor || group.Code != avp.ChargingRuleInstall && group.Code != avp.ChargingRuleRemove {
			if !rarEnvelopeField(group) {
				return nil, nil, diam.AVPUnsupported
			}
			envelope.AVP = append(envelope.AVP, group)
			continue
		}
		g, ok := group.Data.(*diam.GroupedAVP)
		if !ok {
			return nil, nil, diam.InvalidAVPValue
		}
		first := len(rules)
		notify := false
		for _, entry := range g.AVP {
			if entry == nil || entry.VendorID != vendor || entry.Data == nil {
				return nil, nil, diam.InvalidAVPValue
			}
			if entry.Code == resourceAllocationNotification {
				if notify || group.Code != avp.ChargingRuleInstall || uintValue([]*diam.AVP{entry}, entry.Code, vendor) != 0 {
					return nil, nil, diam.InvalidAVPValue
				}
				notify = true
				continue
			}
			var name []byte
			switch {
			case entry.Code == avp.ChargingRuleName:
				name = entry.Data.Serialize()
			case group.Code == avp.ChargingRuleInstall && entry.Code == avp.ChargingRuleDefinition:
				def, ok := entry.Data.(*diam.GroupedAVP)
				if !ok {
					return nil, nil, diam.InvalidAVPValue
				}
				for _, field := range def.AVP {
					if field == nil {
						return nil, nil, diam.InvalidAVPValue
					}
				}
				name = singleValue(def.AVP, avp.ChargingRuleName, vendor)
			default:
				return nil, nil, diam.InvalidAVPValue
			}
			if len(name) == 0 || len(name) > 255 || names[string(name)] || len(rules) >= maxRulesPerRAR {
				return nil, nil, diam.InvalidAVPValue
			}
			operation := diam.NewAVP(group.Code, group.Flags, vendor, &diam.GroupedAVP{AVP: []*diam.AVP{entry}})
			if operation.Len() > maxRuleBytes-total {
				return nil, nil, diam.InvalidAVPValue
			}
			raw, err := operation.Serialize()
			if err != nil {
				return nil, nil, diam.InvalidAVPValue
			}
			total += len(raw)
			names[string(name)] = true
			rules = append(rules, ruleWork{Name: slices.Clone(name), Operation: raw})
		}
		if len(rules) == first {
			return nil, nil, diam.MissingAVP
		}
		for i := first; i < len(rules); i++ {
			rules[i].Notify = notify
		}
	}
	if len(rules) == 0 {
		return nil, nil, diam.MissingAVP
	}
	return &envelope, rules, diam.Success
}

func (b binding) ruleList() []ruleWork {
	if b.Work == nil {
		return nil
	}
	return append([]ruleWork{*b.Work}, b.More...)
}

func requestDigest(rules []ruleWork) []byte {
	if len(rules) == 1 {
		return ruleDigest(rules[0].Operation, rules[0].Notify)
	}
	h := sha256.New()
	h.Write([]byte("Gx RAR batch v1"))
	for _, r := range rules {
		h.Write(ruleDigest(r.Operation, r.Notify))
	}
	return h.Sum(nil)
}

func (b binding) duplicate(end uint32, digest []byte, now int64) uint32 {
	for _, r := range b.Receipts {
		if r.End == end && r.Expires > now {
			if bytes.Equal(r.Digest, digest) {
				return diam.Success
			}
			return diam.InvalidAVPValue
		}
	}
	if w := b.Rate; w != nil && w.RAR && w.End == end {
		if bytes.Equal(rateDigest(w.Update), digest) {
			return diam.Success
		}
		return diam.InvalidAVPValue
	}
	if b.Work != nil && b.Work.End == end {
		if bytes.Equal(requestDigest(b.ruleList()), digest) {
			return diam.Success
		}
		return diam.InvalidAVPValue
	}
	return 0
}
