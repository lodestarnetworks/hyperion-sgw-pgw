package gx

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// Keep the original operation and all preceding CC and duplicate state intact.
// The previous reader must refuse the exclusive outer envelope, even after
// compaction, until the conditional operation and its required report finish.
type ownedAmendment struct {
	Base  json.RawMessage
	Owner gateway.DedicatedQoSOwner
}

func qosOnly(def []*diam.AVP) bool {
	return len(def) == 2 && allPolicyFields(def, avp.ChargingRuleName, avp.QoSInformation)
}

func amendmentQoS(m *diam.Message) (gateway.DedicatedBearerQoS, bool) {
	def := children(children(m.AVP, avp.ChargingRuleInstall), avp.ChargingRuleDefinition)
	if !qosOnly(def) {
		return gateway.DedicatedBearerQoS{}, false
	}
	return mediaQoS(def)
}

func (b binding) encodeAmendment() ([]byte, error) {
	owner := *b.owner
	b.owner = nil
	base, err := b.encode()
	if err != nil {
		return nil, err
	}
	return json.Marshal(extendedBinding{Amendment: &ownedAmendment{Base: base, Owner: owner}})
}

func (e extendedBinding) readAmendment() (binding, bool, error) {
	bad := errors.New("gx: invalid conditional named QoS amendment")
	a := e.Amendment
	if e.Terminal != nil || e.Subscribed != nil || e.Loss != nil || e.AMBR != nil || e.Termination != nil || e.Policy != nil || e.Batch != nil || !a.Owner.Valid() {
		return binding{}, true, bad
	}
	var inner extendedBinding
	if json.Unmarshal(a.Base, &inner) != nil || inner.Amendment != nil || inner.Terminal != nil || (inner.Policy == nil && inner.Subscribed == nil) {
		return binding{}, true, bad
	}
	b, _, err := readBinding(a.Base)
	if err != nil || b.Work == nil || len(b.More) != 0 || b.Delete || b.Subscribed != nil {
		return binding{}, true, bad
	}
	m, err := b.Work.message(b.ID)
	if err != nil {
		return binding{}, true, bad
	}
	if _, valid := amendmentQoS(m); !valid {
		return binding{}, true, bad
	}
	b.owner = &a.Owner
	return b, true, nil
}

func (p *Peer) applyAmendment(ctx context.Context, b binding, m *diam.Message) uint32 {
	qos, ok := amendmentQoS(m)
	if !ok || p.amend == nil {
		return diam.UnableToComply
	}
	_, err := p.amend(ctx, b.ID, ruleID(b.ID, b.Work.Name), *b.owner, qos)
	if errors.Is(err, gateway.ErrAmendmentOwnerRecovering) {
		return diam.TooBusy
	}
	if err != nil {
		return diam.UnableToComply
	}
	return diam.Success
}

func (p *Peer) hasAmendments() bool {
	for _, b := range p.bindings {
		if b.owner != nil {
			return true
		}
	}
	return false
}
