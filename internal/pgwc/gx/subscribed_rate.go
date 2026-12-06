package gx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

const (
	qosChange             = 1
	subRequest            = "request"
	subApproved           = "approved"
	subDenied             = "denied"
	subReport             = "report_retained"
	subApplied            = "applied"
	subRestored           = "restored"
	subRefused            = "refused"
	maxSubscribedReceipts = 8
)

var errRatePending = errors.New("gx: subscribed rate decision pending")
var errRateMismatch = errors.New("gx: subscribed rate command or retained policy mismatch")
var _ gateway.SubscribedRateReservation = (*Peer)(nil)
var _ gateway.SubscribedRatePolicy = (*Peer)(nil)

type subscribedWork struct {
	Key                        []byte
	Requested, Before, Granted gateway.APNRate
	Stage                      string
	End                        uint32
	Expires                    int64 `json:",omitempty"`
}

// For established IP-CAN sessions TS 29.212 4.5.30 reserves the extended
// encoding for negotiated Extended-BW-NR. Existing bindings retain no such grant.
func boundedRate(r gateway.APNRate) bool {
	return validDirection(r.Uplink) && validDirection(r.Downlink) && r.Uplink <= math.MaxUint32 && r.Downlink <= math.MaxUint32
}
func (w subscribedWork) valid(terminal bool) bool {
	if len(w.Key) != sha256.Size || !boundedRate(w.Before) || !boundedRate(w.Requested) || (w.Expires > 0) != terminal || w.Expires < 0 {
		return false
	}
	switch w.Stage {
	case subDenied, subRequest:
		return !terminal && w.Granted == (gateway.APNRate{})
	case subRefused:
		return terminal && w.Granted == (gateway.APNRate{})
	case subApproved, subReport:
		if terminal {
			return false
		}
	case subApplied, subRestored:
		if !terminal {
			return false
		}
	default:
		return false
	}
	return boundedRate(w.Granted) && w.Granted.Uplink <= w.Requested.Uplink && w.Granted.Downlink <= w.Requested.Downlink
}

// The outer tag makes old readers refuse active decisions and receipts.
// Its payload also preserves all existing independently versioned RAR work.
type subscribedEnvelope struct {
	Base     json.RawMessage
	Active   *subscribedWork  `json:",omitempty"`
	Receipts []subscribedWork `json:",omitempty"`
}

func (b binding) hasSubscribed() bool { return b.Subscribed != nil || len(b.SubscribedReceipts) != 0 }

func (b binding) encodeSubscribed() ([]byte, error) {
	base, err := b.encodeBase()
	if err != nil {
		return nil, err
	}
	return json.Marshal(extendedBinding{Subscribed: &subscribedEnvelope{Base: base, Active: b.Subscribed, Receipts: b.SubscribedReceipts}})
}

func (e *subscribedEnvelope) decode() (binding, bool, error) {
	var inner extendedBinding
	if err := json.Unmarshal(e.Base, &inner); err != nil {
		return binding{}, true, err
	}
	if inner.Amendment != nil || inner.Subscribed != nil || inner.Terminal != nil || len(e.Receipts) > maxSubscribedReceipts || e.Active == nil && len(e.Receipts) == 0 {
		return binding{}, true, errRateMismatch
	}
	b, advanced, err := readBaseBinding(e.Base, inner)
	if err != nil || !advanced || b.Number == 0 {
		return binding{}, true, errRateMismatch
	}
	keys := make(map[string]bool, len(e.Receipts)+1)
	if w := e.Active; w != nil {
		if !w.valid(false) || b.Work != nil || b.Rate != nil || b.Loss != nil || b.Release != nil || len(e.Receipts) >= maxSubscribedReceipts {
			return binding{}, true, errRateMismatch
		}
		keys[string(w.Key)] = true
	}
	for _, r := range e.Receipts {
		if !r.valid(true) || keys[string(r.Key)] {
			return binding{}, true, errRateMismatch
		}
		keys[string(r.Key)] = true
	}
	b.Subscribed, b.SubscribedReceipts = e.Active, e.Receipts
	return b, true, nil
}

func subscribedKey(command string) ([]byte, error) {
	if len(command) == 0 || len(command) > 128 {
		return nil, errRateMismatch
	}
	for _, c := range command {
		if c < '!' || c > '~' {
			return nil, errRateMismatch
		}
	}
	h := sha256.Sum256([]byte(command))
	return h[:], nil
}

func (b binding) subscribedDecision(key []byte) *subscribedWork {
	if b.Subscribed != nil && slices.Equal(b.Subscribed.Key, key) {
		return b.Subscribed
	}
	for i := range b.SubscribedReceipts {
		if slices.Equal(b.SubscribedReceipts[i].Key, key) {
			return &b.SubscribedReceipts[i]
		}
	}
	return nil
}

// Reserve the serving PGW WAL under the same gate that admits RAR work.
// The serving command is then visible to RAR and bearer-loss admission even
// after restart and before its first CCR-U is journaled.
func (p *Peer) ReserveSubscribedAPNRate(id string, persist func() error) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	_, busy := p.jobs[id]
	if !p.cfg.UpdateAPNAMBR || !exists || p.closing[id] || busy || p.lookup == nil || !p.canStartSubscribed(&b) || len(p.jobs) >= 2*cap(p.rules) {
		return false, nil
	}
	now := time.Now().Unix()
	if len(b.SubscribedReceipts) >= maxSubscribedReceipts && !slices.ContainsFunc(b.SubscribedReceipts, func(r subscribedWork) bool { return r.Expires <= now }) {
		return false, nil
	}
	return true, persist()
}

func (p *Peer) canStartSubscribed(b *binding) bool {
	return b.Number < math.MaxUint32-2 && b.Subscribed == nil && b.Work == nil && b.Rate == nil && b.Release == nil && p.admitAfterLoss(b)
}

// The matched gateway exposes the PGW command fence on its journaled PDN.
// A build without the command receiver has no local command to reserve.
func (p *Peer) servingSubscribedPending(id string) bool {
	if !p.cfg.UpdateAPNAMBR || p.lookup == nil {
		return false
	}
	type servingCommand interface{ SubscribedRatePending() bool }
	if _, supported := any(session.Session{}).(servingCommand); !supported {
		return false
	}
	live, ok := p.lookup(id)
	if !ok {
		return false
	}
	return any(live).(servingCommand).SubscribedRatePending()
}

func (p *Peer) AuthorizeSubscribedAPNRate(ctx context.Context, id, command string, requested, before gateway.APNRate) (gateway.APNRate, error) {
	var empty gateway.APNRate
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	key, err := subscribedKey(command)
	if err != nil || !boundedRate(requested) || !boundedRate(before) {
		return empty, errRateMismatch
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	if !p.cfg.UpdateAPNAMBR || !exists || p.closing[id] || p.lookup == nil {
		return empty, errRatePending
	}
	w := b.subscribedDecision(key)
	retry := w != nil
	if retry {
		if w.Requested != requested || w.Before != before {
			return empty, errRateMismatch
		}
		switch w.Stage {
		case subApplied, subApproved:
			return w.Granted, nil
		case subDenied, subRefused:
			return empty, gateway.ErrSubscribedRateDenied
		case subRequest:
		default:
			return empty, errRateMismatch
		}
	}
	if _, busy := p.jobs[id]; busy || len(p.jobs) >= 2*cap(p.rules) {
		return empty, errRatePending
	}
	live, ok := p.lookup(id)
	if !ok || live.APN != b.APN || live.GxSessionID != id || live.State != session.StateActive || gateway.SessionAPNRate(live) != before {
		return empty, errRateMismatch
	}
	if !retry {
		// Preserve room for a possible failure report and the final CCR-T.
		if !p.canStartSubscribed(&b) {
			return empty, errRatePending
		}
		now := time.Now().Unix()
		b.SubscribedReceipts = slices.DeleteFunc(slices.Clone(b.SubscribedReceipts), func(r subscribedWork) bool { return r.Expires <= now })
		if len(b.SubscribedReceipts) >= maxSubscribedReceipts {
			return empty, errRatePending
		}
		w = &subscribedWork{Key: key, Requested: requested, Before: before, Stage: subRequest, End: diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID}
		b.Number++
		b.Subscribed = w
		if err := p.write(b); err != nil {
			return empty, err
		}
	}
	reply, err := p.exchangeSubscribedLocked(ctx, b, qosChange, requested, retry)
	if err != nil {
		return empty, err
	}
	code, issuer, err := creditResult(reply)
	if err != nil {
		return empty, err
	}
	next := *w
	switch {
	case issuer == 0 && code == diam.AuthorizationRejected || issuer == int64(vendor) && code == 5143:
		next.Stage = subDenied
	case issuer == 0 && code == diam.Success:
		grant, ok := subscribedGrant(reply, live, requested, before)
		if !ok {
			return empty, errRatePending
		}
		next.Granted, next.Stage = grant, subApproved
	default:
		return empty, errRatePending
	}
	b.Subscribed = &next
	if err := p.write(b); err != nil {
		return empty, err
	}
	if next.Stage == subDenied {
		return empty, gateway.ErrSubscribedRateDenied
	}
	return next.Granted, nil
}

// TS 29.212 4.5.5.7-8, 5.3.7. A PCRF may authorize individual directions.
// An omitted direction keeps its previous ceiling, bounded by the new subscription.
func subscribedGrant(reply *diam.Message, live session.Session, requested, before gateway.APNRate) (gateway.APNRate, bool) {
	var update gateway.APNRate
	envelope := *reply
	envelope.AVP = nil
	var qos *diam.AVP
	for _, a := range reply.AVP {
		if a == nil || a.Data == nil {
			return update, false
		}
		if a.VendorID == vendor && a.Code == avp.QoSInformation {
			if qos != nil {
				return update, false
			}
			qos = a
		} else {
			envelope.AVP = append(envelope.AVP, a)
		}
	}
	rest, ok := withoutRepeatedGrant(&envelope, live, false)
	if !ok || !subscribedAck(rest) {
		return update, false
	}
	if qos != nil {
		rest.AddAVP(qos)
		var code uint32
		update, code = parseRate(rest, true)
		if code != diam.Success || update.Uplink > math.MaxUint32 || update.Downlink > math.MaxUint32 {
			return gateway.APNRate{}, false
		}
	}
	if update.Uplink == 0 {
		update.Uplink = before.Uplink
	}
	if update.Downlink == 0 {
		update.Downlink = before.Downlink
	}
	return gateway.APNRate{Uplink: min(requested.Uplink, update.Uplink), Downlink: min(requested.Downlink, update.Downlink)}, true
}

// This narrow executor can acknowledge only base transaction fields once
// verified, repeated default policy and the optional directional grant have
// been removed. A second policy action requires its own enforcement.
func subscribedAck(m *diam.Message) bool {
	for _, a := range m.AVP {
		if a == nil || a.Data == nil || a.VendorID != 0 {
			return false
		}
		switch a.Code {
		case avp.SessionID, avp.AuthApplicationID, avp.CCRequestType, avp.CCRequestNumber, avp.ResultCode, avp.OriginHost, avp.OriginRealm, avp.OriginStateID, avp.ProxyInfo, avp.RouteRecord:
		default:
			return false
		}
	}
	return true
}

func (p *Peer) CompleteSubscribedAPNRate(ctx context.Context, id, command string, retained gateway.APNRate, applied bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := subscribedKey(command)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, exists := p.bindings[id]
	if !p.cfg.UpdateAPNAMBR || !exists || p.closing[id] || p.lookup == nil {
		return errRatePending
	}
	w := b.subscribedDecision(key)
	if w == nil || (applied && retained != w.Granted) || (!applied && retained != w.Before) {
		return errRateMismatch
	}
	if w.Expires > 0 {
		if (w.Stage == subApplied) != applied {
			return errRateMismatch
		}
		return nil
	}
	if _, busy := p.jobs[id]; busy {
		return errRatePending
	}
	live, ok := p.lookup(id)
	if !ok || live.GxSessionID != id || live.APN != b.APN || live.State != session.StateActive || gateway.SessionAPNRate(live) != retained {
		return errRateMismatch
	}
	next := *w
	switch {
	case applied && w.Stage == subApproved:
		next.Stage = subApplied
	case !applied && w.Stage == subDenied:
		next.Stage = subRefused
	case !applied && (w.Stage == subApproved || w.Stage == subReport):
		if len(p.jobs) >= 2*cap(p.rules) {
			return errRatePending
		}
		retry := w.Stage == subReport
		if !retry {
			next.Stage, next.End = subReport, diam.NewRequest(diam.CreditControl, application, nil).Header.EndToEndID
			// Use a distinct work value for the published (immutable) snapshot.
			snapshot := next
			b.Subscribed = &snapshot
			b.Number++
			if err := p.write(b); err != nil {
				return err
			}
		}
		reply, err := p.exchangeSubscribedLocked(ctx, b, apnAMBRModificationFailure, retained, retry)
		if err != nil {
			return err
		}
		code, issuer, err := creditResult(reply)
		if err != nil || issuer != 0 || code != diam.Success {
			return errRatePending
		}
		ack, ok := withoutRepeatedGrant(reply, live, false)
		if !ok || !subscribedAck(ack) {
			return errRatePending
		}
		next.Stage = subRestored
	default:
		return errRateMismatch
	}
	next.Expires = time.Now().Add(4 * time.Minute).Unix()
	b.Subscribed = nil
	b.SubscribedReceipts = append(slices.Clone(b.SubscribedReceipts), next)
	return p.write(b)
}

// The journal reserves the request number, payload and end-to-end ID before
// send. Keep the per-session job exclusive while releasing the peer lock for I/O.
func (p *Peer) exchangeSubscribedLocked(ctx context.Context, b binding, event int, rate gateway.APNRate, retry bool) (*diam.Message, error) {
	m := creditRequest(p.cfg, b.ID, b.APN, creditUpdate, b.Number)
	m.Header.EndToEndID = b.Subscribed.End
	if retry {
		m.Header.CommandFlags |= diam.RetransmittedFlag
	}
	m.NewAVP(avp.EventTrigger, avp.Vbit|avp.Mbit, vendor, datatype.Enumerated(event))
	fields := appendRate(nil, 1041, 2849, rate.Uplink)
	fields = appendRate(fields, 1040, 2848, rate.Downlink)
	m.NewAVP(avp.QoSInformation, avp.Vbit|avp.Mbit, vendor, &diam.GroupedAVP{AVP: fields})
	p.jobs[b.ID] = true
	p.mu.Unlock()
	op, cancel := context.WithTimeout(ctx, 3*time.Second)
	answer, err := p.update(op, m)
	cancel()
	p.mu.Lock()
	delete(p.jobs, b.ID)
	if p.closing[b.ID] {
		p.signal()
		return nil, errRatePending
	}
	if err != nil {
		return nil, err
	}
	if answer.Header.CommandFlags&diam.ErrorFlag != 0 || uintValue(answer.AVP, avp.AuthApplicationID, 0) != int64(application) || !creditAnswerMatches(answer, b.ID, creditUpdate, b.Number) {
		return nil, errRatePending
	}
	return answer, nil
}
