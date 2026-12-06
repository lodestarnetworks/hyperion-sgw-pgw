package transport

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

const commandSequenceBit uint32 = 1 << 23

type commandReceiptKey struct{}
type commandReceipt struct {
	endpoint  *Endpoint
	key       requestKey
	header    gtpv2.Header
	published atomic.Bool
}

// commandTrigger names the triggered request that answers a command. A
// Bearer Resource Command can be answered by a Create, Update or Delete Bearer
// Request (TS 29.274 clause 7.2.5); it names itself and triggerMatches
// accepts any of the three.
func commandTrigger(command uint8) uint8 {
	switch command {
	case gtpv2.MessageDeleteBearerCommand:
		return gtpv2.MessageDeleteBearerRequest
	case gtpv2.MessageModifyBearerCommand:
		return gtpv2.MessageUpdateBearerRequest
	case gtpv2.MessageBearerResourceCommand:
		return gtpv2.MessageBearerResourceCommand
	default:
		return 0
	}
}

// triggerMatches reports whether a triggered request of type got answers a
// command whose commandTrigger is expected.
func triggerMatches(expected, got uint8) bool {
	if expected == gtpv2.MessageBearerResourceCommand {
		return got == gtpv2.MessageCreateBearerRequest || got == gtpv2.MessageUpdateBearerRequest || got == gtpv2.MessageDeleteBearerRequest
	}
	return expected == got
}

func isCommandFailureFor(trigger, reply uint8) bool {
	return trigger == gtpv2.MessageDeleteBearerRequest && reply == gtpv2.MessageDeleteBearerFailureIndication ||
		trigger == gtpv2.MessageUpdateBearerRequest && reply == gtpv2.MessageModifyBearerFailureIndication ||
		trigger == gtpv2.MessageBearerResourceCommand && reply == gtpv2.MessageBearerResourceFailureIndication
}

// DoTriggeredDeleteBearer sends the triggered request on the command's UDP tuple
// and sequence (TS 29.274 clauses 4.2.1.2 and 7.6). The handler context also
// binds the exact encoded request to replay of the incoming command. A journaled
// recovery may supply a fresh context and the original endpoint and sequence.
func (e *Endpoint) DoTriggeredDeleteBearer(ctx context.Context, peer netip.AddrPort, sequence uint32, request gtpv2.Message) (gtpv2.Message, error) {
	return e.sendCommandTrigger(ctx, peer, sequence, request, gtpv2.MessageDeleteBearerRequest)
}

// DoTriggeredCreateBearer emits the 95 answering a Bearer Resource Command
// (TS 29.274 clauses 7.2.5 and 7.6).
func (e *Endpoint) DoTriggeredCreateBearer(ctx context.Context, peer netip.AddrPort, sequence uint32, request gtpv2.Message) (gtpv2.Message, error) {
	return e.sendCommandTrigger(ctx, peer, sequence, request, gtpv2.MessageCreateBearerRequest)
}

// DoTriggeredUpdateBearer emits the 97 answering a specific 64 (TS 29.274 7.6).
func (e *Endpoint) DoTriggeredUpdateBearer(ctx context.Context, peer netip.AddrPort, sequence uint32, request gtpv2.Message) (gtpv2.Message, error) {
	return e.sendCommandTrigger(ctx, peer, sequence, request, gtpv2.MessageUpdateBearerRequest)
}

func (e *Endpoint) sendCommandTrigger(ctx context.Context, peer netip.AddrPort, sequence uint32, request gtpv2.Message, expected uint8) (gtpv2.Message, error) {
	if request.Header.MessageType != expected || sequence < commandSequenceBit || sequence > 0xffffff {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	if r, _ := ctx.Value(commandReceiptKey{}).(*commandReceipt); r != nil && len(e.config.PriorityDSCP) != 0 && request.Header.HasTEID && !request.Header.HasPriority && r.header.HasPriority {
		request.Header.HasPriority = true
		request.Header.MessagePriority = r.header.MessagePriority
	}
	return e.do(ctx, peer, request, true, sequence)
}

func (e *Endpoint) publishCommandTrigger(ctx context.Context, key transactionKey, wire []byte) error {
	receipt, _ := ctx.Value(commandReceiptKey{}).(*commandReceipt)
	if receipt == nil {
		return nil
	}
	if receipt.endpoint != e || receipt.key.transactionKey != key || len(wire) < 2 || !triggerMatches(commandTrigger(receipt.header.MessageType), wire[1]) {
		return ErrTransactionCollision
	}
	e.putCached(receipt.key, wire)
	receipt.published.Store(true)
	return nil
}

// ExchangeDeleteBearerCommand issues a command with a fresh high sequence and
// returns the peer's Failure Indication or triggered Delete Bearer Request.
// The caller must subsequently answer a received request with ReplyDeleteTrigger.
// Enable MatchDeleteCommands on an endpoint implementing this exchange so
// unsolicited or delayed high-sequence requests cannot initiate another release.
func (e *Endpoint) ExchangeDeleteBearerCommand(ctx context.Context, peer netip.AddrPort, command gtpv2.Message) (gtpv2.Message, error) {
	if !e.config.MatchDeleteCommands || command.Header.MessageType != gtpv2.MessageDeleteBearerCommand {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	return e.do(ctx, peer, command, true, 0)
}

// ExchangeBearerResourceCommand issues a Bearer Resource Command and returns
// the peer's Bearer Resource Failure Indication or its triggered Create,
// Update or Delete Bearer Request (TS 29.274 clauses 7.2.5 and 7.2.6). The
// caller answers a triggered request with the matching Reply*Trigger.
func (e *Endpoint) ExchangeBearerResourceCommand(ctx context.Context, peer netip.AddrPort, command gtpv2.Message) (gtpv2.Message, error) {
	if !e.config.MatchResourceCommands || command.Header.MessageType != gtpv2.MessageBearerResourceCommand {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	return e.do(ctx, peer, command, true, 0)
}

// ExchangeModifyBearerCommand returns the type-65 refusal or triggered
// type-97 request. ReplyUpdateTrigger completes an accepted trigger.
func (e *Endpoint) ExchangeModifyBearerCommand(ctx context.Context, peer netip.AddrPort, command gtpv2.Message) (gtpv2.Message, error) {
	if !e.config.MatchModifyCommands || command.Header.MessageType != gtpv2.MessageModifyBearerCommand {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	return e.do(ctx, peer, command, true, 0)
}

// ExchangeModifyBearerCommandAt uses a high sequence held by ReserveModifySequence.
func (e *Endpoint) ExchangeModifyBearerCommandAt(ctx context.Context, peer netip.AddrPort, command gtpv2.Message, seq uint32) (gtpv2.Message, error) {
	if !e.config.MatchModifyCommands || command.Header.MessageType != gtpv2.MessageModifyBearerCommand || seq < commandSequenceBit || seq > 0xffffff {
		return gtpv2.Message{}, ErrUnsupportedRequest
	}
	return e.do(ctx, peer, command, true, seq)
}

// ReplyDeleteTrigger caches the final response before sending it so that a
// retransmitted 99 is answered even after the local command waiter has exited.
func (e *Endpoint) ReplyDeleteTrigger(peer netip.AddrPort, request, response gtpv2.Message) error {
	return e.replyCommandTrigger(peer, request, response, gtpv2.MessageDeleteBearerRequest)
}

func (e *Endpoint) ReplyUpdateTrigger(peer netip.AddrPort, request, response gtpv2.Message) error {
	return e.replyCommandTrigger(peer, request, response, gtpv2.MessageUpdateBearerRequest)
}

func (e *Endpoint) ReplyCreateTrigger(peer netip.AddrPort, request, response gtpv2.Message) error {
	return e.replyCommandTrigger(peer, request, response, gtpv2.MessageCreateBearerRequest)
}

func (e *Endpoint) replyCommandTrigger(peer netip.AddrPort, request, response gtpv2.Message, expected uint8) error {
	if request.Header.MessageType != expected || request.Header.SequenceNumber&commandSequenceBit == 0 || response.Header.MessageType != expected+1 {
		return errors.New("gtpv2 transport: invalid triggered bearer response")
	}
	peer = canonical(peer)
	response.Header.SequenceNumber = request.Header.SequenceNumber
	response.Header.Piggybacked = false
	if len(e.config.PriorityDSCP) != 0 && response.Header.HasTEID && request.Header.HasPriority && !response.Header.HasPriority {
		response.Header.HasPriority = true
		response.Header.MessagePriority = request.Header.MessagePriority
	}
	wire, err := e.marshalForPeer(peer, response)
	if err != nil {
		return err
	}
	key := requestKey{transactionKey: transactionKey{peer: peer, sequence: request.Header.SequenceNumber}, typ: request.Header.MessageType}
	if e.config.RequestGeneration != nil {
		key.generation = e.config.RequestGeneration(peer, request)
	}
	e.putCached(key, wire)
	if _, err = e.writeWire(wire, peer); err == nil {
		e.sent.Add(1)
	}
	return err
}

// SendModifyOutcome transmits a durable, already-correlated response without
// populating the volatile request cache. After a restart the original request
// may no longer be in memory. Its digest is checked in the command journal.
func (e *Endpoint) SendModifyOutcome(peer netip.AddrPort, response gtpv2.Message) error {
	switch response.Header.MessageType {
	case gtpv2.MessageModifyBearerFailureIndication, gtpv2.MessageUpdateBearerResponse:
	default:
		return ErrUnsupportedRequest
	}
	if !peer.IsValid() || peer.Port() == 0 || !response.Header.HasTEID || response.Header.SequenceNumber < commandSequenceBit || response.Header.SequenceNumber > 0xffffff {
		return ErrUnsupportedRequest
	}
	peer = canonical(peer)
	wire, err := e.marshalForPeer(peer, response)
	if err != nil {
		return err
	}
	if _, err = e.writeWire(wire, peer); err == nil {
		e.sent.Add(1)
	}
	return err
}

// An active 100 waiter holds the bearer-procedure and MME-ownership fences.
// Once the waiter completes, an old 66 must pass the durable duplicate fence
// rather than receive a 99 which could refer to a subsequently reused EBI.
func (e *Endpoint) canReplayCommand(key requestKey, wire []byte) bool {
	gated := key.typ == gtpv2.MessageDeleteBearerCommand && e.config.ActiveDeleteTriggerReplayOnly ||
		key.typ == gtpv2.MessageModifyBearerCommand && e.config.ActiveModifyTriggerReplayOnly
	trigger := commandTrigger(key.typ)
	if !gated || len(wire) < 2 || wire[1] != trigger {
		return true
	}
	e.pendingMu.Lock()
	defer e.pendingMu.Unlock()
	p, ok := e.pending[key.transactionKey]
	return ok && p.expectedType == trigger+1
}
