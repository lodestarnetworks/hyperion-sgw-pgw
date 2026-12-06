package transport

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 29.274 4.2.1.2 and 7.6. A type-64 command has its own high
// sequence; the triggered request and response must both preserve it.
func TestSubscribedRateCommandSequencesAndRecovery(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MatchModifyCommands = true
	cfg.RetransmitTimeout = time.Second
	cfg.MaxRetransmits = 1
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
	ambr, _ := gtpv2.NewAMBRIE(0, 32000, 64000)
	command := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 64, TEID: 22}, IEs: []gtpv2.IE{ambr, group}}
	trigger := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 97, TEID: 11}, IEs: command.IEs}
	resultGroup, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(16, 0))
	answer := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 98, TEID: 22}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(16, 0), resultGroup}}
	var pgw *Endpoint
	var deny atomic.Bool
	back := make(chan gtpv2.Message, 1)
	var err error
	pgw, err = Listen(netip.MustParseAddrPort("127.0.0.1:0"), func(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		if deny.Load() {
			return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: 11, MessageType: 65}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(89, 0)}}, nil
		}
		ack, err := pgw.DoTriggeredUpdateBearer(ctx, peer, request.Header.SequenceNumber, trigger)
		if err == nil {
			back <- ack
		}
		return nil, err
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pgw.Close()
	go pgw.Serve(ctx)
	startSGW := func(address netip.AddrPort, config Config) *Endpoint {
		t.Helper()
		e, err := Listen(address, func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error) {
			t.Error("trigger dispatched as an independent update")
			return nil, nil
		}, config)
		if err != nil {
			t.Fatal(err)
		}
		go e.Serve(ctx)
		return e
	}
	sgw := startSGW(netip.MustParseAddrPort("127.0.0.1:0"), cfg)
	defer sgw.Close()
	s5 := sgw.LocalAddr()
	p := pgw.LocalAddr()
	seq, err := sgw.ReserveModifySequence(p, 0)
	if err != nil || seq&commandSequenceBit == 0 {
		t.Fatal("command reserve failed", err)
	}
	got, err := sgw.ExchangeModifyBearerCommandAt(ctx, p, command, seq)
	if err != nil || got.Header.SequenceNumber != seq || got.Header.MessageType != 97 {
		t.Fatal("lost command trigger", err)
	}
	if err = sgw.ReplyUpdateTrigger(p, got, answer); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-back:
		if got.Header.MessageType != 98 || got.Header.SequenceNumber != seq {
			t.Fatal("wrong triggered answer")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	sgw.ReleaseSequence(p, seq)
	deny.Store(true)
	refusal, err := sgw.ExchangeModifyBearerCommand(ctx, p, command)
	if err != nil || refusal.Header.MessageType != 65 || refusal.Header.SequenceNumber == seq || refusal.Header.SequenceNumber&commandSequenceBit == 0 {
		t.Fatal("wrong failure indication", err)
	}
	if err = sgw.Close(); err != nil {
		t.Fatal(err)
	}
	var replayed atomic.Uint32
	cfg.ReplayModifyTrigger = func(_ context.Context, peer netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
		if peer != p || req.Header.SequenceNumber != seq || req.Header.TEID != 11 {
			return nil, nil
		}
		replayed.Add(1)
		return &answer, nil
	}
	sgw = startSGW(s5, cfg)
	defer sgw.Close()
	if saved, err := sgw.ReserveModifySequence(p, seq); err != nil || saved != seq {
		t.Fatal("cannot reclaim retained sequence", err)
	}
	sgw.ReleaseSequence(p, seq)
	for i := 0; i < 2; i++ {
		ack, err := pgw.DoTriggeredUpdateBearer(ctx, s5, seq, trigger)
		if err != nil || ack.Header.MessageType != 98 || ack.Header.SequenceNumber != seq {
			t.Fatal("no recovered 98", err)
		}
	}
	if replayed.Load() != 1 {
		t.Fatal("duplicate trigger did not use recovered answer cache")
	}
}
