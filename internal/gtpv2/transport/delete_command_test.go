package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestDeleteCommandScopeAndOriginalResponse(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RetransmitTimeout = 60 * time.Millisecond
	cfg.MatchDeleteCommands = true
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	e, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), nil, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	go e.Serve(ctx)
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	dest := peer.LocalAddr().(*net.UDPAddr).AddrPort()
	msg := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 66, TEID: 20}}
	if _, err = e.DoPatient(ctx, dest, msg); !errors.Is(err, ErrUnsupportedRequest) {
		t.Fatal("ordinary patient call could open a command")
	}
	type outcome struct {
		m gtpv2.Message
		e error
	}
	done := make(chan outcome, 1)
	go func() { m, err := e.ExchangeDeleteBearerCommand(ctx, dest, msg); done <- outcome{m, err} }()
	read := func() gtpv2.Message {
		t.Helper()
		_ = peer.SetReadDeadline(time.Now().Add(time.Second))
		b := make([]byte, 1500)
		n, _, err := peer.ReadFromUDP(b)
		if err != nil {
			t.Fatal(err)
		}
		m, err := gtpv2.ParseMessage(b[:n])
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	command := read()
	seq := command.Header.SequenceNumber
	if seq < commandSequenceBit || command.Header.MessageType != 66 {
		t.Fatal("command did not select high range")
	}
	send := func(m gtpv2.Message) {
		t.Helper()
		b, err := m.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := peer.WriteToUDPAddrPort(b, e.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	ebi, _ := gtpv2.NewEBIIE(7, 1)
	trigger := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 99, TEID: 25, SequenceNumber: seq}, IEs: []gtpv2.IE{ebi}}
	send(trigger)
	got := <-done
	if got.e != nil || got.m.Header.SequenceNumber != seq || got.m.Header.MessageType != 99 {
		t.Fatalf("bad correlated trigger: %v", got)
	}
	response := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 100, TEID: 20}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(16, 0)}}
	if err := e.ReplyDeleteTrigger(dest, got.m, response); err != nil {
		t.Fatal(err)
	}
	first := read()
	send(trigger)
	again := read()
	if first.Header != again.Header || first.Header.SequenceNumber != seq || again.Header.MessageType != 100 || e.Counters().CacheHits == 0 {
		t.Fatal("trigger did not receive its cached 100")
	}
}
