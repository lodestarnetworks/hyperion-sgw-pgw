package gateway

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A perfectly ordinary radio wait can outlive the PGW's retry timer. The
// pending command already owns this aggregate, so a separate update can be
// declined immediately without waiting for the first UE procedure to finish.
func TestSubscribedAMBRDeclinesOverlapWhileAwaitingRadio(t *testing.T) {
	x := newSubscribedTest(t)
	cmd, s5 := x.command(0x800498, 6)
	trigger := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base+1, s5.Header.SequenceNumber, 6, 600000, 5000000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), trigger)
	_ = subscribedRead(t, x.mme, x.g.S11Addr(), gtpv2.MessageUpdateBearerRequest)

	ordinary := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base+1, 53, 6, 700000, 6000000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), ordinary)
	declined := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	c, err := messageCause(declined)
	if err != nil || c != gtpv2.CauseRequestRejected || declined.Header.SequenceNumber != 53 || x.g.Counters().PendingSubscribedRates != 1 {
		t.Fatal("concurrent PGW rate change changed or overtook the pending grant")
	}
	// The Internet PDN shares this MME tunnel, but has its own policy owner.
	normalMME, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(x.mme.LocalAddr().(*net.UDPAddr).AddrPort().Addr(), gtpControlPort)))
	if err != nil {
		t.Fatal(err)
	}
	defer normalMME.Close()
	sibling := subscribedTestMsg(gtpv2.MessageUpdateBearerRequest, deleteTestS5Base, 54, 5, 300000, 700000)
	subscribedSend(t, x.pgw, x.g.S5Addr(), sibling)
	forward := subscribedRead(t, normalMME, x.g.S11Addr(), gtpv2.MessageUpdateBearerRequest)
	siblingAnswer := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, deleteTestS11TEID, gtpv2.CauseRequestAccepted, 5)
	siblingAnswer.Header.SequenceNumber = forward.Header.SequenceNumber
	subscribedSend(t, normalMME, x.g.S11Addr(), *siblingAnswer)
	siblingResult := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	c, err = messageCause(siblingResult)
	if err != nil || c != gtpv2.CauseRequestAccepted || siblingResult.Header.SequenceNumber != 54 || x.g.Counters().PendingSubscribedRates != 1 {
		t.Fatal("independent PDN failed while the original radio grant was outstanding")
	}

	accepted := bearerFailureResponse(gtpv2.MessageUpdateBearerResponse, deleteTestS11TEID, gtpv2.CauseRequestAccepted, 6)
	accepted.Header.SequenceNumber = cmd.Header.SequenceNumber
	subscribedSend(t, x.mme, x.g.S11Addr(), *accepted)
	completed := subscribedRead(t, x.pgw, x.g.S5Addr(), gtpv2.MessageUpdateBearerResponse)
	c, err = messageCause(completed)
	if err != nil || c != gtpv2.CauseRequestAccepted || completed.Header.SequenceNumber != s5.Header.SequenceNumber || x.g.Counters().PendingSubscribedRates != 0 {
		t.Fatal("original radio procedure did not complete exactly once")
	}
}

// Hold the existing startup journal mutex long enough to observe the order of
// reader admission. Once it is released the already queued ordinary Echo must
// be serviced. No active request belongs to the captured startup generation.
func TestSubscribedStartupCapturesLedgerBeforeSocketAdmission(t *testing.T) {
	x := newSubscribedTest(t)
	x.stop()
	g, err := New(x.cfg, x.store, &recoveryUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	g.g5.mu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			g.g5.mu.Unlock()
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("gateway did not stop")
		}
	})
	go func() { defer close(done); _ = g.Serve(ctx) }()
	req := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest, SequenceNumber: 914}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(3)}}
	subscribedSend(t, x.mme, g.S11Addr(), req)
	x.mme.SetReadDeadline(time.Now().Add(75 * time.Millisecond))
	var packet [4096]byte
	for {
		n, _, e := x.mme.ReadFromUDPAddrPort(packet[:])
		if timeout, ok := e.(net.Error); ok && timeout.Timeout() {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		m, e := gtpv2.ParseMessage(packet[:n])
		if e != nil || m.Header.MessageType != gtpv2.MessageEchoRequest {
			t.Fatal("socket admitted new traffic before the inherited generation was captured")
		}
	}
	g.g5.mu.Unlock()
	locked = false
	reply := subscribedRead(t, x.mme, g.S11Addr(), gtpv2.MessageEchoResponse)
	if reply.Header.SequenceNumber != req.Header.SequenceNumber {
		t.Fatal("queued request lost across admission")
	}
}
