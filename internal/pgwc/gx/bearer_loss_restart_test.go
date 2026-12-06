package gx

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

func TestLossReportRestartOriginalTransaction(t *testing.T) {
	t.Run("synchronous", func(t *testing.T) { testLossRestart(t, false) })
	t.Run("asynchronous", func(t *testing.T) { testLossRestart(t, true) })
}
func testLossRestart(t *testing.T, async bool) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	cfg := config.GxPeer{AsyncRuleReports: async, ReportBearerLoss: true, OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "pcrf.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: listener.Addr().String()}
	server := sm.New(&sm.Settings{OriginHost: "pcrf.test", OriginRealm: "test", ProductName: "controlled PCRF"})
	credits := make(chan creditReceived, 10)
	server.HandleIdx(diam.CommandIndex{AppID: application, Code: diam.CreditControl, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) { credits <- creditReceived{c, m} }))
	go diam.Serve(listener, server)
	const id = "pgw.test;01234567890123456789012345678999"
	path := filepath.Join(t.TempDir(), "gx")
	owner := []byte("dedicated-loss")
	r := gateway.BearerLoss{PDN: 17, EBI: 6, UserTEID: 76, Peer: netip.MustParseAddrPort("127.0.0.1:13875"), Sequence: 0x800234, Name: []byte("rx-established-rule")}
	live := session.Session{ID: r.PDN, APN: "ims", State: session.StateActive, GxSessionID: id, BearerCommand: &session.BearerCommand{Dynamic: true, Peer: r.Peer, Sequence: r.Sequence, EBI: r.EBI, UserTEID: r.UserTEID}, DedicatedBearers: map[uint8]session.Bearer{r.EBI: {EBI: r.EBI, PGWUser: session.FTEID{TEID: r.UserTEID}, PolicyID: ruleID(id, r.Name), GxRuleName: r.Name}}}
	lookup := func(s string) (session.Session, bool) { return live, s == id }
	next := uint32(1)
	if async {
		next++
	}
	start := func(restored bool) (*Peer, context.Context, func()) {
		var active []session.Session
		if restored {
			active = []session.Session{live}
		}
		p, err := Open(cfg, path, 1<<20, 16, owner, active)
		if err != nil {
			t.Fatal(err)
		}
		if !restored {
			b := binding{ID: id, APN: live.APN, Number: next - 1}
			if async {
				b.Receipts = []rarReceipt{{End: 170, Digest: bytes.Repeat([]byte{1}, 32), Expires: time.Now().Add(4 * time.Minute).Unix()}}
			}
			if err = p.write(b); err != nil {
				t.Fatal(err)
			}
		}
		p.lookup = lookup
		p.validate = func(context.Context, string, *diam.Message, *gateway.DedicatedQoSOwner) uint32 {
			return diam.AVPUnsupported
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- p.Run(ctx, func(context.Context, string, *diam.Message) uint32 { return diam.AVPUnsupported })
		}()
		deadline := time.Now().Add(3 * time.Second)
		for !p.Ready() && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if !p.Ready() {
			t.Fatal("PCRF did not connect")
		}
		return p, ctx, func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
			if err = p.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	p, ctx, stop := start(false)
	out := make(chan gateway.LossDecision, 1)
	firstPeer := p
	go func() { out <- firstPeer.ReportBearerLoss(ctx, id, r) }()
	first := receive(t, credits)
	if !creditAnswerMatches(first.msg, id, creditUpdate, next) || first.msg.Header.CommandFlags&diam.RetransmittedFlag != 0 {
		t.Fatal("first report was not original CCR-U number 1")
	}
	end := first.msg.Header.EndToEndID
	stop()
	if d := receive(t, out); d != gateway.LossPending {
		t.Fatal("lost answer became a decision")
	}
	disabled := cfg
	disabled.ReportBearerLoss = false
	if old, err := Open(disabled, path, 1<<20, 16, owner, []session.Session{live}); err == nil {
		old.Close()
		t.Fatal("disabled reader discarded a pending loss report")
	}
	if async {
		wrong := cfg
		wrong.AsyncRuleReports = false
		if old, err := Open(wrong, path, 1<<20, 16, owner, []session.Session{live}); err == nil {
			old.Close()
			t.Fatal("disabled async reader lost prior RAR receipts")
		}
	}
	p, ctx, stop = start(true)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	retry := receive(t, credits)
	if retry.msg.Header.EndToEndID != end || retry.msg.Header.CommandFlags&diam.RetransmittedFlag == 0 || !creditAnswerMatches(retry.msg, id, creditUpdate, next) {
		t.Fatal("recovered CCR-U lost its identifier, sequence or retransmission flag")
	}
	if _, err := answerCredit(retry, cfg).WriteTo(retry.conn); err != nil {
		t.Fatal(err)
	}
	if d := p.ReportBearerLoss(ctx, id, r); d != gateway.LossApproved {
		t.Fatal("accepted CCA did not resolve original loss")
	}
	successor := r
	successor.UserTEID++
	if d := p.ReportBearerLoss(ctx, id, successor); d != gateway.LossPending {
		t.Fatal("replacement inherited authorization for original bearer")
	}
	p.Release(id)
	term := receive(t, credits)
	if !creditAnswerMatches(term.msg, id, creditTerminate, next+1) {
		t.Fatal("CCR-T overlapped the replayed CCR-U")
	}
	if _, err := answerCredit(term, cfg).WriteTo(term.conn); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		p.mu.Lock()
		_, exists := p.bindings[id]
		p.mu.Unlock()
		if !exists {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("CCR-T did not retire loss state")
		}
		time.Sleep(time.Millisecond)
	}
	stop()
	stop = nil
	previous, err := Open(disabled, path, 1<<20, 16, owner, nil)
	if err != nil {
		t.Fatal(err)
	}
	previous.Close()
}
