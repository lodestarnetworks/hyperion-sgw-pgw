package s6b

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/sm"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
)

type ownerStub struct {
	active  atomic.Bool
	aborted chan string
}

func (o *ownerStub) KnownAAASession(_ string) bool { return o.active.Load() }
func (o *ownerStub) ReleaseAAASession(_ context.Context, id string) {
	select {
	case o.aborted <- id:
	default:
	}
}

func TestPrivateBindingRestoresAndHonorsOnlyItsAAA(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "wal.s6b")
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cfg := config.S6bPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "aaa.test", PeerRealm: "test", BindIP: "127.0.0.1", PeerAddress: l.Addr().String(), HomePLMN: "00101", BindingKeyFile: filepath.Join(dir, "key")}
	if err = os.WriteFile(cfg.BindingKeyFile, []byte(strings.Repeat("47", 32)), 0600); err != nil {
		t.Fatal(err)
	}
	ownerID := []byte("private-pgw-wal")
	const imsi = "001010000000001"
	nai, _ := permanentNAI(imsi, cfg.HomePLMN)
	type received struct {
		m    *diam.Message
		conn diam.Conn
	}
	frames := make(chan received, 16)
	ack := make(chan *diam.Message, 16)
	server := sm.New(&sm.Settings{OriginHost: "aaa.test", OriginRealm: "test", ProductName: "test AAA"})
	for _, cmd := range []uint32{diam.AA, diam.SessionTermination} {
		server.HandleIdx(diam.CommandIndex{AppID: application, Code: cmd, Request: true}, diam.HandlerFunc(func(c diam.Conn, m *diam.Message) {
			ans := m.Answer(diam.Success)
			ans.InsertAVP(diam.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(textAVP(m, avp.SessionID))))
			ans.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("aaa.test"))
			ans.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test"))
			if m.Header.CommandCode == diam.AA {
				ans.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
				ans.NewAVP(avp.AuthRequestType, avp.Mbit, 0, datatype.Enumerated(authorizeOnly))
				ans.NewAVP(avp.MIP6FeatureVector, avp.Mbit, 0, datatype.Unsigned64(gtpv2Supported))
			}
			ans.WriteTo(c)
			frames <- received{m, c}
		}))
	}
	for _, cmd := range []uint32{diam.AbortSession, diam.ReAuth} {
		server.HandleIdx(diam.CommandIndex{AppID: application, Code: cmd}, diam.HandlerFunc(func(_ diam.Conn, m *diam.Message) { ack <- m }))
	}
	go diam.Serve(l, server)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	owner := &ownerStub{aborted: make(chan string, 1)}
	start := func(active []session.Session) (*Peer, func()) {
		p, e := Open(cfg, path, 1<<20, 8, ownerID, active)
		if e != nil {
			t.Fatal(e)
		}
		child, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); p.Run(child, owner) }()
		until(t, ctx, p.Ready)
		return p, func() {
			stop()
			<-done
			if e := p.Close(); e != nil {
				t.Fatal(e)
			}
		}
	}
	req := gateway.AccessAuthorization{IMSI: imsi, APN: "ims", PGW: netip.MustParseAddr("192.0.2.9"), Access: session.AccessS2b}
	p, stop := start(nil)
	id, err := p.Authorize(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	var frame received
	select {
	case frame = <-frames:
	case <-ctx.Done():
		t.Fatal("AAR missing")
	}
	if frame.m.Header.CommandCode != diam.AA || textAVP(frame.m, avp.UserName) != nai || strings.Contains(id, imsi) {
		t.Fatal("bad initial registration")
	}
	owner.active.Store(true)
	stop()
	raw, err := os.ReadFile(path)
	if err != nil || bytes.Contains(raw, []byte(imsi)) || bytes.Contains(raw, []byte("nai.epc")) {
		t.Fatal("identity appeared in private binding journal")
	}
	if err := WithDrained(cfg, path, 1<<20, ownerID, func() error { return nil }); err == nil {
		t.Fatal("rollback allowed with an active binding")
	}
	active := []session.Session{{AAASessionID: id, APN: "ims", PGWControl: session.FTEID{IP: req.PGW}}}
	p, stop = start(active)
	defer stop()
	// A refresh of the restored WLAN binding also identifies the new stream.
	req.ExistingSession = id
	if got, e := p.Authorize(ctx, req); e != nil || got != id {
		t.Fatal("could not reauthorize restored binding", e)
	}
	select {
	case frame = <-frames:
	case <-ctx.Done():
		t.Fatal("no registration after restart")
	}
	conn := frame.conn
	send := func(code uint32, user string, want uint32) {
		r := diam.NewRequest(code, application, nil)
		r.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String(id))
		r.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerHost))
		r.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.PeerRealm))
		r.NewAVP(avp.DestinationHost, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginHost))
		r.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity(cfg.OriginRealm))
		r.NewAVP(avp.AuthApplicationID, avp.Mbit, 0, datatype.Unsigned32(application))
		r.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(user))
		if code == diam.ReAuth {
			r.NewAVP(avp.ReAuthRequestType, avp.Mbit, 0, datatype.Enumerated(0))
		}
		if _, e := r.WriteTo(conn); e != nil {
			t.Fatal(e)
		}
		select {
		case ans := <-ack:
			if ans.Header.CommandCode != code || number(ans, avp.ResultCode) != want || textAVP(ans, avp.SessionID) != id {
				t.Fatal("unexpected peer response")
			}
		case <-ctx.Done():
			t.Fatal("missing peer response")
		}
	}
	send(diam.AbortSession, "someone-else@example.test", diam.AuthorizationRejected)
	send(diam.ReAuth, nai, diam.Success)
	select {
	case frame = <-frames:
		if frame.m.Header.CommandCode != diam.AA || textAVP(frame.m, avp.UserName) != nai {
			t.Fatal("missing requested reauthorization")
		}
	case <-ctx.Done():
		t.Fatal("missing AAR after RAR")
	}
	send(diam.AbortSession, nai, diam.Success)
	select {
	case got := <-owner.aborted:
		if got != id {
			t.Fatal("aborted another session")
		}
	case <-ctx.Done():
		t.Fatal("no PDN release")
	}
	owner.active.Store(false)
	p.Terminate(id, gateway.AccessLogout)
	select {
	case frame = <-frames:
		if frame.m.Header.CommandCode != diam.SessionTermination || textAVP(frame.m, avp.UserName) != nai || number(frame.m, avp.TerminationCause) != 4 {
			t.Fatal("restored termination lost the NAI")
		}
	case <-ctx.Done():
		t.Fatal("no STR after release")
	}
	until(t, ctx, func() bool { return p.Bindings() == 0 })
}
func until(t *testing.T, ctx context.Context, predicate func() bool) {
	t.Helper()
	for !predicate() {
		select {
		case <-ctx.Done():
			t.Fatal("S6b condition timed out")
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestInterruptedS6bRegistrationBecomesDurableTermination(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.S6bPeer{OriginHost: "pgw.test", OriginRealm: "test", PeerHost: "aaa.test", PeerRealm: "test", HomePLMN: "00101"}
	key := bytes.Repeat([]byte{0x64}, 32)
	path := filepath.Join(dir, "s6b")
	id := []byte("test-owner")
	l, err := openLedger(cfg, path, 1<<20, id, key, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	b := binding{ID: "pgw.test;8;9", NAI: "001010000000001@nai.epc.mnc001.mcc001.3gppnetwork.org", APN: "ims", PGW: netip.MustParseAddr("192.0.2.9")}
	if err = l.write(b); err != nil {
		t.Fatal(err)
	}
	if err = l.journal.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := openLedger(cfg, path, 1<<20, id, bytes.Repeat([]byte{0x32}, 32), nil, false); err == nil {
		t.Fatal("wrong binding key accepted")
	}
	l, err = openLedger(cfg, path, 1<<20, id, key, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer l.journal.Close()
	if got := l.rows[b.ID]; got.Work != workClose || got.NAI != b.NAI || got.Cause != gateway.AccessLogout {
		t.Fatal("orphan was not scheduled for a restart-safe STR")
	}
}
