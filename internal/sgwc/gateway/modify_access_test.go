package gateway

import (
	"context"
	"errors"
	gt "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"net/netip"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestMABRPreflightSuspensionAndPeerEcho(t *testing.T) {
	ip := netip.MustParseAddr("127.0.0.18")
	g := &Gateway{config: Config{ModifyAccessBearers: true, AllowedMME: []netip.Addr{ip}}}
	peer := netip.AddrPortFrom(ip, gtpControlPort)
	echo := gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{{Type: gtpv2.IENodeFeatures, Value: []byte{gtpv2.NodeFeatureMABR | 0x80}}}}
	g.observeMMEFeatures(peer, echo)
	if _, ok := g.mabrPeers.Load(ip); !ok {
		t.Fatal("Echo Response did not negotiate the common feature")
	}
	other := echo.Clone()
	other.Header.MessageType = gtpv2.MessageCreateSessionRequest
	other.IEs = nil
	g.observeMMEFeatures(peer, other)
	g.observeMMEFeatures(netip.AddrPortFrom(ip, 30000), gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageEchoRequest}})
	if _, ok := g.mabrPeers.Load(ip); !ok {
		t.Fatal("non-Echo or diagnostic Echo changed MME serving capabilities")
	}
	echo.IEs = nil
	g.observeMMEFeatures(peer, echo)
	if _, ok := g.mabrPeers.Load(ip); ok {
		t.Fatal("missing features did not withdraw MABR")
	}
	g.relay.record(1, nil)
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
	req := gtpv2.Message{Header: gtpv2.Header{MessageType: gtpv2.MessageModifyAccessBearersRequest}, IEs: []gtpv2.IE{group}}
	items, err := parseModifyBearers(req)
	if err != nil {
		t.Fatal(err)
	}
	pdn := session.Session{ID: 1, State: session.StateActive, Bearers: map[uint8]session.Bearer{5: {EBI: 5, QCI: 9, State: session.BearerState("suspended")}}}
	if g.accessModifyCause(req, []session.Session{pdn}, items, false) != gtpv2.CauseModificationsNotLimitedToS1U {
		t.Fatal("suspended non-GBR bearer admitted")
	}
	b := pdn.Bearers[5]
	b.State = session.BearerIdle
	pdn.Bearers[5] = b
	if g.accessModifyCause(req, []session.Session{pdn}, items, false) != gtpv2.CauseRequestAccepted {
		t.Fatal("ordinary idle bearer classified as suspended")
	}
	if g.accessModifyCause(req, []session.Session{pdn}, items, true) != gtpv2.CauseModificationsNotLimitedToS1U {
		t.Fatal("inter-MME relocation was not fenced")
	}
}

func TestMABRPeerNegotiationFromSGWEcho(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ip := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{127, 222, 78, i}) }
	serving := func(e *gt.Endpoint) { t.Cleanup(func() { _ = e.Close() }); go func() { _ = e.Serve(ctx) }() }
	var advertise atomic.Bool
	advertise.Store(true)
	seen := make(chan bool, 8)
	peer := func(addr netip.Addr, onS11 bool) *gt.Endpoint {
		e, err := gt.Listen(netip.AddrPortFrom(addr, 2123), func(_ context.Context, _ netip.AddrPort, req gtpv2.Message) (*gtpv2.Message, error) {
			feature, ok := req.Find(gtpv2.IENodeFeatures, 0)
			seen <- ((ok && len(feature.Value) == 1 && feature.Value[0] == gtpv2.NodeFeatureMABR) == onS11)
			r := &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(4)}}
			if onS11 && advertise.Load() {
				r.IEs = append(r.IEs, gtpv2.IE{Type: gtpv2.IENodeFeatures, Value: []byte{gtpv2.NodeFeatureMABR}})
			}
			return r, nil
		}, gt.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		serving(e)
		return e
	}
	mme, pgw := peer(ip(1), true), peer(ip(2), false)
	g := recoveryGateway(t, mme.LocalAddr().Addr(), &recoveryUserPlane{})
	g.config.ModifyAccessBearers = true
	g.config.PGWControl = pgw.LocalAddr()
	createRecoverySession(t, g.store, mme.LocalAddr().Addr())
	open := func(addr netip.Addr) *gt.Endpoint {
		e, err := gt.Listen(netip.AddrPortFrom(addr, 2123), nil, gt.DefaultConfig())
		if err != nil {
			t.Fatal(err)
		}
		serving(e)
		return e
	}
	g.s11, g.s5 = open(ip(3)), open(ip(4))
	a, b := g.newPathProbers()
	a.Round(ctx)
	b.Round(ctx)
	if !<-seen || !<-seen {
		t.Fatal("SGW Echo did not scope MABR to S11")
	}
	if _, ok := g.mabrPeers.Load(ip(1)); !ok {
		t.Fatal("real MME Echo Response was not learned")
	}
	advertise.Store(false)
	a.Round(ctx)
	if _, ok := g.mabrPeers.Load(ip(1)); ok {
		t.Fatal("real MME withdrew support but MABR stayed active")
	}
}

type failSecondAccess struct {
	relocationUserPlane
	calls int
}

func (u *failSecondAccess) ActivateBearer(ctx context.Context, s *pfcpclient.Session, r pfcpclient.RuleIDs, tunnel pfcpclient.Tunnel) error {
	u.calls++
	if u.calls == 2 {
		return errors.New("simulated unavailable worker resource")
	}
	return u.relocationUserPlane.ActivateBearer(ctx, s, r, tunnel)
}

func TestMABRWorkerFailureRollsBackPriorBearer(t *testing.T) {
	mme := netip.MustParseAddr("127.222.78.41")
	g := recoveryGateway(t, mme, &recoveryUserPlane{})
	up := &failSecondAccess{}
	g.up = up
	g.config.ModifyAccessBearers = true
	g.mabrPeers.Store(mme, struct{}{})
	createRecoverySession(t, g.store, mme)
	one := g.store.Snapshot()[0]
	_, err := g.store.Update(one.ID, one.Revision, func(s *session.Session) error {
		s.State = session.StateIdle
		b := s.Bearers[6]
		b.State = session.BearerIdle
		b.ENBUser = session.FTEID{}
		s.Bearers[6] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	one = g.store.Snapshot()[0]
	two := one
	two.ID = 0
	two.Revision = 0
	two.APN = "internet"
	two.S5Control.TEID++
	two.PFCPControlSEID++
	two.PFCPUserSEID++
	b := one.Bearers[6]
	b.EBI = 5
	two.Bearers = map[uint8]session.Bearer{5: b}
	two, err = g.store.Create(two)
	if err != nil {
		t.Fatal(err)
	}
	g.relay.record(one.ID, nil)
	g.relay.record(two.ID, nil)
	before := g.store.Snapshot()
	r := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageModifyAccessBearersRequest, HasTEID: true, TEID: one.S11Control.TEID}}
	for _, id := range []uint8{5, 6} {
		e, _ := gtpv2.NewEBIIE(id, 0)
		f, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 1000 + uint32(id), IPv4: mme})
		c, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, e, f)
		r.IEs = append(r.IEs, c)
	}
	response := g.modifyAccessBearers(context.Background(), netip.AddrPortFrom(mme, 2123), r)
	cause, err := messageCause(*response)
	if err != nil || cause != gtpv2.CauseSystemFailure || response.Header.MessageType != gtpv2.MessageModifyAccessBearersResponse || up.calls != 2 || up.deactivations != 1 || !reflect.DeepEqual(before, g.store.Snapshot()) {
		t.Fatalf("wrong rollback or 212 cause %d, activation attempts %d, reversals %d", cause, up.calls, up.deactivations)
	}
}
