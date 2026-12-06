package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestDiagnosticEchoDoesNotChangeNodeRecovery(t *testing.T) {
	gateway := &Gateway{
		store:    session.NewStore(),
		recovery: make(map[peerKey]uint8),
	}
	echo := func(counter uint8) gtpv2.Message {
		return gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest},
			IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(counter)},
		}
	}
	peerIP := netip.MustParseAddr("10.200.0.10")

	// A diagnostic probe can legitimately use the MME's source address with an
	// ephemeral port. Such a probe does not own the node recovery counter.
	if err := gateway.observeRecovery(context.Background(), 0, netip.AddrPortFrom(peerIP, 49152), echo(8)); err != nil {
		t.Fatal(err)
	}
	if err := gateway.observeRecovery(context.Background(), 0, netip.AddrPortFrom(peerIP, 2123), echo(9)); err != nil {
		t.Fatal(err)
	}

	if got := gateway.Counters().PeerRestarts; got != 0 {
		t.Fatalf("peer restarts=%d, want 0 for different source ports", got)
	}
	if got := len(gateway.recovery); got != 1 {
		t.Fatalf("recovery identities=%d, want 1", got)
	}

	if err := gateway.observeRecovery(context.Background(), 0, netip.AddrPortFrom(peerIP, 2123), echo(10)); err != nil {
		t.Fatal(err)
	}
	if got := gateway.Counters().PeerRestarts; got != 1 {
		t.Fatalf("peer restarts=%d, want 1 for a changed counter on the same endpoint", got)
	}
}

type recoveryUserPlane struct {
	deleteErr error
	deletes   int
	// deleteErrFor fails Delete for one PFCP session, by CP-SEID.
	deleteErrFor map[uint64]error
	activations  int
	switches     int
}

func (*recoveryUserPlane) Establish(_ context.Context, plan pfcpclient.Establishment) (pfcpclient.Session, error) {
	return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: plan.CPSEID + 0x10000}, nil
}
func (*recoveryUserPlane) ActivateDownlink(context.Context, *pfcpclient.Session, pfcpclient.Tunnel) error {
	return nil
}
func (*recoveryUserPlane) DeactivateDownlink(context.Context, *pfcpclient.Session) error {
	return nil
}
func (*recoveryUserPlane) AddBearer(context.Context, *pfcpclient.Session, pfcpclient.BearerPlan) error {
	return nil
}
func (p *recoveryUserPlane) ActivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	p.activations++
	return nil
}
func (p *recoveryUserPlane) SwitchBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	p.switches++
	return nil
}
func (*recoveryUserPlane) DeactivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error {
	return nil
}
func (*recoveryUserPlane) UpdateBearerQoS(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, uint8, uint8, bool, bool, uint64, uint64, ...pfcpclient.Bitrate) error {
	return nil
}
func (*recoveryUserPlane) RemoveBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error {
	return nil
}
func (p *recoveryUserPlane) Delete(_ context.Context, current pfcpclient.Session) error {
	p.deletes++
	if err, ok := p.deleteErrFor[current.CPSEID]; ok {
		return err
	}
	return p.deleteErr
}

func TestRecoveryOnCreateSessionPurgesStaleStateBeforeDispatch(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.6.2:2123")
	userPlane := &recoveryUserPlane{}
	gateway := recoveryGateway(t, peer.Addr(), userPlane)
	var commits []string
	gateway.config.CommitPeerRecovery = func(key string, counter uint8) error {
		commits = append(commits, key+"="+fmt.Sprint(counter))
		return nil
	}
	request := func(counter uint8) gtpv2.Message {
		return gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageCreateSessionRequest},
			IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(counter)},
		}
	}
	if _, err := gateway.handleS11(context.Background(), peer, request(9)); err != nil {
		t.Fatal(err)
	}
	createRecoverySession(t, gateway.store, peer.Addr())
	if _, err := gateway.handleS11(context.Background(), netip.AddrPortFrom(peer.Addr(), 49152), request(10)); err != nil {
		t.Fatal(err)
	}
	if got := len(gateway.store.Snapshot()); got != 0 {
		t.Fatalf("stale sessions after MME restart = %d, want 0", got)
	}
	if userPlane.deletes != 1 || gateway.Counters().PeerRestarts != 1 {
		t.Fatalf("restart cleanup deletes=%d counters=%+v", userPlane.deletes, gateway.Counters())
	}
	if got, want := fmt.Sprint(commits), "[s11|10.77.6.2:2123=9 s11|10.77.6.2:2123=10]"; got != want {
		t.Fatalf("durable recovery commits = %s, want %s", got, want)
	}
}

func TestRecoveryPersistenceFailureWithholdsAndRetriesFirstContact(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.6.2:2123")
	gateway := recoveryGateway(t, peer.Addr(), &recoveryUserPlane{})
	persistErr := errors.New("synthetic durable recovery failure")
	gateway.config.CommitPeerRecovery = func(string, uint8) error { return persistErr }
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(30)},
	}
	response, err := gateway.handleS11(context.Background(), peer, request)
	if err != nil {
		t.Fatal(err)
	}
	if response != nil || len(gateway.recovery) != 0 || gateway.Counters().PeerRestartPurgeFailures != 1 {
		t.Fatalf("failed persistence response=%+v state=%+v counters=%+v", response, gateway.recovery, gateway.Counters())
	}
	gateway.config.CommitPeerRecovery = func(string, uint8) error { return nil }
	response, err = gateway.handleS11(context.Background(), peer, request)
	if err != nil || response == nil || len(gateway.recovery) != 1 {
		t.Fatalf("retried persistence response=%+v state=%+v err=%v", response, gateway.recovery, err)
	}
}

func TestPeerRecoveryKeyRoundTrip(t *testing.T) {
	for _, raw := range []string{"s11|10.77.6.2:2123", "s5|10.250.20.2:2123", "s11|[::1]:2123", "s11|[fd27:11::2]:2123", "s5|[fd27:5::2]:2123"} {
		key, err := parsePeerRecoveryKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := key.String(); got != raw {
			t.Fatalf("peer recovery key round trip = %q, want %q", got, raw)
		}
	}
	for _, raw := range []string{"", "s1|10.0.0.1:2123", "s11|10.0.0.1", "s11|[::]:2123", "s11|[::ffff:10.0.0.1]:2123", "s5|[ff02::1]:2123", "s11|[fe80::1%lo]:2123", "s11|[fd27:0::1]:2123"} {
		if _, err := parsePeerRecoveryKey(raw); err == nil {
			t.Fatalf("invalid peer recovery key %q accepted", raw)
		}
	}
}

func TestRecoveryPurgeFailureWithholdsRequestAndRetries(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.6.2:2123")
	purgeFailure := errors.New("synthetic PFCP delete failure")
	userPlane := &recoveryUserPlane{deleteErr: purgeFailure}
	gateway := recoveryGateway(t, peer.Addr(), userPlane)
	echo := func(counter uint8) gtpv2.Message {
		return gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoRequest},
			IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(counter)},
		}
	}
	if err := gateway.observeRecovery(context.Background(), 0, peer, echo(20)); err != nil {
		t.Fatal(err)
	}
	createRecoverySession(t, gateway.store, peer.Addr())
	response, err := gateway.handleS11(context.Background(), peer, echo(21))
	if err != nil {
		t.Fatal(err)
	}
	if response != nil || len(gateway.store.Snapshot()) != 1 {
		t.Fatalf("failed purge response=%+v sessions=%d", response, len(gateway.store.Snapshot()))
	}
	if got := gateway.Counters().PeerRestartPurgeFailures; got != 1 {
		t.Fatalf("purge failures = %d, want 1", got)
	}
	userPlane.deleteErr = nil
	response, err = gateway.handleS11(context.Background(), peer, echo(21))
	if err != nil {
		t.Fatal(err)
	}
	if response == nil || len(gateway.store.Snapshot()) != 0 {
		t.Fatalf("retried purge response=%+v sessions=%d", response, len(gateway.store.Snapshot()))
	}
}

func recoveryGateway(t *testing.T, mme netip.Addr, userPlane *recoveryUserPlane) *Gateway {
	t.Helper()
	return &Gateway{
		config: Config{AllowedMME: []netip.Addr{mme}, SGWUAccessIP: netip.MustParseAddr("10.77.6.248"), SGWUCoreIP: netip.MustParseAddr("10.250.50.4"), ProcedureTimeout: time.Second},
		store:  session.NewStore(), up: userPlane, ids: newIDAllocator(),
		recovery: make(map[peerKey]uint8), paging: newPagingTracker(),
	}
}

func createRecoverySession(t *testing.T, store *session.Store, mme netip.Addr) {
	t.Helper()
	_, err := store.Create(session.Session{
		SubscriberKey: "recovery-test-subscriber", APN: "ims", State: session.StateActive,
		MMEControl:      session.FTEID{TEID: 100, IP: mme},
		S11Control:      session.FTEID{TEID: 200, IP: netip.MustParseAddr("10.250.10.1")},
		S5Control:       session.FTEID{TEID: 300, IP: netip.MustParseAddr("10.250.20.1")},
		PGWControl:      session.FTEID{TEID: 400, IP: netip.MustParseAddr("10.250.20.2")},
		PFCPControlSEID: 500, PFCPUserSEID: 600,
		Bearers: map[uint8]session.Bearer{6: {
			EBI: 6, QCI: 5, Default: true, State: session.BearerActive,
			SGWUAccess: session.FTEID{TEID: 700, IP: netip.MustParseAddr("10.77.6.248")},
			SGWUCore:   session.FTEID{TEID: 800, IP: netip.MustParseAddr("10.250.50.4")},
			PGWUser:    session.FTEID{TEID: 900, IP: netip.MustParseAddr("10.250.50.2")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (*recoveryUserPlane) DropBufferedPackets(context.Context, pfcpclient.Session) error { return nil }

func TestDelayedPeerRecoveryCannotRetireANewPDN(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.6.2:2123")
	plane := &recoveryUserPlane{}
	g := recoveryGateway(t, peer.Addr(), plane)
	g.config.OrderedPeerRecovery = true
	ctx := context.Background()
	for _, side := range []uint8{0, 1} {
		for _, value := range []uint8{254, 255, 0} {
			req := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(value)}}
			if err := g.observeRecovery(ctx, side, peer, req); err != nil {
				t.Fatal(err)
			}
		}
	}
	createRecoverySession(t, g.store, peer.Addr())
	for _, side := range []uint8{0, 1} {
		for _, value := range []uint8{255, 254, 128, 0} {
			req := gtpv2.Message{Header: gtpv2.Header{Version: 2, MessageType: gtpv2.MessageEchoResponse}, IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(value)}}
			if err := g.observeRecovery(ctx, side, peer, req); err != nil {
				t.Fatal(err)
			}
		}
	}
	if g.store.Count() != 1 || plane.deletes != 0 || g.Counters().PeerRestarts != 4 {
		t.Fatal("delayed or ambiguous counter changed the current generation")
	}
}
