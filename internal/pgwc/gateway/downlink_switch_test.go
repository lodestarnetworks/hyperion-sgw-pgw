package gateway

import (
	"context"
	"errors"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pgwupfcp "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	pgwurules "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
	"net/netip"
	"testing"
	"time"
)

type switchTestPlane struct {
	*scriptedReplayPlane
	capable   bool
	moves     [][]pfcpclient.DownlinkMove
	apply     func([]pfcpclient.DownlinkMove) error
	establish func(pfcpclient.Establishment) (pfcpclient.Session, error)
}

func (p *switchTestPlane) RestoreGates(_ context.Context, sess pfcpclient.Session, plan pfcpclient.Establishment) error {
	if plan.Quarantined || sess.UPSEID != 91029 {
		return errors.New("unexpected restored gates")
	}
	return nil
}
func (p *switchTestPlane) SupportsEndMarkers() bool { return p.capable }
func (p *switchTestPlane) SwitchDownlinks(_ context.Context, _ pfcpclient.Session, m []pfcpclient.DownlinkMove) error {
	p.moves = append(p.moves, m)
	if p.apply != nil {
		return p.apply(m)
	}
	return nil
}
func (p *switchTestPlane) Establish(ctx context.Context, s pfcpclient.Establishment) (pfcpclient.Session, error) {
	if p.establish != nil {
		return p.establish(s)
	}
	return p.scriptedReplayPlane.Establish(ctx, s)
}

type switchCase struct {
	g       *Gateway
	plane   *switchTestPlane
	source  session.Session
	peer    netip.AddrPort
	sender  gtpv2.FTEID
	request gtpv2.Message
}

func newSwitchCase(t *testing.T) *switchCase {
	t.Helper()
	g, before, rows := replayPGWC(t, 1)
	profile := g.profiles[rows[0].APN]
	profile.InterSGWEndMarkers = true
	g.profiles[rows[0].APN] = profile
	p := &switchTestPlane{scriptedReplayPlane: before, capable: true}
	g.up = p
	initial := rows[0]
	plan := dedicatedBearerTestPlan()
	rules, err := allocateBearerRuleIDs(initial, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tft, err := gtpv2.NewBearerTFTIE(0, plan.TFT)
	if err != nil {
		t.Fatal(err)
	}
	initial, err = g.store.Update(initial.ID, initial.Revision, func(s *session.Session) error {
		s.DedicatedBearers = map[uint8]session.Bearer{6: {EBI: 6, QCI: 1, ARP: 2, UplinkMBR: plan.UplinkMBR, DownlinkMBR: plan.DownlinkMBR, UplinkGBR: plan.UplinkGBR, DownlinkGBR: plan.DownlinkGBR, SGWUser: session.FTEID{IP: s.SGWUser.IP, TEID: 5106}, PGWUser: session.FTEID{IP: s.PGWUser.IP, TEID: 1616}, Rules: sessionRuleIDs(rules), TFT: tft.Value}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	peer := netip.MustParseAddrPort("127.91.0.17:2123")
	g.config.AllowedSGW = append(g.config.AllowedSGW, peer.Addr())
	if err := g.initPeerRecovery(); err != nil {
		t.Fatal(err)
	}
	sender := gtpv2.FTEID{TEID: 4400, InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, IPv4: peer.Addr()}
	return &switchCase{g, p, initial, peer, sender, s5ModifyRequest(t, initial.PGWControl.TEID, &sender, map[uint8]uint32{5: 6005, 6: 6006}, 6, 5)}
}
func (f *switchCase) cause(t *testing.T) uint8 {
	t.Helper()
	r := f.g.modifyBearer(context.Background(), f.peer, f.request)
	if r.Header.TEID != f.sender.TEID {
		t.Fatal("wrong target SGW response TEID")
	}
	return responseCause(t, *r)
}
func (f *switchCase) row() session.Session { s, _ := f.g.store.Find(f.source.ID); return s }
func TestEndMarkerDurableSwitchAndOldProfile(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := newSwitchCase(t)
		profile := f.g.profiles[f.source.APN]
		profile.InterSGWEndMarkers = enabled
		f.g.profiles[f.source.APN] = profile
		f.plane.apply = func(m []pfcpclient.DownlinkMove) error {
			s := f.row()
			if s.Switch == nil || s.SGWControl != f.source.SGWControl || len(m) != 2 || m[0].FAR != 2 || m[0].Remote.TEID != 6005 || m[1].FAR != s.DedicatedBearers[6].Rules.DownlinkFAR || m[1].Remote.TEID != 6006 {
				t.Fatal("Sxb preceded intent or did not switch both changed FARs atomically")
			}
			released := make(chan struct{})
			go func() { u := f.g.locks.lock(s.ID); u(); close(released) }()
			select {
			case <-released:
			case <-time.After(time.Second):
				t.Fatal("session lock held over Sxb")
			}
			return nil
		}
		if c := f.cause(t); c != 16 {
			t.Fatal(c)
		}
		s := f.row()
		if s.Switch != nil || s.SGWControl != tunnelFTEID(f.sender) || s.SGWUser.TEID != 6005 || s.DedicatedBearers[6].SGWUser.TEID != 6006 || s.UEIPv4 != f.source.UEIPv4 || s.EffectiveChargingID() != f.source.EffectiveChargingID() {
			t.Fatal("relocation changed the retained anchor or failed to commit")
		}
		if c := f.cause(t); c != 16 {
			t.Fatal(c)
		}
		if enabled && len(f.plane.moves) != 1 || !enabled && len(f.plane.moves) != 0 {
			t.Fatalf("atomic switch count %d, profile enabled %t", len(f.plane.moves), enabled)
		}
		stale := f.g.deleteSession(context.Background(), netip.AddrPortFrom(f.source.SGWControl.IP, 2123), gtpv2.Message{Header: gtpv2.Header{TEID: s.PGWControl.TEID}})
		if responseCause(t, *stale) != gtpv2.CauseContextNotFound || f.row().ID == 0 {
			t.Fatal("previous SGW withdrew relocated PDN")
		}
	}
}
func TestEndMarkerDefiniteAndAmbiguousFailures(t *testing.T) {
	f := newSwitchCase(t)
	f.plane.capable = false
	if c := f.cause(t); c != gtpv2.CauseServiceNotSupported || f.row().Switch != nil || len(f.plane.moves) != 0 {
		t.Fatalf("unadvertised feature sent or staged %d", c)
	}
	f.plane.capable = true
	f.plane.apply = func([]pfcpclient.DownlinkMove) error {
		return &pfcpclient.SwitchRejected{Cause: pfcp.CauseRuleCreationFailure}
	}
	if c := f.cause(t); c != gtpv2.CauseRequestRejected || f.row().Switch != nil || f.row().SGWControl != f.source.SGWControl {
		t.Fatalf("first explicit rejection %d", c)
	}
	f.plane.apply = func([]pfcpclient.DownlinkMove) error { return context.DeadlineExceeded }
	if c := f.cause(t); c != gtpv2.CauseSystemFailure || f.row().Switch == nil {
		t.Fatalf("ambiguous reply %d", c)
	}
	staged := f.row()
	f.plane.apply = func([]pfcpclient.DownlinkMove) error {
		return &pfcpclient.SwitchRejected{Cause: pfcp.CauseRuleCreationFailure}
	}
	if c := f.cause(t); c != gtpv2.CauseSystemFailure || f.row().Revision != staged.Revision {
		t.Fatal("definite later rejection voided prior ambiguous transfer")
	}
	f.plane.capable = false
	if c := f.cause(t); c != gtpv2.CauseSystemFailure || f.row().Revision != staged.Revision {
		t.Fatal("lost capability erased uncertain transfer")
	}
	old := netip.AddrPortFrom(staged.SGWControl.IP, 2123)
	del := f.g.deleteSession(context.Background(), old, gtpv2.Message{Header: gtpv2.Header{TEID: staged.PGWControl.TEID}})
	if responseCause(t, *del) != gtpv2.CauseSystemFailure || f.row().Revision != staged.Revision {
		t.Fatal("source Delete Session erased an uncertain transfer")
	}
	if _, err := f.g.CreateDedicatedBearer(context.Background(), staged.ID, dedicatedBearerTestPlan()); !errors.Is(err, errSwitchPending) {
		t.Fatalf("overlap accepted: %v", err)
	}
	original := f.request
	f.request = s5ModifyRequest(t, staged.PGWControl.TEID, &f.sender, map[uint8]uint32{5: 7005, 6: 6006}, 5, 6)
	if c := f.cause(t); c != gtpv2.CauseSystemFailure || f.row().Revision != staged.Revision {
		t.Fatal("different target replaced uncertain transfer")
	}
	f.request = original
	f.plane.capable = true
	f.plane.apply = nil
	if c := f.cause(t); c != 16 || f.row().Switch != nil {
		t.Fatal("could not finish exact recovery")
	}
}
func TestEndMarkerWarmAndColdAssociationReplay(t *testing.T) {
	for _, cold := range []bool{false, true} {
		f := newSwitchCase(t)
		f.plane.apply = func([]pfcpclient.DownlinkMove) error { return context.DeadlineExceeded }
		if c := f.cause(t); c != 72 {
			t.Fatal(c)
		}
		associated := false
		established := 0
		switched := 0
		f.plane.apply = func([]pfcpclient.DownlinkMove) error {
			switched++
			if cold {
				return &pfcpclient.SwitchRejected{Cause: pfcp.CauseSessionNotFound}
			}
			return nil
		}
		f.plane.establish = func(plan pfcpclient.Establishment) (pfcpclient.Session, error) {
			established++
			if !cold || !plan.Quarantined || plan.Remote.TEID != 6005 || len(plan.AdditionalBearers) != 1 || plan.AdditionalBearers[0].Remote.TEID != 6006 || plan.UEIPv4 != f.source.UEIPv4 || plan.CPSEID != f.source.PFCPControlSEID {
				t.Fatal("attempted restoration using obsolete or incomplete transfer state")
			}
			if !associated {
				return pfcpclient.Session{}, &pfcpclient.RejectedError{Cause: pfcp.CauseNoAssociation}
			}
			return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: 91029}, nil
		}
		count, err := f.g.ReconcileAssociation(context.Background(), netip.Addr{}, func(context.Context) error {
			if associated {
				t.Fatal("duplicate association update")
			}
			associated = true
			return nil
		})
		if err != nil || count != 1 || f.row().Switch != nil || f.row().SGWControl.IP != f.peer.Addr() {
			t.Fatalf("cold %t count %d %v", cold, count, err)
		}
		if cold && (f.row().PFCPUserSEID != 91029 || established != 2 || switched != 1) || !cold && (f.row().PFCPUserSEID != f.source.PFCPUserSEID || established != 0 || switched != 1) {
			t.Fatalf("unexpected phase counts cold=%t rebuilds=%d switches=%d", cold, established, switched)
		}
	}
}
func TestEndMarkerRestartFencesBothSGWs(t *testing.T) {
	for _, target := range []bool{false, true} {
		f := newSwitchCase(t)
		f.plane.apply = func([]pfcpclient.DownlinkMove) error { return context.DeadlineExceeded }
		if c := f.cause(t); c != 72 {
			t.Fatal(c)
		}
		addr := f.source.SGWControl.IP
		if target {
			addr = f.peer.Addr()
		}
		gate := f.g.peers[addr]
		gate.epoch.Marking = true
		if err := f.g.finishMark(addr, gate); err != nil {
			t.Fatal(err)
		}
		if f.row().State != session.StateDeleting {
			t.Fatal("restart escaped withdrawal fence")
		}
		count, err := f.g.ReconcileAll(context.Background())
		if err != nil || count != 0 || len(f.g.Sessions()) != 0 {
			t.Fatalf("restart replay resurrected PDN %d %v", count, err)
		}
	}
}

func TestEndMarkerPersistBeforeSxbAndAfterConfirmation(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		f := newSwitchCase(t)
		journal := &failAtPersister{failAt: failAt}
		f.g.store = session.NewStoreWithPersister(5, journal)
		if err := f.g.store.Restore([]session.Session{f.source}); err != nil {
			t.Fatal(err)
		}
		if c := f.cause(t); c != 72 {
			t.Fatal(c)
		}
		if n := len(f.plane.moves); n != failAt-1 {
			t.Fatalf("at WAL failure %d got %d modifications", failAt, n)
		}
		if f.row().SGWControl != f.source.SGWControl || (f.row().Switch != nil) != (failAt == 2) {
			t.Fatal("uncertain commit became visible on S5")
		}
		if failAt == 2 {
			pending := f.row()
			st := session.NewStoreWithLimit(5)
			if err := st.Restore([]session.Session{pending}); err != nil {
				t.Fatal(err)
			}
			f.g.store = st
			if c := f.cause(t); c != 16 || f.row().Switch != nil || len(f.plane.moves) != 2 {
				t.Fatal("restarted PGW-C could not settle retained target")
			}
		}
	}
}
func TestEndMarkerColdLostReplyThenPeerRestart(t *testing.T) {
	f := newSwitchCase(t)
	f.plane.apply = func([]pfcpclient.DownlinkMove) error { return context.DeadlineExceeded }
	if c := f.cause(t); c != 72 {
		t.Fatal(c)
	}
	f.plane.apply = func([]pfcpclient.DownlinkMove) error {
		return &pfcpclient.SwitchRejected{Cause: pfcp.CauseSessionNotFound}
	}
	attempts := 0
	f.plane.establish = func(plan pfcpclient.Establishment) (pfcpclient.Session, error) {
		attempts++
		if !plan.Quarantined || plan.Remote.TEID != 6005 || plan.AdditionalBearers[0].Remote.TEID != 6006 {
			t.Fatal("lost UP identity was re-created with active or stale paths")
		}
		if attempts == 1 {
			return pfcpclient.Session{}, context.DeadlineExceeded
		}
		return pfcpclient.Session{CPSEID: plan.CPSEID, UPSEID: 87878}, nil
	}
	if c := f.cause(t); c != 72 || f.row().Switch.Restore != session.SwitchRestoreClosed {
		t.Fatal("uncertain gated establishment was not kept durable")
	}
	gate := f.g.peers[f.peer.Addr()]
	gate.epoch.Marking = true
	if err := f.g.finishMark(f.peer.Addr(), gate); err != nil {
		t.Fatal(err)
	}
	if f.row().State != session.StateDeleting {
		t.Fatal("target restart was not fenced")
	}
	if err := f.g.withdrawMarked(context.Background(), f.source.ID, f.source.PGWUser.IP, true); err != nil {
		t.Fatal(err)
	}
	if attempts != 2 || len(f.g.Sessions()) != 0 || len(f.plane.deleted) != 1 || f.plane.deleted[0].UPSEID != 87878 {
		t.Fatal("withdrawal recycled the PAA before confirming the replacement UP-SEID")
	}
}
func TestEndMarkerRestartDuringSwitch(t *testing.T) {
	f := newSwitchCase(t)
	f.plane.apply = func([]pfcpclient.DownlinkMove) error {
		gate := f.g.peers[f.source.SGWControl.IP]
		gate.epoch.Marking = true
		return f.g.finishMark(f.source.SGWControl.IP, gate)
	}
	if c := f.cause(t); c != 72 || f.row().State != session.StateDeleting || f.row().SGWControl != f.source.SGWControl {
		t.Fatal("late switch resurrected a withdrawn PDN")
	}
}
func TestEndMarkerColdRestoreGatesOnNativeSxb(t *testing.T) {
	f := newSwitchCase(t)
	s := f.source
	addr := netip.MustParseAddr("127.0.0.1")
	graph := pgwurules.NewStoreWithLimit(4)
	transport := pfcptransport.DefaultConfig()
	server, err := pgwupfcp.New(pgwupfcp.Config{Listen: netip.AddrPortFrom(addr, 0), Advertise: addr, UserIP: s.PGWUser.IP, AllowedCP: []netip.Addr{addr}, Transport: transport, EnterpriseID: 65000}, graph)
	if err != nil {
		t.Fatal(err)
	}
	client, err := pfcpclient.New(pfcpclient.Config{Listen: netip.AddrPortFrom(addr, 0), Advertise: addr, Remote: server.LocalAddr(), Transport: transport, EnterpriseID: 65000})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	defer server.Close()
	defer client.Close()
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	if err := client.Associate(ctx); err != nil {
		t.Fatal(err)
	}
	plan, err := userPlaneEstablishment(s)
	if err != nil {
		t.Fatal(err)
	}
	plan.Quarantined = true
	up, err := client.Establish(ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	// A lost reply and retransmission under a fresh sequence must return the same
	// closed session. This gate also runs against already-established associations.
	duplicate, err := client.Establish(ctx, plan)
	if err != nil || duplicate.UPSEID != up.UPSEID {
		t.Fatalf("ambiguous gated establishment lost UP-SEID %v", err)
	}
	row := graph.Snapshot()[0]
	b := row.DedicatedBearers[0]
	if row.UplinkGateOpen || row.DownlinkGateOpen || b.UplinkGateOpen || b.DownlinkGateOpen {
		t.Fatal("quarantined packet gates were open")
	}
	plan.Quarantined = false
	for _, closed := range []bool{true, false, false} {
		plan.DefaultGateClosed = closed
		if err := client.RestoreGates(ctx, up, plan); err != nil {
			t.Fatal(err)
		}
		row = graph.Snapshot()[0]
		b = row.DedicatedBearers[0]
		if row.UplinkGateOpen == closed || row.DownlinkGateOpen == closed || !b.UplinkGateOpen || !b.DownlinkGateOpen || b.QCI != plan.AdditionalBearers[0].QCI || b.MaxUplinkBitsPerSecond != plan.AdditionalBearers[0].UplinkBitrate || row.MaxDownlinkBitsPerSecond != plan.DownlinkBitrate || row.UPSEID != up.UPSEID {
			t.Fatal("restored gates changed QoS, owner, or operator policy")
		}
	}
}
