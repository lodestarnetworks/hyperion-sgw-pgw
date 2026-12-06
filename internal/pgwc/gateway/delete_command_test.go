package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	pgwupfcp "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/pfcpserver"
	pgwurules "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func newCommandCase(t *testing.T) *switchCase {
	t.Helper()
	f := newSwitchCase(t)
	s, err := f.g.store.Update(f.source.ID, f.source.Revision, func(s *session.Session) error {
		s.SGWCommandSender = gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s.SGWControl.TEID, s.SGWControl.IP)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.source = s
	return f
}

func commandFor(s session.Session, ebis ...uint8) gtpv2.Message {
	req := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: s.PGWControl.TEID, MessageType: gtpv2.MessageDeleteBearerCommand, SequenceNumber: 0x802345}}
	for _, ebi := range ebis {
		id, _ := gtpv2.NewEBIIE(ebi, 0)
		group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id)
		req.IEs = append(req.IEs, group)
	}
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s.SGWControl.TEID, s.SGWControl.IP))
	req.IEs = append(req.IEs, sender)
	return req
}

func TestDeleteCommandAdmissionAndOwnership(t *testing.T) {
	f := newCommandCase(t)
	g, s := f.g, f.source
	peer := netip.AddrPortFrom(s.SGWControl.IP, 24242)
	run := func(label string, peer netip.AddrPort, req gtpv2.Message, cause uint8, teid uint32) {
		t.Helper()
		before := f.row()
		out, err := g.handleS5(context.Background(), peer, req)
		if err != nil || out == nil || out.Header.MessageType != gtpv2.MessageDeleteBearerFailureIndication || out.Header.TEID != teid || responseCause(t, *out) != cause {
			t.Fatalf("%s incorrect command refusal: %v %v", label, out, err)
		}
		groups := gtpv2.FindAllIEs(out.IEs, gtpv2.IEBearerContext, 0)
		if len(groups) != len(gtpv2.FindAllIEs(req.IEs, gtpv2.IEBearerContext, 0)) {
			t.Fatalf("%s failure missed bearer", label)
		}
		for i, gr := range groups {
			ch, _ := gr.Children()
			id, _ := gtpv2.FindIE(ch, gtpv2.IEEBI, 0)
			orig, _ := req.IEs[i].Children()
			if x, _ := id.EBI(); x != orig[0].Value[0] {
				t.Fatal("wrong EBI")
			}
			c, _ := gtpv2.FindIE(ch, gtpv2.IECause, 0)
			v, _ := c.Cause()
			if v.Value != cause {
				t.Fatal("wrong grouped cause")
			}
		}
		if f.row().Revision != before.Revision {
			t.Fatal("refusal mutated PDN")
		}
	}
	run("disabled", peer, commandFor(s, 6), 68, s.SGWControl.TEID)
	g.config.MMEDedicatedBearerDelete = true
	stale := s
	stale.SGWControl.TEID++
	run("old SGW sender F-TEID", peer, commandFor(stale, 6), 64, 0)
	run("default", peer, commandFor(s, s.EBI), 64, s.SGWControl.TEID)
	run("different authorized SGW", f.peer, commandFor(s, 6), 64, 0)
	run("multi", peer, commandFor(s, 6, 7), 68, s.SGWControl.TEID)
	_, err := g.store.Update(s.ID, s.Revision, func(row *session.Session) error { row.GxSessionID = "gx-example"; return nil })
	if err != nil {
		t.Fatal(err)
	}
	run("dynamic PCC", peer, commandFor(s, 6), 68, s.SGWControl.TEID)
}

// Retain the full request and receipt over native S5 and Sxb UDP. The second
// run loses the CP commit after Sxb success and reconciles the original UP-SEID.
func TestDeleteCommandNativeS5Sxb(t *testing.T) {
	for _, name := range []string{"wire", "secondary-worker", "lost-local-commit", "peer-refuses"} {
		failCommit := name == "lost-local-commit"
		t.Run(name, func(t *testing.T) {
			f := newCommandCase(t)
			g, s := f.g, f.source
			g.config.MMEDedicatedBearerDelete = true
			addr := s.SGWControl.IP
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			defer server.Close()
			defer client.Close()
			go func() { _ = server.Serve(ctx) }()
			go func() { _ = client.Serve(ctx) }()
			if err = client.Associate(ctx); err != nil {
				t.Fatal(err)
			}
			plan, err := userPlaneEstablishment(s)
			if err != nil {
				t.Fatal(err)
			}
			up, err := client.Establish(ctx, plan)
			if err != nil {
				t.Fatal(err)
			}
			s, err = g.store.ReconcilePFCPUserSEID(s.ID, s.Revision, up.UPSEID)
			if err != nil {
				t.Fatal(err)
			}
			// S5 commands can originate from an ephemeral SGW port.
			tcfg := gtptransport.DefaultConfig()
			tcfg.MatchDeleteCommands = true
			peer, err := gtptransport.Listen(netip.AddrPortFrom(addr, 0), nil, tcfg)
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if failCommit {
				newStore := session.NewStoreWithPersister(5, &failAtPersister{failAt: 3})
				if err = newStore.Restore([]session.Session{s}); err != nil {
					t.Fatal(err)
				}
				g.store = newStore
			}
			g.up = client
			if name == "secondary-worker" {
				g.up = &fakeUserPlane{}
				other := s.PGWUser.IP.Next()
				g.byUserIP = map[netip.Addr]*Worker{
					other:        {UserIP: other, Plane: g.up, Admit: func() (func(), bool) { return nil, false }},
					s.PGWUser.IP: {UserIP: s.PGWUser.IP, Plane: client, Admit: func() (func(), bool) { return func() {}, true }},
				}
			}
			go func() { _ = g.Serve(ctx) }()
			go func() { _ = peer.Serve(ctx) }()
			trigger, err := peer.ExchangeDeleteBearerCommand(ctx, g.S5Addr(), commandFor(s, 6))
			if err != nil {
				t.Fatal(err)
			}
			id, ok := trigger.Find(gtpv2.IEEBI, 1)
			ebi, idErr := id.EBI()
			if _, linked := trigger.Find(gtpv2.IEEBI, 0); trigger.Header.MessageType != 99 || trigger.Header.TEID != s.SGWControl.TEID || !ok || idErr != nil || ebi != 6 || linked {
				t.Fatal("trigger did not select original dedicated S5 context")
			}
			pending := f.row().BearerCommand
			if pending == nil || pending.Peer != peer.LocalAddr() || pending.Sequence != trigger.Header.SequenceNumber || pending.Sequence < 0x800000 || pending.Confirmed {
				t.Fatal("wire trigger preceded original durable owner")
			}
			before, _ := graph.FindByCPSEID(s.PFCPControlSEID)
			if len(before.DedicatedBearers) != 1 {
				t.Fatal("removed dedicated rules before SGW confirmation")
			}
			id, _ = gtpv2.NewEBIIE(6, 0)
			group, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, id, gtpv2.NewCauseIE(16, 0))
			response := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: 100, TEID: s.PGWControl.TEID}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(16, 0), group}}
			if name == "peer-refuses" {
				response.IEs = []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestRejected, 0)}
			}
			if err = peer.ReplyDeleteTrigger(g.S5Addr(), trigger, response); err != nil {
				t.Fatal(err)
			}
			if name == "peer-refuses" {
				// The refusal must reach PGW-C before observing the retained rules.
				for f.row().BearerCommand != nil {
					select {
					case <-ctx.Done():
						t.Fatal("refusal remained pending")
					case <-time.After(time.Millisecond):
					}
				}
				row := f.row()
				graphRow, _ := graph.FindByCPSEID(s.PFCPControlSEID)
				if len(row.LastCommands) != 1 || row.LastCommands[0].Confirmed || len(row.DedicatedBearers) != 1 || len(graphRow.DedicatedBearers) != 1 {
					t.Fatal("negative 100 removed target or omitted terminal receipt")
				}
				return
			}
			for {
				row, _ := graph.FindByCPSEID(s.PFCPControlSEID)
				cp := f.row()
				if len(row.DedicatedBearers) == 0 && (cp.BearerCommand == nil || (failCommit && cp.BearerCommand.Confirmed)) {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("wire deletion did not converge")
				case <-time.After(time.Millisecond):
				}
			}
			if failCommit {
				// Join the in-flight handler before replacing its test store.
				released := g.bearerProcedures.Lock(s.ID)
				released()
				live := f.row()
				if live.BearerCommand == nil || !live.BearerCommand.Confirmed || len(live.DedicatedBearers) != 1 {
					t.Fatal("ambiguous Sxb was declared complete")
				}
				restored := session.NewStoreWithLimit(5)
				if err = restored.Restore([]session.Session{live}); err != nil {
					t.Fatal(err)
				}
				g.store = restored
				if n, err := g.ReconcileAll(ctx); err != nil || n != 1 {
					t.Fatalf("full native Sxb replay %d %v", n, err)
				}
			}
			after, ok := graph.FindByCPSEID(s.PFCPControlSEID)
			row := f.row()
			if !ok || after.UPSEID != up.UPSEID || after.Local != before.Local || !after.UplinkGateOpen || !after.DownlinkGateOpen || len(after.DedicatedBearers) != 0 || len(row.DedicatedBearers) != 0 || row.EBI != s.EBI || row.PGWUser != s.PGWUser || row.BearerCommand != nil || row.LastCommands[0].Sequence != trigger.Header.SequenceNumber {
				t.Fatal("terminal rule graph or retained anchor incorrect")
			}
			// A late original request must not touch a subsequently provisioned bearer.
			_, err = g.store.Update(row.ID, row.Revision, func(candidate *session.Session) error {
				b := s.DedicatedBearers[6]
				b.PGWUser.TEID++
				candidate.DedicatedBearers[6] = b
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			dup := commandFor(s, 6)
			dup.Header.SequenceNumber = trigger.Header.SequenceNumber
			if answer := g.deleteBearerCommand(ctx, peer.LocalAddr(), dup); answer != nil || f.row().BearerCommand != nil || f.row().DedicatedBearers[6].PGWUser.TEID != s.DedicatedBearers[6].PGWUser.TEID+1 {
				t.Fatal("settled retransmission selected successor")
			}
		})
	}
}

func TestDeleteCommandUnconfirmedExpiryAndRecovery(t *testing.T) {
	f := newCommandCase(t)
	s, g := f.source, f.g
	g.config.MMEDedicatedBearerDelete = true
	req := commandFor(s, 6)
	peer := netip.AddrPortFrom(s.SGWControl.IP, 24242)
	c := session.BearerCommand{Peer: peer, Sequence: req.Header.SequenceNumber, EBI: 6, UserTEID: s.DedicatedBearers[6].PGWUser.TEID, Until: time.Now().Add(-time.Second)}
	s, err := g.store.Update(s.ID, s.Revision, func(row *session.Session) error { row.BearerCommand = &c; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if out := g.deleteBearerCommand(context.Background(), peer, req); out != nil {
		t.Fatal("contradictory late failure")
	}
	req.Header.SequenceNumber++
	if out := g.deleteBearerCommand(context.Background(), peer, req); out == nil || responseCause(t, *out) != 72 {
		t.Fatal("new transaction inherited unresolved target")
	}
	if _, err = g.UpdateOwnedDedicatedBearer(context.Background(), s.ID, 6, "", DedicatedBearerQoS{QCI: 1, ARP: 2, UplinkGBR: 10000, DownlinkGBR: 10000, UplinkMBR: 10000, DownlinkMBR: 10000}); err == nil {
		t.Fatal("uncertain bearer reassigned")
	}
	plan, err := userPlaneEstablishment(f.row())
	if err != nil || len(plan.AdditionalBearers) != 1 {
		t.Fatal("unconfirmed radio result dropped a bearer on recovery")
	}
	if out := g.modifyBearer(context.Background(), f.peer, f.request); responseCause(t, *out) != 72 || f.row().SGWControl != s.SGWControl {
		t.Fatal("relocation inherited outstanding command")
	}
}

func TestExactCommandSenderAndOrdinaryOwnerRefresh(t *testing.T) {
	f := newSwitchCase(t)
	g, s := f.g, f.source
	g.config.MMEDedicatedBearerDelete = true
	peer := netip.AddrPortFrom(s.SGWControl.IP, 24242)
	offer := gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, s.SGWControl.TEID, s.SGWControl.IP)
	offer.IPv6 = netip.MustParseAddr("fd76:2::2")
	// Request the default EBI to observe admission without starting a release.
	check := func(sender gtpv2.FTEID, cause uint8, teid uint32) {
		t.Helper()
		req := commandFor(s, s.EBI)
		ie, err := gtpv2.NewFTEIDIE(0, sender)
		if err != nil {
			t.Fatal(err)
		}
		req.Upsert(ie)
		before := f.row()
		got := g.deleteBearerCommand(context.Background(), peer, req)
		if got == nil || got.Header.TEID != teid || responseCause(t, *got) != cause || f.row().Revision != before.Revision {
			t.Fatalf("unexpected disposition for sender: %#v", got)
		}
	}
	check(offer, gtpv2.CauseServiceNotSupported, s.SGWControl.TEID)
	refresh := s5ModifyRequest(t, s.PGWControl.TEID, &offer, nil)
	if c := responseCause(t, *g.modifyBearer(context.Background(), peer, refresh)); c != gtpv2.CauseRequestAccepted {
		t.Fatalf("ordinary owner refresh: %d", c)
	}
	if f.row().SGWCommandSender != offer {
		t.Fatal("lost alternate address on normal owner refresh")
	}
	check(offer, gtpv2.CauseContextNotFound, s.SGWControl.TEID)
	changed := offer
	changed.IPv6 = changed.IPv6.Next()
	check(changed, gtpv2.CauseContextNotFound, 0)
	changed.IPv6 = netip.Addr{}
	check(changed, gtpv2.CauseContextNotFound, 0)
	// The marked move commits the target's exact offer with its new user tunnels.
	f.sender.IPv6 = netip.MustParseAddr("fd76:2::3")
	f.request = s5ModifyRequest(t, s.PGWControl.TEID, &f.sender, map[uint8]uint32{5: 6005, 6: 6006}, 6, 5)
	if c := f.cause(t); c != gtpv2.CauseRequestAccepted || f.row().SGWCommandSender != f.sender {
		t.Fatalf("marked relocation lost new command owner: %d", c)
	}
}
