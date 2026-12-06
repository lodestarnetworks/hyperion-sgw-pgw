package pfcpserver

import (
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	pfcpassociation "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/association"
	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"

	sgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/pfcp"
)

// An operator can retain an old QER handle after replacing a bearer.
func TestStaleQERUpdateReportsFailedRule(t *testing.T) {
	lab := newReplayLab(t, 1)
	held := lab.sessions[0]
	before, ok := lab.store.FindByCPSEID(held.PFCPControlSEID)
	if !ok {
		t.Fatal("session missing")
	}
	session := sgwclient.Session{CPSEID: before.CPSEID, UPSEID: before.UPSEID}
	ids := sgwclient.DefaultRuleIDs
	ids.QER = 70000
	err := lab.client.UpdateBearerBitrate(lab.ctx, &session, ids, 64000, 64000)
	var rejection *sgwclient.RejectedError
	if !errors.As(err, &rejection) || rejection.Cause != pfcp.CauseRuleCreationFailure || !strings.Contains(err.Error(), "offending IE 109, failed QER 70000") {
		t.Fatalf("stale QER response = %v", err)
	}
	after, ok := lab.store.FindByUPSEID(before.UPSEID)
	if !ok || after.Revision != before.Revision {
		t.Fatal("rejected modification changed the installed rules")
	}
}

func TestMissingSessionFSEIDNamesOffendingIE(t *testing.T) {
	lab := newReplayLab(t, 0)
	response := lab.server.sessionEstablishment(lab.client.LocalAddr(), pfcp.Message{})
	ie, ok := response.Find(40)
	if !ok || len(ie.Value) != 2 || ie.Value[0] != 0 || ie.Value[1] != byte(pfcp.IEFSEID) {
		t.Fatalf("missing F-SEID response IEs = %+v", response.IEs)
	}
}

// An otherwise valid Sxa FAR must be reachable from the destination interface.
func TestAccessFARRejectsPeerFromDifferentSocketFamily(t *testing.T) {
	lab := newReplayLab(t, 1)
	before, ok := lab.store.FindByCPSEID(lab.sessions[0].PFCPControlSEID)
	if !ok {
		t.Fatal("missing established session")
	}
	held := sgwclient.Session{CPSEID: before.CPSEID, UPSEID: before.UPSEID}
	err := lab.client.ActivateDownlink(lab.ctx, &held, sgwclient.Tunnel{TEID: 77, IP: netip.MustParseAddr("fd42:2152::1")})
	var rejection *sgwclient.RejectedError
	if !errors.As(err, &rejection) {
		t.Fatalf("mixed-family FAR accepted or uncorrelated rejection: %v", err)
	}
	after, ok := lab.store.FindByCPSEID(before.CPSEID)
	if !ok || !reflect.DeepEqual(before, after) {
		t.Fatal("rejected FAR changed the retained session")
	}
}

func TestRoutedS5CoreDestinations(t *testing.T) {
	allowed := netip.MustParseAddr("10.240.5.2")
	other := netip.MustParseAddr("10.241.5.2")
	s := &Server{config: Config{AccessUserIP: other, CoreUserIP: allowed, AllowedCoreDestinations: []netip.Addr{allowed}}}
	check := func(iface rules.DestinationInterface, ip netip.Addr) error {
		return s.checkFARFamilies(map[uint32]rules.FAR{12: {DestinationInterface: iface, OuterHeader: &rules.FTEID{IP: ip, TEID: 34}}})
	}
	if err := check(rules.DestinationCore, allowed); err != nil {
		t.Fatal(err)
	}
	if err := check(rules.DestinationCore, other); err == nil || !strings.Contains(err.Error(), "configured core peers") {
		t.Fatalf("out-of-profile PGW route: %v", err)
	}
	if err := check(rules.DestinationAccess, other); err != nil {
		t.Fatal(err)
	}
	s.config.AllowedCoreDestinations = nil
	if err := check(rules.DestinationCore, other); err != nil {
		t.Fatal(err)
	}
}

// Routed S5 forwarding must apply the same peer policy during initial
// establishment, FAR-only modification and reconciliation (TS 29.244 7.5).
func TestRoutedCoreFARAdmissionSurvivesAssociationLoss(t *testing.T) {
	plan := graceTestPlan(5500)
	allowed := plan.CoreRemote.IP
	unlisted := netip.MustParseAddr("127.20.0.3")
	lab := newReplayLab(t, 0, allowed)
	bad := graceTestPlan(5500)
	bad.AdditionalBearers[0].CoreRemote.IP = unlisted
	checkFailure := func(cause uint8, details pfcp.RejectionDetails) {
		t.Helper()
		want := pfcp.FailedRuleID{Type: pfcp.RuleFAR, ID: plan.AdditionalBearers[0].Rules.UplinkFAR}
		if cause != pfcp.CauseRuleCreationFailure || details.OffendingIE != pfcp.IEOuterHeaderCreation || details.FailedRule == nil || *details.FailedRule != want {
			t.Fatalf("routed FAR failure = %d %v", cause, details)
		}
	}
	rejectPlan := func() {
		t.Helper()
		_, err := lab.client.Establish(lab.ctx, bad)
		var rejected *sgwclient.RejectedError
		if !errors.As(err, &rejected) {
			t.Fatalf("expected a correlated PFCP rejection, got %v", err)
		}
		checkFailure(rejected.Cause, rejected.Details)
	}
	rejectPlan()
	if len(lab.store.Snapshot()) != 0 {
		t.Fatal("rejected establishment published rules")
	}
	held, err := lab.client.Establish(lab.ctx, plan)
	if err != nil {
		t.Fatal(err)
	}
	before, ok := lab.store.FindByUPSEID(held.UPSEID)
	if !ok {
		t.Fatal("missing admitted 2-bearer session")
	}
	packet, ok := lab.store.LookupPacket(rules.SourceAccess, plan.AdditionalBearers[0].AccessLocal.TEID)
	if !ok || !packet.Active() {
		t.Fatal("missing admitted uplink")
	}
	retained := func() {
		t.Helper()
		after, ok := lab.store.FindByUPSEID(held.UPSEID)
		if !packet.Active() || !ok || !reflect.DeepEqual(before, after) {
			t.Fatal("rejected route changed the saved rules or packet generation")
		}
	}
	// Drive the uncommon core-facing Update FAR over the existing Sxa proxy.
	peer, err := pfcptransport.Listen(netip.AddrPortFrom(replayLoopback, 0), nil, replayTransport())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = peer.Serve(lab.ctx) }()
	t.Cleanup(func() { _ = peer.Close(); <-done })
	farID, _ := pfcp.NewUint32IE(pfcp.IEFARID, plan.AdditionalBearers[0].Rules.UplinkFAR)
	outer, _ := pfcp.NewOuterHeaderCreationIE(pfcp.GTPUHeader(7700, unlisted))
	forwarding, _ := pfcp.NewGroupedIE(pfcp.IEUpdateForwardingParameters, outer)
	update, _ := pfcp.NewGroupedIE(pfcp.IEUpdateFAR, farID, forwarding)
	answer, err := peer.Do(lab.ctx, lab.proxy.addr(), pfcp.Message{
		Header: pfcp.Header{Version: pfcp.Version, HasSEID: true, SEID: held.UPSEID, MessageType: pfcp.MessageSessionModificationRequest},
		IEs:    []pfcp.IE{update},
	})
	if err != nil || answer.Header.SEID != held.CPSEID {
		t.Fatalf("uncorrelated FAR update response: %v, %v", answer.Header, err)
	}
	cause, _ := answer.Find(pfcp.IECause)
	value, _ := cause.Cause()
	checkFailure(value, answer.RejectionDetails())
	retained()

	lab.sgwuClock.advance(16 * time.Second)
	lab.server.sweepAssociations()
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateGrace {
		t.Fatalf("expired association = %s", state)
	}
	if err := lab.client.Associate(lab.ctx); err != nil {
		t.Fatal(err)
	}
	if state := lab.server.AssociationState(replayLoopback); state != pfcpassociation.StateReconciling {
		t.Fatalf("recovered association = %s", state)
	}
	rejectPlan()
	retained()
	restored, err := lab.client.Establish(lab.ctx, plan)
	if err != nil || restored.UPSEID != held.UPSEID {
		t.Fatalf("valid routed replay did not preserve the UP-SEID: %v", err)
	}
	if err := lab.client.CompleteReconciliation(lab.ctx); err != nil {
		t.Fatal(err)
	}
	if _, far, ok := lab.store.Lookup(rules.SourceAccess, plan.AdditionalBearers[0].AccessLocal.TEID); !ok || far.OuterHeader == nil || far.OuterHeader.IP != allowed || far.OuterHeader.TEID != plan.AdditionalBearers[0].CoreRemote.TEID {
		t.Fatal("valid replay lost the owned dedicated uplink")
	}
}
