package gateway

import (
	"context"
	"fmt"
	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func modifyRequest(sender *gtpv2.FTEID, contexts ...gtpv2.IE) gtpv2.Message {
	ies := append([]gtpv2.IE(nil), contexts...)
	if sender != nil {
		ie, _ := gtpv2.NewFTEIDIE(0, *sender)
		ies = append(ies, ie)
	}
	ies = append(ies, gtpv2.NewRecoveryIE(9))
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: deleteTestS11TEID},
		IEs:    ies,
	}
}

func modifyContext(t *testing.T, ebi uint8, enodeb *gtpv2.FTEID) gtpv2.IE {
	t.Helper()
	children := []gtpv2.IE{}
	ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
	children = append(children, ebiIE)
	if enodeb != nil {
		ie, err := gtpv2.NewFTEIDIE(0, *enodeb)
		if err != nil {
			t.Fatal(err)
		}
		children = append(children, ie)
	}
	grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
	if err != nil {
		t.Fatal(err)
	}
	return grouped
}

func modifyResponseCause(t *testing.T, response *gtpv2.Message, teid uint32) uint8 {
	t.Helper()
	if response == nil || response.Header.MessageType != gtpv2.MessageModifyBearerResponse || response.Header.TEID != teid {
		t.Fatalf("response %+v, want Modify Bearer Response to TEID %#x", response, teid)
	}
	ie, ok := response.Find(gtpv2.IECause, 0)
	if !ok {
		t.Fatal("response has no Cause IE")
	}
	cause, err := ie.Cause()
	if err != nil {
		t.Fatal(err)
	}
	return cause.Value
}

// TS 29.274 table 7.2.7-2: the SGW endpoint in the S5 request is
// instance 1 and describes the core leg independently of the S1-U family.
func TestModifyBearerRelaysSGWCoreAddressFamily(t *testing.T) {
	enodeb := gtpv2.EndpointFTEID(gtpv2.InterfaceS1UENodeBGTPU, 41, netip.MustParseAddr("10.0.0.3"))
	request := modifyRequest(nil, modifyContext(t, 5, &enodeb))
	items, err := parseModifyBearers(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{"10.0.0.5", "fd70:50::1"} {
		t.Run(addr, func(t *testing.T) {
			core := session.FTEID{TEID: 72, IP: netip.MustParseAddr(addr)}
			group := modifyBearerGroup{items: items, current: session.Session{
				PGWControl: session.FTEID{TEID: 20},
				Bearers:    map[uint8]session.Bearer{5: {SGWUCore: core}},
			}}
			forward, err := modifyBearerRequestForPGW(request, group)
			if err != nil {
				t.Fatal(err)
			}
			grouped, ok := forward.Find(gtpv2.IEBearerContext, 0)
			if !ok {
				t.Fatal("missing relayed bearer context")
			}
			children, err := grouped.Children()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, 0); ok {
				t.Fatal("S5 Modify Bearer contains the MME's eNodeB F-TEID")
			}
			ie, ok := gtpv2.FindIE(children, gtpv2.IEFTEID, 1)
			if !ok {
				t.Fatal("S5 Modify Bearer missing SGW F-TEID instance 1")
			}
			tunnel, err := ie.FTEID()
			if err != nil || tunnel.InterfaceType != gtpv2.InterfaceS5S8SGWGTPU || tunnel.TEID != core.TEID ||
				tunnel.UserAddress() != core.IP || tunnel.IPv4.IsValid() != core.IP.Is4() || tunnel.IPv6.IsValid() != core.IP.Is6() {
				t.Fatalf("unexpected S5-U endpoint %+v (error %v), want %+v", tunnel, err, core)
			}
		})
	}
}

// Bearer contexts may name a bearer without an S1-U tunnel (TS 29.274 clause
// 7.2.7). Only contexts with an eNodeB F-TEID switch the tunnel, and the S5
// request relayed for them carries neither the MME's Sender F-TEID nor its
// Recovery IE. An unconfigured MME cannot take over the context.
func TestModifyBearerHandlesContextsWithoutS1UAndFiltersRelay(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	mme := netip.MustParseAddrPort("127.86.0.9:2123")
	sender := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: deleteTestMMETEID, IPv4: mme.Addr()}
	response := h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 5, nil), modifyContext(t, 6, nil)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("cause=%d, want accepted", cause)
	}
	if len(h.pgw.received()) != 0 {
		t.Fatal("a Modify Bearer without S1-U change was relayed to the PGW")
	}
	for _, current := range h.store.Snapshot() {
		if bearer := defaultBearer(current); bearer.ENBUser.TEID != 0 {
			t.Fatalf("a context without S1-U changed the tunnel of %s: %+v", current.APN, bearer.ENBUser)
		}
	}

	enodeb := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0005, IPv4: netip.MustParseAddr("127.86.0.20")}
	newMME := netip.MustParseAddrPort("127.86.0.10:2123")
	moved := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: 0x0900, IPv4: newMME.Addr()}
	response = h.gateway.modifyBearer(context.Background(), newMME, modifyRequest(&moved, modifyContext(t, 5, &enodeb)))
	if cause := modifyResponseCause(t, response, 0); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("foreign MME cause=%d, want context not found", cause)
	}

	response = h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 5, &enodeb), modifyContext(t, 6, nil)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("service request cause=%d, want accepted", cause)
	}
	if got := len(h.pgw.received()); got != 1 {
		t.Fatalf("PGW received %d requests, want one relayed Modify Bearer", got)
	}
	for _, current := range h.store.Snapshot() {
		bearer := defaultBearer(current)
		switch bearer.EBI {
		case 5:
			if bearer.ENBUser.TEID != enodeb.TEID || bearer.State != session.BearerActive {
				t.Fatalf("S1-U tunnel not switched: %+v", bearer)
			}
		case 6:
			if bearer.ENBUser.TEID != 0 {
				t.Fatalf("named-only bearer changed: %+v", bearer)
			}
		}
	}
	if h.up.activations != 1 || h.up.switches != 0 {
		t.Fatalf("service request activations=%d switches=%d, want a plain activation", h.up.activations, h.up.switches)
	}

	// X2 handover: the forwarding bearer moves to a new eNodeB, so the SGW-U
	// must end the old path with an End Marker. A repeat of the same tunnel
	// is a plain activation.
	target := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2100_0005, IPv4: netip.MustParseAddr("127.86.0.21")}
	response = h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 5, &target)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("path switch cause=%d, want accepted", cause)
	}
	response = h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 5, &target)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("repeated Modify Bearer cause=%d, want accepted", cause)
	}
	if h.up.switches != 1 || h.up.activations != 2 {
		t.Fatalf("after path switch activations=%d switches=%d, want 2 and 1", h.up.activations, h.up.switches)
	}
}

// Bearer Contexts to be modified is conditional; a Modify Bearer that carries
// only location information must not be rejected.
func TestModifyBearerWithoutBearerContextsIsAccepted(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	mme := netip.MustParseAddrPort("127.86.0.9:2123")
	response := h.gateway.modifyBearer(context.Background(), mme, modifyRequest(nil))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("cause=%d, want accepted", cause)
	}
	if h.up.deletes != 0 || len(h.pgw.received()) != 0 {
		t.Fatal("a location-only Modify Bearer changed state")
	}
}

func TestRelayedIEsDropNodeScopedIEs(t *testing.T) {
	kept, _ := gtpv2.NewEBIIE(5, 0)
	in := []gtpv2.IE{gtpv2.NewRecoveryIE(4), kept, {Type: gtpv2.IEOverloadControlInformation, Value: []byte{1}},
		{Type: gtpv2.IELoadControlInformation, Value: []byte{1}}, {Type: gtpv2.IEFQCSID, Value: []byte{1, 192, 0, 2, 1, 0, 2}}}
	out := relayedIEs(in)
	if len(out) != 1 || out[0].Type != gtpv2.IEEBI {
		t.Fatalf("relayed IEs = %+v, want only the bearer EBI", out)
	}
}

func TestInterMMERelocationMovesAllPDNsAndPagesNewMME(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	newMME := netip.MustParseAddrPort("127.86.0.12:2123")
	h.gateway.config.AllowedMME = append(h.gateway.config.AllowedMME, newMME.Addr())
	endpoint := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: 0x411, IPv4: newMME.Addr()}
	target := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x522, IPv4: netip.MustParseAddr("127.86.0.22")}
	ctx := context.Background()
	for _, tc := range []struct {
		name   string
		sender *gtpv2.FTEID
		peer   netip.AddrPort
		want   uint8
	}{
		{"new MME omits Sender", nil, newMME, gtpv2.CauseContextNotFound},
		{"sender and source differ", &endpoint, h.mme, gtpv2.CauseMandatoryIEIncorrect},
	} {
		response, err := h.gateway.handleS11(ctx, tc.peer, modifyRequest(tc.sender))
		if err != nil || modifyResponseCause(t, response, 0) != tc.want {
			t.Fatalf("%s: %+v %v", tc.name, response, err)
		}
	}
	for _, row := range h.store.Snapshot() {
		if row.Revision != 1 || row.MMEControl.IP != h.mme.Addr() {
			t.Fatal("rejected relocation changed the owner")
		}
	}
	response, err := h.gateway.handleS11(ctx, newMME, modifyRequest(&endpoint, modifyContext(t, 5, &target)))
	if err != nil || modifyResponseCause(t, response, endpoint.TEID) != gtpv2.CauseRequestAccepted {
		t.Fatalf("relocation: %+v %v", response, err)
	}
	for _, row := range h.store.Snapshot() {
		if row.MMEControl.IP != newMME.Addr() || row.MMEControl.TEID != endpoint.TEID || row.Revision != 2 {
			t.Fatalf("incomplete PDN move: %+v", row)
		}
		b := defaultBearer(row)
		if (b.EBI == 5 && b.ENBUser.TEID != target.TEID) || (b.EBI == 6 && b.ENBUser.TEID != 0) {
			t.Fatalf("unexpected access tunnel: %+v", b)
		}
	}
	oldDelete, err := h.gateway.handleS11(ctx, h.mme, deleteRequest(5))
	if err != nil || oldDelete == nil {
		t.Fatalf("old MME delete: %+v %v", oldDelete, err)
	}
	cause, _ := oldDelete.Find(gtpv2.IECause, 0)
	decoded, _ := cause.Cause()
	if decoded.Value != gtpv2.CauseContextNotFound || h.store.Count() != 2 {
		t.Fatal("old MME deleted a relocated PDN")
	}
	release, err := h.gateway.handleS11(ctx, newMME, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageReleaseAccessBearersRequest, TEID: deleteTestS11TEID}})
	if err != nil || release == nil || release.Header.TEID != endpoint.TEID {
		t.Fatalf("new MME release: %+v %v", release, err)
	}
	listener, err := gtptransport.Listen(newMME, func(_ context.Context, _ netip.AddrPort, msg gtpv2.Message) (*gtpv2.Message, error) {
		if msg.Header.MessageType != gtpv2.MessageDownlinkDataNotification || msg.Header.TEID != endpoint.TEID {
			return nil, fmt.Errorf("unexpected DDN: %+v", msg.Header)
		}
		return successResponse(gtpv2.MessageDownlinkDataNotificationAck, deleteTestS11TEID, 0), nil
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); _ = listener.Serve(run) }()
	defer func() { stop(); <-done }()
	for _, row := range h.store.Snapshot() {
		if err := h.gateway.HandleDownlinkReport(ctx, pfcpclient.DownlinkReport{CPSEID: row.PFCPControlSEID}); err != nil {
			t.Fatal(err)
		}
	}
	// Both PDNs belong to one UE with equal ARP: the new MME pages the UE once
	// and the second PDN's data waits in the SGW-U buffer (TS 23.401 5.3.4.3).
	if counters := h.gateway.Counters(); counters.DDNAccepted != 1 || counters.DDNThrottled != 1 {
		t.Fatalf("expected one DDN acknowledgment at the new MME and one throttled report, got %+v", counters)
	}
}

// TS 23.401 clause 5.3.4.1 step 8: a Service Request's Modify
// Bearer reaches the PGW only when the RAT type, UE time zone or serving
// network changed, or when the MME reports location. A PDN not seen created
// since this SGW-C started is relayed once, then tracked.
func TestModifyBearerRelaysToPGWOnlyOnReportableChange(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	mme := netip.MustParseAddrPort("127.86.0.9:2123")
	sender := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: deleteTestMMETEID, IPv4: mme.Addr()}
	enodeb := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0005, IPv4: netip.MustParseAddr("127.86.0.20")}
	eutran := gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}}
	relays := 0
	resume := func(name string, relayed bool, extra ...gtpv2.IE) {
		t.Helper()
		request := modifyRequest(&sender, modifyContext(t, 5, &enodeb))
		request.IEs = append(request.IEs, extra...)
		response := h.gateway.modifyBearer(context.Background(), mme, request)
		if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
			t.Fatalf("%s: cause=%d, want accepted", name, cause)
		}
		if relayed {
			relays++
		}
		if got := len(h.pgw.received()); got != relays {
			t.Fatalf("%s: PGW received %d Modify Bearers, want %d", name, got, relays)
		}
	}
	resume("first after start", true, eutran)
	resume("unchanged RAT type", false, eutran)
	resume("no reportable IEs", false)
	resume("RAT type change", true, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{9}})
	resume("location reported", true, gtpv2.IE{Type: gtpv2.IEULI, Value: []byte{0x18, 0x32, 0xf8, 0x85, 0x00, 0x01}})
	resume("time zone unchanged since the last relay", false, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{9}})
	if skipped := h.gateway.Counters().ModifyRelaysSkipped; skipped != 3 {
		t.Fatalf("skipped relays = %d, want 3", skipped)
	}
}

// TS 29.274 clause 7.2.8: when the IMS PGW rejects its share of
// a two-PDN Modify Bearer, internet is still modified and the IMS bearer is
// marked for removal with the PGW's cause, under cause #17. When every
// relayed PDN fails, the request is rejected as a whole.
func TestModifyBearerAcceptsPartiallyWhenOnePGWFails(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	h.pgw.rejectModifyFor(deleteTestPGWBase+1, gtpv2.CauseContextNotFound)
	mme := netip.MustParseAddrPort("127.86.0.9:2123")
	sender := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: deleteTestMMETEID, IPv4: mme.Addr()}
	internetENB := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0005, IPv4: netip.MustParseAddr("127.86.0.20")}
	imsENB := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0006, IPv4: netip.MustParseAddr("127.86.0.20")}
	request := modifyRequest(&sender, modifyContext(t, 5, &internetENB), modifyContext(t, 6, &imsENB))

	response := h.gateway.modifyBearer(context.Background(), mme, request)
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAcceptedPartially {
		t.Fatalf("cause=%d, want %d (accepted partially)", cause, gtpv2.CauseRequestAcceptedPartially)
	}
	contextEBIAndCause := func(ie gtpv2.IE) (uint8, uint8) {
		t.Helper()
		children, err := ie.Children()
		if err != nil {
			t.Fatal(err)
		}
		ebiIE, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		causeIE, _ := gtpv2.FindIE(children, gtpv2.IECause, 0)
		ebi, _ := ebiIE.EBI()
		cause, _ := causeIE.Cause()
		return ebi, cause.Value
	}
	modified := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)
	removed := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 1)
	if len(modified) != 1 || len(removed) != 1 {
		t.Fatalf("%d modified, %d marked for removal; want 1 and 1", len(modified), len(removed))
	}
	if ebi, cause := contextEBIAndCause(modified[0]); ebi != 5 || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("modified context EBI %d cause %d, want internet EBI 5 accepted", ebi, cause)
	}
	if ebi, cause := contextEBIAndCause(removed[0]); ebi != 6 || cause != gtpv2.CauseContextNotFound {
		t.Fatalf("removed context EBI %d cause %d, want IMS EBI 6 with the PGW's cause", ebi, cause)
	}
	for _, current := range h.store.Snapshot() {
		bearer := defaultBearer(current)
		switch current.APN {
		case "internet":
			if bearer.ENBUser.TEID != internetENB.TEID || bearer.State != session.BearerActive {
				t.Fatalf("internet not resumed: %+v", bearer)
			}
		case "ims":
			if bearer.ENBUser.TEID != 0 {
				t.Fatalf("IMS committed although its PGW rejected: %+v", bearer)
			}
		}
	}
	if partial := h.gateway.Counters().ModifyPartial; partial != 1 {
		t.Fatalf("partial counter = %d, want 1", partial)
	}

	// A time-zone change makes both PDNs relay again; now both PGWs reject.
	h.pgw.rejectModifyFor(deleteTestPGWBase, gtpv2.CauseContextNotFound)
	request.IEs = append(request.IEs, gtpv2.IE{Type: gtpv2.IEUETimeZone, Value: []byte{0x40, 0x00}})
	response = h.gateway.modifyBearer(context.Background(), mme, request)
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("both PGWs failed: cause=%d, want the PGW's %d", cause, gtpv2.CauseContextNotFound)
	}
}

// TS 29.274 clause 7.2.8, seen live on 30 Nov 2026: after an S5 path failure
// release the SGW-C has dropped the IMS PDN while the MME, paging the UE to
// deactivate it, resumes both PDNs in one Modify Bearer. Internet is still
// modified and the unknown IMS bearer is marked for removal with "Context
// not found" under cause #17, instead of the whole request failing with
// #64. A request naming only unknown bearers still fails as a whole.
func TestModifyBearerMarksBearersOfReleasedPDNsForRemoval(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	for _, current := range h.store.Snapshot() {
		if current.APN == "ims" {
			if err := h.store.Delete(current.ID, current.Revision); err != nil {
				t.Fatal(err)
			}
		}
	}
	mme := netip.MustParseAddrPort("127.86.0.9:2123")
	sender := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: deleteTestMMETEID, IPv4: mme.Addr()}
	internetENB := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0005, IPv4: netip.MustParseAddr("127.86.0.20")}
	imsENB := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0006, IPv4: netip.MustParseAddr("127.86.0.20")}

	response := h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 5, &internetENB), modifyContext(t, 6, &imsENB)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseRequestAcceptedPartially {
		t.Fatalf("cause=%d, want %d (accepted partially)", cause, gtpv2.CauseRequestAcceptedPartially)
	}
	ebiAndCause := func(ie gtpv2.IE) (uint8, uint8) {
		t.Helper()
		children, err := ie.Children()
		if err != nil {
			t.Fatal(err)
		}
		ebiIE, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		causeIE, _ := gtpv2.FindIE(children, gtpv2.IECause, 0)
		ebi, _ := ebiIE.EBI()
		cause, _ := causeIE.Cause()
		return ebi, cause.Value
	}
	modified := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)
	removed := gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 1)
	if len(modified) != 1 || len(removed) != 1 {
		t.Fatalf("%d modified, %d marked for removal; want 1 and 1", len(modified), len(removed))
	}
	if ebi, cause := ebiAndCause(modified[0]); ebi != 5 || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("modified context EBI %d cause %d, want internet EBI 5 accepted", ebi, cause)
	}
	if ebi, cause := ebiAndCause(removed[0]); ebi != 6 || cause != gtpv2.CauseContextNotFound {
		t.Fatalf("removed context EBI %d cause %d, want EBI 6 context not found", ebi, cause)
	}
	snapshot := h.store.Snapshot()
	if len(snapshot) != 1 || defaultBearer(snapshot[0]).ENBUser.TEID != internetENB.TEID || defaultBearer(snapshot[0]).State != session.BearerActive {
		t.Fatalf("internet not resumed: %+v", snapshot)
	}
	if partial := h.gateway.Counters().ModifyPartial; partial != 1 {
		t.Fatalf("partial counter = %d, want 1", partial)
	}

	response = h.gateway.modifyBearer(context.Background(), mme, modifyRequest(&sender, modifyContext(t, 6, &imsENB)))
	if cause := modifyResponseCause(t, response, deleteTestMMETEID); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("only unknown bearers: cause=%d, want %d", cause, gtpv2.CauseContextNotFound)
	}
}
