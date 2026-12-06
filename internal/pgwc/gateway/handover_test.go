package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// handoverRequest is a Create Session with the Handover Indication that asks
// to keep the UE's address.
func (h *accessHarness) handoverRequest(access session.Access, apn string, ebi uint8, controlTEID uint32, ue netip.Addr) gtpv2.Message {
	request := h.createRequest(access, apn, ebi, controlTEID)
	paa, _ := gtpv2.NewPAAIPv4IE(0, ue)
	request.Upsert(paa)
	request.Upsert(gtpv2.NewHandoverIndicationIE())
	return request
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func deleteBearerCause(t *testing.T, request gtpv2.Message) (ebi, cause uint8) {
	t.Helper()
	linked, ok := request.Find(gtpv2.IEEBI, 0)
	causeIE, causeOK := request.Find(gtpv2.IECause, 0)
	if !ok || !causeOK {
		t.Fatalf("Delete Bearer Request without linked EBI or cause: %+v", request)
	}
	ebi, _ = linked.EBI()
	return ebi, causeIE.Value[0]
}

// TestHandoverFromLTEToWiFiKeepsTheAddress: TS 23.402 clause 8.6.2.1. The
// IMS PDN with a voice bearer moves from the SGW to the ePDG.
func TestHandoverFromLTEToWiFiKeepsTheAddress(t *testing.T) {
	h := newAccessHarness(t, nil)
	created := h.do(session.AccessS5, h.createRequest(session.AccessS5, "ims", 5, 0x2001))
	ue := responsePAA(t, created)
	lte := h.sessionFor("ims")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	voice, err := h.gateway.CreateDedicatedBearer(ctx, lte.ID, DedicatedBearerPlan{
		PolicyID: "call-1", QCI: 1, ARP: 2, UplinkMBR: 128_000, DownlinkMBR: 128_000, UplinkGBR: 64_000, DownlinkGBR: 64_000,
		TFT: voiceTFT(t, netip.MustParseAddr("10.250.81.1")),
	})
	if err != nil {
		t.Fatal(err)
	}

	response := h.do(session.AccessS2b, h.handoverRequest(session.AccessS2b, "ims", 5, 0x5001, ue))
	if cause := responseCause(t, response); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("handover cause %d", cause)
	}
	if got := responsePAA(t, response); got != ue {
		t.Fatalf("UE address %s after handover, want %s", got, ue)
	}
	control := responseFTEID(t, response.IEs, 1)
	user := responseFTEID(t, bearerChildren(t, response), 4)
	if control.InterfaceType != gtpv2.InterfaceS2bPGWGTPC || control.TEID != lte.PGWControl.TEID || user.InterfaceType != gtpv2.InterfaceS2bUPGWGTPU || user.TEID != lte.PGWUser.TEID {
		t.Fatalf("PGW F-TEIDs after handover: control %+v user %+v", control, user)
	}
	moved := h.sessionFor("ims")
	if len(h.gateway.Sessions()) != 1 || moved.ID != lte.ID || moved.Access != session.AccessS2b || moved.SGWControl.IP != testEPDGAddr || moved.GxSessionID != lte.GxSessionID {
		t.Fatalf("moved PDN %+v", moved)
	}
	if h.pools["ims"].Used() != 1 {
		t.Fatalf("%d IMS leases, want the one kept", h.pools["ims"].Used())
	}
	h.plane.mu.Lock()
	downlink := h.plane.updated[len(h.plane.updated)-1]
	removed := len(h.plane.removed)
	h.plane.mu.Unlock()
	if downlink.IP != h.peers[session.AccessS2b].userIP || removed != 1 {
		t.Fatalf("PGW-U downlink %+v, %d bearer(s) removed", downlink, removed)
	}

	// The SGW is told to release the LTE leg (cause #4), and the voice bearer
	// is set up again towards the ePDG.
	waitFor(t, "release of the LTE leg", func() bool { return h.gateway.Counters().LegReleases == 1 })
	released := h.peers[session.AccessS5].received(gtpv2.MessageDeleteBearerRequest)
	if len(released) != 1 || released[0].Header.TEID != 0x2001 {
		t.Fatalf("Delete Bearer Requests to the SGW: %+v", released)
	}
	if ebi, cause := deleteBearerCause(t, released[0]); ebi != 5 || cause != gtpv2.CauseRATChangedToNon3GPP {
		t.Fatalf("LTE leg released with EBI %d cause %d", ebi, cause)
	}
	waitFor(t, "voice bearer on Wi-Fi", func() bool { return h.gateway.Counters().HandoverBearersRestored == 1 })
	moved = h.sessionFor("ims")
	if moved.PreviousAccess != nil || len(moved.DedicatedBearers) != 1 {
		t.Fatalf("after handover: %+v", moved)
	}
	for _, bearer := range moved.DedicatedBearers {
		if bearer.PolicyID != voice.PolicyID || bearer.QCI != 1 || bearer.SGWUser.IP != h.peers[session.AccessS2b].userIP {
			t.Fatalf("voice bearer %+v", bearer)
		}
	}
	if c := h.gateway.Counters(); c.HandoversToWLAN != 1 || c.HandoverFailures != 0 || c.LegReleasesPending != 0 {
		t.Fatalf("counters %+v", c)
	}
	// The SGW's leg is gone: a Modify Bearer from it is refused.
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	modify := h.do(session.AccessS5, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: moved.PGWControl.TEID},
		IEs:    []gtpv2.IE{{Type: gtpv2.IEBearerContext, Value: mustGrouped(t, ebi)}},
	})
	if responseCause(t, modify) != gtpv2.CauseContextNotFound {
		t.Fatalf("Modify Bearer from the left SGW: cause %d", responseCause(t, modify))
	}
}

// TestHandoverFromWiFiToLTE: TS 23.402 clause 8.2.1 with the E-UTRAN attach
// of TS 23.401 clause 5.3.2.1 (Request Type "handover").
func TestHandoverFromWiFiToLTE(t *testing.T) {
	h := newAccessHarness(t, nil)
	ue := responsePAA(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 6, 0x5001)))
	response := h.do(session.AccessS5, h.handoverRequest(session.AccessS5, "ims", 5, 0x2001, ue))
	if cause := responseCause(t, response); cause != gtpv2.CauseRequestAccepted || responsePAA(t, response) != ue {
		t.Fatalf("handover cause %d", cause)
	}
	if control := responseFTEID(t, response.IEs, 1); control.InterfaceType != gtpv2.InterfaceS5S8PGWGTPC {
		t.Fatalf("PGW control F-TEID type %d", control.InterfaceType)
	}
	if _, ok := response.Find(gtpv2.IEAPNRestriction, 0); !ok {
		t.Fatal("no APN Restriction on S5")
	}
	waitFor(t, "release of the Wi-Fi leg", func() bool { return h.gateway.Counters().LegReleases == 1 })
	released := h.peers[session.AccessS2b].received(gtpv2.MessageDeleteBearerRequest)
	if len(released) != 1 {
		t.Fatalf("Delete Bearer Requests to the ePDG: %d", len(released))
	}
	if ebi, cause := deleteBearerCause(t, released[0]); ebi != 6 || cause != gtpv2.CauseAccessChangedTo3GPP {
		t.Fatalf("Wi-Fi leg released with EBI %d cause %d", ebi, cause)
	}
	s := h.sessionFor("ims")
	if s.Access != session.AccessS5 || s.EBI != 5 || s.SGWControl.IP != testSGWAddr || h.gateway.Counters().HandoversTo3GPP != 1 {
		t.Fatalf("after handover: %+v", s)
	}
	// The ePDG's own S2b EBI space is free again.
	if _, ok := h.gateway.store.FindByAccessBearer(s.SubscriberKey, session.AccessS2b, 6); ok {
		t.Fatal("left S2b bearer still indexed")
	}
}

// TestLeftLegReleasedByItsPeer: the ePDG may release the leg itself (Delete
// Session) before or instead of confirming the PGW's Delete Bearer.
func TestLeftLegReleasedByItsPeer(t *testing.T) {
	h := newAccessHarness(t, nil)
	h.peers[session.AccessS2b].refuse = map[uint8]uint8{gtpv2.MessageDeleteBearerRequest: gtpv2.CauseSystemFailure}
	ue := responsePAA(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5001)))
	h.do(session.AccessS5, h.handoverRequest(session.AccessS5, "ims", 5, 0x2001, ue))
	waitFor(t, "a refused leg release", func() bool { return len(h.peers[session.AccessS2b].received(gtpv2.MessageDeleteBearerRequest)) == 1 })
	s := h.sessionFor("ims")
	if s.PreviousAccess == nil || h.gateway.Counters().LegReleasesPending != 1 {
		t.Fatalf("refused release forgot the leg: %+v", s)
	}
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	response := h.do(session.AccessS2b, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: s.PGWControl.TEID},
		IEs:    []gtpv2.IE{ebi},
	})
	if responseCause(t, response) != gtpv2.CauseRequestAccepted || response.Header.TEID != 0x5001 {
		t.Fatalf("Delete Session for the left leg: %+v", response)
	}
	s = h.sessionFor("ims")
	if s.PreviousAccess != nil || s.Access != session.AccessS5 || h.gateway.Counters().LegReleasesPending != 0 || h.pools["ims"].Used() != 1 {
		t.Fatalf("after the ePDG released its leg: %+v", s)
	}
}

// TestReconnectWithoutHandoverReleasesTheOtherAccess: without the Handover
// Indication the UE gets a new PDN connection (B10: one per APN); the PDN
// connection on the other access is released there as well.
func TestReconnectWithoutHandoverReleasesTheOtherAccess(t *testing.T) {
	h := newAccessHarness(t, nil)
	h.do(session.AccessS5, h.createRequest(session.AccessS5, "ims", 5, 0x2001))
	if cause := responseCause(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5001))); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Wi-Fi create cause %d", cause)
	}
	waitFor(t, "release at the SGW", func() bool { return len(h.peers[session.AccessS5].received(gtpv2.MessageDeleteBearerRequest)) == 1 })
	s := h.sessionFor("ims")
	if len(h.gateway.Sessions()) != 1 || s.Access != session.AccessS2b || s.PreviousAccess != nil || h.gateway.Counters().CreateReplacements != 1 || h.gateway.Counters().HandoversToWLAN != 0 {
		t.Fatalf("after reconnect: %+v", h.gateway.Sessions())
	}
}

// A handover request for an address family the PDN connection has but the
// UE no longer asks for is a new PDN connection instead.
func TestHandoverCandidate(t *testing.T) {
	existing := session.Session{Access: session.AccessS5, State: session.StateActive, UEIPv4: netip.MustParseAddr("10.91.0.2"), UEIPv6Prefix: netip.MustParsePrefix("2001:db8:1::/64")}
	request := createRequest{access: session.AccessS2b, pdnType: gtpv2.PDNTypeIPv4v6}
	if !handoverCandidate(existing, request) {
		t.Fatal("dual-stack handover refused")
	}
	for name, mutate := range map[string]func(*session.Session, *createRequest){
		"IPv4 only requested": func(_ *session.Session, r *createRequest) { r.pdnType = gtpv2.PDNTypeIPv4 },
		"same access":         func(_ *session.Session, r *createRequest) { r.access = session.AccessS5 },
		"WLAN to WLAN":        func(s *session.Session, _ *createRequest) { s.Access = session.AccessS2a },
		"withdrawing":         func(s *session.Session, _ *createRequest) { s.State = session.StateDeleting },
		"SGW relocation":      func(s *session.Session, _ *createRequest) { s.Switch = &session.DownlinkSwitch{} },
	} {
		s, r := existing, request
		mutate(&s, &r)
		if handoverCandidate(s, r) {
			t.Errorf("%s: handover accepted", name)
		}
	}
}
