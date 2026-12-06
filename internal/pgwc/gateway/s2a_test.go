package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func withTWAN(c *Config) { c.AllowedTWAN = []netip.Addr{testTWANAddr} }

// TestS2aSessionLifecycle drives a trusted-WLAN PDN connection from a fake
// TWAN (TS 23.402 clause 16.2 attach, 16.5 dedicated bearer, 16.3 release).
// S2a reuses the S2b procedures with its own F-TEID types and instances, and
// the UE's configuration request travels in PCO (WLCP), not APCO.
func TestS2aSessionLifecycle(t *testing.T) {
	h := newAccessHarness(t, withTWAN)
	response := h.do(session.AccessS2a, h.createRequest(session.AccessS2a, "ims", 5, 0x6001))
	if cause := responseCause(t, response); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("create cause %d", cause)
	}
	if control := responseFTEID(t, response.IEs, 1); control.InterfaceType != gtpv2.InterfaceS2aPGWGTPC {
		t.Fatalf("PGW control F-TEID type %d", control.InterfaceType)
	}
	if user := responseFTEID(t, bearerChildren(t, response), 5); user.InterfaceType != gtpv2.InterfaceS2aPGWGTPU {
		t.Fatalf("PGW user F-TEID type %d", user.InterfaceType)
	}
	if got := responsePCOIPv4(t, response, gtpv2.PCOContainerPCSCFIPv4); len(got) != 1 || got[0] != netip.MustParseAddr("10.250.80.1") {
		t.Fatalf("P-CSCF in PCO %v", got)
	}
	if _, ok := response.Find(gtpv2.IEAPCO, 0); ok {
		t.Fatal("APCO sent on S2a")
	}
	s := h.sessionFor("ims")
	if s.Access != session.AccessS2a || s.SGWControl.IP != testTWANAddr {
		t.Fatalf("stored PDN %+v", s)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bearer, err := h.gateway.CreateDedicatedBearer(ctx, s.ID, DedicatedBearerPlan{
		QCI: 1, ARP: 2, UplinkMBR: 128_000, DownlinkMBR: 128_000, UplinkGBR: 64_000, DownlinkGBR: 64_000,
		TFT: voiceTFT(t, netip.MustParseAddr("10.250.81.1")),
	})
	if err != nil || bearer.SGWUser.IP != h.peers[session.AccessS2a].userIP {
		t.Fatalf("dedicated bearer %+v, %v", bearer, err)
	}
	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2aTWANGTPC, TEID: 0x6001, IPv4: testTWANAddr})
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	deleted := h.do(session.AccessS2a, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: s.PGWControl.TEID},
		IEs:    []gtpv2.IE{ebi, sender},
	})
	if responseCause(t, deleted) != gtpv2.CauseRequestAccepted || len(h.gateway.Sessions()) != 0 {
		t.Fatalf("delete cause %d", responseCause(t, deleted))
	}
	// An ePDG-shaped request from the TWAN is refused.
	if cause := responseCause(t, h.do(session.AccessS2a, h.createRequest(session.AccessS2b, "ims", 5, 0x6002))); cause != gtpv2.CauseMandatoryIEIncorrect {
		t.Fatalf("S2b request from a TWAN: cause %d", cause)
	}
}

// TestHandoverBetweenLTEAndTrustedWiFi: TS 23.402 clauses 16.10 and 8.2.1.
func TestHandoverBetweenLTEAndTrustedWiFi(t *testing.T) {
	h := newAccessHarness(t, withTWAN)
	ue := responsePAA(t, h.do(session.AccessS5, h.createRequest(session.AccessS5, "internet", 5, 0x2001)))
	response := h.do(session.AccessS2a, h.handoverRequest(session.AccessS2a, "internet", 5, 0x6001, ue))
	if cause := responseCause(t, response); cause != gtpv2.CauseRequestAccepted || responsePAA(t, response) != ue {
		t.Fatalf("handover cause %d", cause)
	}
	waitFor(t, "release of the LTE leg", func() bool { return h.gateway.Counters().LegReleases == 1 })
	if ebi, cause := deleteBearerCause(t, h.peers[session.AccessS5].received(gtpv2.MessageDeleteBearerRequest)[0]); ebi != 5 || cause != gtpv2.CauseRATChangedToNon3GPP {
		t.Fatalf("LTE leg released with EBI %d cause %d", ebi, cause)
	}
	// And back to LTE.
	back := h.do(session.AccessS5, h.handoverRequest(session.AccessS5, "internet", 6, 0x2002, ue))
	if cause := responseCause(t, back); cause != gtpv2.CauseRequestAccepted || responsePAA(t, back) != ue {
		t.Fatalf("handover back cause %d", cause)
	}
	waitFor(t, "release of the trusted Wi-Fi leg", func() bool { return h.gateway.Counters().LegReleases == 2 })
	if ebi, cause := deleteBearerCause(t, h.peers[session.AccessS2a].received(gtpv2.MessageDeleteBearerRequest)[0]); ebi != 5 || cause != gtpv2.CauseAccessChangedTo3GPP {
		t.Fatalf("Wi-Fi leg released with EBI %d cause %d", ebi, cause)
	}
	if c := h.gateway.Counters(); c.HandoversToWLAN != 1 || c.HandoversTo3GPP != 1 || h.pools["internet"].Used() != 1 {
		t.Fatalf("counters %+v", c)
	}
}
