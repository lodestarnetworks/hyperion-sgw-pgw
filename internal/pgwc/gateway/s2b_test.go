package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TestS2bSessionLifecycle drives an untrusted-WLAN (Wi-Fi calling) PDN
// connection from a fake ePDG: TS 23.402 clause 7.2.4 attach, a PGW-initiated
// dedicated bearer (clause 7.10), and release by the ePDG (clause 7.4.1).
func TestS2bSessionLifecycle(t *testing.T) {
	h := newAccessHarness(t, nil)
	response := h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5001))
	if cause := responseCause(t, response); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("create cause = %d", cause)
	}
	// TS 29.274 tables 7.2.2-1/2: S2b PGW GTP-C at instance 1, S2b-U PGW at
	// instance 4 of the bearer context, no APN Restriction on S2b.
	if control := responseFTEID(t, response.IEs, 1); control.InterfaceType != gtpv2.InterfaceS2bPGWGTPC {
		t.Fatalf("PGW control F-TEID type %d", control.InterfaceType)
	}
	if user := responseFTEID(t, bearerChildren(t, response), 4); user.InterfaceType != gtpv2.InterfaceS2bUPGWGTPU || user.IPv4 != netip.MustParseAddr("10.200.0.21") {
		t.Fatalf("PGW user F-TEID %+v", user)
	}
	if _, ok := response.Find(gtpv2.IEAPNRestriction, 0); ok {
		t.Fatal("APN Restriction sent on S2b")
	}
	if _, ok := response.Find(gtpv2.IEPCO, 0); ok {
		t.Fatal("PCO sent on S2b")
	}
	// IMS over Wi-Fi needs the P-CSCF: the ePDG asked for it in APCO.
	apcoIE, ok := response.Find(gtpv2.IEAPCO, 0)
	if !ok {
		t.Fatal("no APCO in the response")
	}
	apco, err := apcoIE.DownlinkPCO()
	if err != nil {
		t.Fatal(err)
	}
	var pcscf, dns int
	for _, c := range apco.Containers {
		switch c.ID {
		case gtpv2.PCOContainerPCSCFIPv4:
			if netip.AddrFrom4([4]byte(c.Contents)) != netip.MustParseAddr("10.250.80.1") {
				t.Fatalf("P-CSCF %v", c.Contents)
			}
			pcscf++
		case gtpv2.PCOContainerDNSServerIPv4:
			dns++
		}
	}
	if pcscf != 1 || dns != 2 {
		t.Fatalf("APCO containers %+v", apco.Containers)
	}
	s := h.sessionFor("ims")
	if s.Access != session.AccessS2b || s.SGWControl.IP != testEPDGAddr || s.SGWUser.IP != h.peers[session.AccessS2b].userIP {
		t.Fatalf("stored PDN %+v", s)
	}
	if plan := h.plane.lastEstablishment(); plan.Remote.IP != h.peers[session.AccessS2b].userIP || plan.Remote.TEID != 0x5101 {
		t.Fatalf("PGW-U downlink to %+v, want the ePDG", plan.Remote)
	}

	// IPsec tunnel update (TS 23.402 clause 7.2.4.?): a Modify Bearer from
	// the ePDG without new tunnels is acknowledged.
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	modify := h.do(session.AccessS2b, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: s.PGWControl.TEID},
		IEs:    []gtpv2.IE{{Type: gtpv2.IEBearerContext, Value: mustGrouped(t, ebi)}},
	})
	if responseCause(t, modify) != gtpv2.CauseRequestAccepted || modify.Header.TEID != 0x5001 {
		t.Fatalf("modify response %+v", modify)
	}
	// S5-only procedures are refused with #68.
	command := h.do(session.AccessS2b, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: s.PGWControl.TEID},
		IEs:    []gtpv2.IE{{Type: gtpv2.IERATType, Value: []byte{gtpv2.RATTypeWLAN}}},
	})
	if responseCause(t, command) != gtpv2.CauseServiceNotSupported {
		t.Fatalf("Change Notification from an ePDG: cause %d", responseCause(t, command))
	}

	// Dedicated bearers go to the ePDG with the S2b instances.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bearer, err := h.gateway.CreateDedicatedBearer(ctx, s.ID, DedicatedBearerPlan{
		QCI: 1, ARP: 2, UplinkMBR: 128_000, DownlinkMBR: 128_000, UplinkGBR: 64_000, DownlinkGBR: 64_000,
		TFT: voiceTFT(t, netip.MustParseAddr("10.250.81.1")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if bearer.SGWUser.IP != h.peers[session.AccessS2b].userIP || len(h.peers[session.AccessS5].received(gtpv2.MessageCreateBearerRequest)) != 0 {
		t.Fatalf("dedicated bearer %+v went to the wrong peer", bearer)
	}
	if err := h.gateway.DeleteDedicatedBearer(ctx, s.ID, bearer.EBI); err != nil {
		t.Fatal(err)
	}

	sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bePDGGTPC, TEID: 0x5001, IPv4: testEPDGAddr})
	deleted := h.do(session.AccessS2b, gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: s.PGWControl.TEID},
		IEs:    []gtpv2.IE{ebi, sender},
	})
	if responseCause(t, deleted) != gtpv2.CauseRequestAccepted || len(h.gateway.Sessions()) != 0 || h.pools["ims"].Used() != 0 {
		t.Fatalf("delete cause %d, %d sessions, %d leases", responseCause(t, deleted), len(h.gateway.Sessions()), h.pools["ims"].Used())
	}
}

func TestS2bRequestsMustHaveTheS2bShape(t *testing.T) {
	h := newAccessHarness(t, nil)
	for name, request := range map[string]gtpv2.Message{
		"E-UTRAN RAT type": func() gtpv2.Message {
			m := h.createRequest(session.AccessS2b, "ims", 5, 0x5101)
			m.Upsert(gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{gtpv2.RATTypeEUTRAN}})
			return m
		}(),
		"S5 sender F-TEID": func() gtpv2.Message {
			m := h.createRequest(session.AccessS2b, "ims", 5, 0x5102)
			control, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: 0x5102, IPv4: testEPDGAddr})
			m.Upsert(control)
			return m
		}(),
		"S5-U instance": func() gtpv2.Message {
			m := h.createRequest(session.AccessS2b, "ims", 5, 0x5103)
			ebi, _ := gtpv2.NewEBIIE(5, 0)
			qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 5, 8, 0, 0, 0, 0)
			user, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 0x5203, IPv4: netip.MustParseAddr("10.210.0.11")})
			bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos, user)
			m.Upsert(bearer)
			return m
		}(),
	} {
		cause := responseCause(t, h.do(session.AccessS2b, request))
		if cause != gtpv2.CauseMandatoryIEIncorrect && cause != gtpv2.CauseMandatoryIEMissing {
			t.Errorf("%s: cause %d", name, cause)
		}
	}
	// No RAT type at all.
	m := h.createRequest(session.AccessS2b, "ims", 5, 0x5104)
	m.Remove(gtpv2.IERATType, 0)
	if cause := responseCause(t, h.do(session.AccessS2b, m)); cause != gtpv2.CauseMandatoryIEMissing {
		t.Errorf("missing RAT type: cause %d", cause)
	}
	// An SGW cannot open an S2b session, nor an ePDG an S5 one.
	if cause := responseCause(t, h.do(session.AccessS5, h.createRequest(session.AccessS2b, "ims", 5, 0x5105))); cause != gtpv2.CauseMandatoryIEIncorrect {
		t.Errorf("S2b request from an SGW: cause %d", cause)
	}
	if cause := responseCause(t, h.do(session.AccessS2b, h.createRequest(session.AccessS5, "ims", 5, 0x5106))); cause != gtpv2.CauseMandatoryIEIncorrect {
		t.Errorf("S5 request from an ePDG: cause %d", cause)
	}
	if n := len(h.gateway.Sessions()); n != 0 {
		t.Fatalf("%d sessions created", n)
	}
}

// TestS2bAndE-UTRANPDNsKeepTheirOwnEBIs: Wi-Fi calling with the internet PDN
// on LTE. The ePDG and the MME assign EBIs independently (TS 29.274 clause
// 7.2.1 keys a collision on [IMSI, EBI, interface type]).
func TestS2bAndEUTRANPDNsKeepTheirOwnEBIs(t *testing.T) {
	h := newAccessHarness(t, nil)
	if cause := responseCause(t, h.do(session.AccessS5, h.createRequest(session.AccessS5, "internet", 5, 0x2001))); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("LTE create cause %d", cause)
	}
	if cause := responseCause(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5001))); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Wi-Fi create cause %d", cause)
	}
	if n := len(h.gateway.Sessions()); n != 2 || h.gateway.Counters().CreateReplacements != 0 {
		t.Fatalf("%d sessions, %d replacements", n, h.gateway.Counters().CreateReplacements)
	}
	// A second S2b request for the same [IMSI, EBI] still replaces the first.
	if cause := responseCause(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5002))); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Wi-Fi re-create cause %d", cause)
	}
	if n := len(h.gateway.Sessions()); n != 2 || h.sessionFor("internet").Access != session.AccessS5 || h.sessionFor("ims").SGWControl.TEID != 0x5002 {
		t.Fatalf("after re-create: %+v", h.gateway.Sessions())
	}
}

// TestEPDGRestartAndEcho: Echo path management reaches the ePDG, and an
// ePDG restart releases only its own PDN connections (TS 23.007 clause 16).
func TestEPDGRestartAndEcho(t *testing.T) {
	h := newAccessHarness(t, func(c *Config) { c.EchoInterval = time.Hour })
	h.do(session.AccessS5, h.createRequest(session.AccessS5, "internet", 5, 0x2001))
	h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x5001))
	for _, echo := range h.gateway.echoes {
		echo.prober.Round(h.ctx)
	}
	paths := map[string]bool{}
	for _, path := range h.gateway.PathStates() {
		paths[path.Interface+" "+path.Peer.Addr().String()] = path.Up
	}
	if !paths["S2b "+testEPDGAddr.String()] || !paths["S5 "+testSGWAddr.String()] || len(paths) != 2 {
		t.Fatalf("paths %v", paths)
	}
	// The ePDG restarts: its next Echo Response carries a new counter.
	h.peers[session.AccessS2b].mu.Lock()
	h.peers[session.AccessS2b].recovery = 2
	h.peers[session.AccessS2b].mu.Unlock()
	h.gateway.echoes[1].prober.Round(h.ctx)
	deadline := time.Now().Add(5 * time.Second)
	for {
		s := h.gateway.Sessions()
		if len(s) == 1 && s[0].APN == "internet" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after ePDG restart: %+v", s)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if h.gateway.Counters().PeerRestarts != 1 || h.pools["ims"].Used() != 0 {
		t.Fatalf("restarts %d, IMS leases %d", h.gateway.Counters().PeerRestarts, h.pools["ims"].Used())
	}
}

func mustGrouped(t *testing.T, children ...gtpv2.IE) []byte {
	t.Helper()
	ie, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
	if err != nil {
		t.Fatal(err)
	}
	return ie.Value
}

// voiceTFT is a bidirectional filter for one remote media address.
func voiceTFT(t *testing.T, remote netip.Addr) gtpv2.TrafficFlowTemplate {
	t.Helper()
	tft, err := gtpv2.ParseBearerTFT([]byte{0x21, 0x31, 0x10, 0x09, 0x10, remote.As4()[0], remote.As4()[1], remote.As4()[2], remote.As4()[3], 0xff, 0xff, 0xff, 0xff})
	if err != nil {
		t.Fatal(err)
	}
	return tft
}
