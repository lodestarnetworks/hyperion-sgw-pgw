package gateway

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func s5ModifyRequest(t *testing.T, pgwControlTEID uint32, sender *gtpv2.FTEID, bearers map[uint8]uint32, order ...uint8) gtpv2.Message {
	t.Helper()
	ies := make([]gtpv2.IE, 0, len(order)+1)
	if sender != nil {
		ie, err := gtpv2.NewFTEIDIE(0, *sender)
		if err != nil {
			t.Fatal(err)
		}
		ies = append(ies, ie)
	}
	for _, ebi := range order {
		ebiIE, _ := gtpv2.NewEBIIE(ebi, 0)
		children := []gtpv2.IE{ebiIE}
		if teid := bearers[ebi]; teid != 0 {
			user, err := gtpv2.NewFTEIDIE(1, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: teid, IPv4: netip.MustParseAddr("10.200.0.12")})
			if err != nil {
				t.Fatal(err)
			}
			children = append(children, user)
		}
		grouped, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, children...)
		if err != nil {
			t.Fatal(err)
		}
		ies = append(ies, grouped)
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest, TEID: pgwControlTEID},
		IEs:    ies,
	}
}

// Modify Bearer on S5 covers every listed bearer (TS 29.274 clause 7.2.7),
// and after an SGW relocation the new SGW's Sender F-TEID becomes the session
// owner. The Create Session Response carries the Charging ID and APN Restriction.
func TestModifyBearerCoversDedicatedBearersAndSGWRelocation(t *testing.T) {
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	oldAddress, newAddress := netip.MustParseAddr("127.90.1.2"), netip.MustParseAddr("127.90.1.3")
	oldHarness, newHarness := &fakeSGWBearerPeer{}, &fakeSGWBearerPeer{}
	oldSGW, err := gtptransport.Listen(netip.AddrPortFrom(oldAddress, 2123), oldHarness.handle, transport)
	if err != nil {
		t.Fatal(err)
	}
	newSGW, err := gtptransport.Listen(netip.AddrPortFrom(newAddress, 2123), newHarness.handle, transport)
	if err != nil {
		_ = oldSGW.Close()
		t.Fatal(err)
	}
	pool, err := ipam.New(netip.MustParsePrefix("10.91.0.0/24"), netip.MustParseAddr("10.91.0.1"), 100)
	if err != nil {
		t.Fatal(err)
	}
	userPlane := &fakeUserPlane{}
	gateway, err := New(Config{
		S5Listen: netip.MustParseAddrPort("127.90.1.1:0"), S5Advertise: netip.MustParseAddr("10.200.0.20"),
		PGWUUserIP: netip.MustParseAddr("10.200.0.21"), PGWUQCI1UserIP: netip.MustParseAddr("10.200.0.22"),
		AllowedSGW: []netip.Addr{oldAddress, newAddress},
		APN:        "lodestartest", RecoveryCounter: 7, ProcedureTimeout: time.Second,
		SubscriberSalt: []byte("test-salt"), Transport: transport,
	}, session.NewStoreWithLimit(100), pool, userPlane)
	if err != nil {
		_ = oldSGW.Close()
		_ = newSGW.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = gateway.Close(); _ = oldSGW.Close(); _ = newSGW.Close() })
	go func() { _ = gateway.Serve(ctx) }()
	go func() { _ = oldSGW.Serve(ctx) }()
	go func() { _ = newSGW.Serve(ctx) }()
	operation, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()

	createResponse, err := oldSGW.Do(operation, gateway.S5Addr(), makeCreateRequest(t, oldAddress))
	if err != nil || responseCause(t, createResponse) != gtpv2.CauseRequestAccepted {
		t.Fatalf("Create Session response=%#v error=%v", createResponse, err)
	}
	if restriction, ok := createResponse.Find(gtpv2.IEAPNRestriction, 0); !ok || len(restriction.Value) != 1 || restriction.Value[0] != 0 {
		t.Fatal("Create Session Response omitted APN Restriction 0")
	}
	bearerIE, _ := createResponse.Find(gtpv2.IEBearerContext, 0)
	children, _ := bearerIE.Children()
	charging, ok := gtpv2.FindIE(children, gtpv2.IEChargingID, 0)
	current := gateway.Sessions()[0]
	if !ok || len(charging.Value) != 4 || binary.BigEndian.Uint32(charging.Value) != current.PGWUser.TEID {
		t.Fatalf("Create Session Response Charging ID = %+v, want PGW S5-U TEID %#x", charging, current.PGWUser.TEID)
	}
	controlIE, _ := createResponse.Find(gtpv2.IEFTEID, 1)
	control, _ := controlIE.FTEID()
	oldHarness.setPGWControlTEID(control.TEID)
	dedicated, err := gateway.CreateDedicatedBearer(operation, current.ID, dedicatedBearerTestPlan())
	if err != nil {
		t.Fatal(err)
	}

	// The SGW lists the dedicated bearer first and moves only its S5-U tunnel.
	response, err := oldSGW.Do(operation, gateway.S5Addr(), s5ModifyRequest(t, control.TEID, nil,
		map[uint8]uint32{dedicated.EBI: 0x5507, current.EBI: current.SGWUser.TEID}, dedicated.EBI, current.EBI))
	if err != nil || responseCause(t, response) != gtpv2.CauseRequestAccepted || len(gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0)) != 2 {
		t.Fatalf("multi-bearer Modify Bearer response=%#v error=%v", response, err)
	}
	after := gateway.Sessions()[0]
	if after.DedicatedBearers[dedicated.EBI].SGWUser.TEID != 0x5507 || after.SGWUser.TEID != current.SGWUser.TEID {
		t.Fatalf("tunnels after multi-bearer Modify Bearer: default=%+v dedicated=%+v", after.SGWUser, after.DedicatedBearers[dedicated.EBI].SGWUser)
	}

	// SGW relocation: the new SGW sends its Sender F-TEID and new S5-U tunnels.
	sender := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPC, TEID: 0x4400, IPv4: newAddress}
	response, err = newSGW.Do(operation, gateway.S5Addr(), s5ModifyRequest(t, control.TEID, &sender,
		map[uint8]uint32{current.EBI: 0x6605, dedicated.EBI: 0x6607}, current.EBI, dedicated.EBI))
	if err != nil || responseCause(t, response) != gtpv2.CauseRequestAccepted || response.Header.TEID != sender.TEID {
		t.Fatalf("relocation Modify Bearer response=%#v error=%v", response, err)
	}
	moved := gateway.Sessions()[0]
	for _, group := range gtpv2.FindAllIEs(response.IEs, gtpv2.IEBearerContext, 0) {
		children, err := group.Children()
		if err != nil {
			t.Fatal(err)
		}
		ebiIE, _ := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		ebi, err := ebiIE.EBI()
		if err != nil {
			t.Fatal(err)
		}
		expected := current.EffectiveChargingID()
		if ebi == dedicated.EBI {
			expected = dedicated.EffectiveChargingID()
		}
		charge, ok := gtpv2.FindIE(children, gtpv2.IEChargingID, 0)
		if !ok || !bytes.Equal(charge.Value, chargingIDIE(expected).Value) {
			t.Fatalf("incorrect retained charging ID for bearer %d", ebi)
		}
	}
	if moved.SGWControl.TEID != sender.TEID || moved.SGWControl.IP != newAddress || moved.SGWUser.TEID != 0x6605 ||
		moved.DedicatedBearers[dedicated.EBI].SGWUser.TEID != 0x6607 || bearerPeer(moved) != netip.AddrPortFrom(newAddress, 2123) {
		t.Fatalf("session after SGW relocation = %+v", moved)
	}

	// A late ordered source deletion cannot remove the PGW anchor after transfer.
	oldDelete := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: control.TEID}}
	response, err = oldSGW.Do(operation, gateway.S5Addr(), oldDelete)
	if err != nil || responseCause(t, response) != gtpv2.CauseContextNotFound || len(gateway.Sessions()) != 1 {
		t.Fatal("stale source deletion changed the retained PGW")
	}
	// The old SGW no longer owns the session; the new one may send location only.
	response, err = oldSGW.Do(operation, gateway.S5Addr(), s5ModifyRequest(t, control.TEID, nil, nil))
	if err != nil || responseCause(t, response) != gtpv2.CauseContextNotFound {
		t.Fatalf("stale SGW Modify Bearer response=%#v error=%v", response, err)
	}
	response, err = newSGW.Do(operation, gateway.S5Addr(), s5ModifyRequest(t, control.TEID, nil, nil))
	if err != nil || responseCause(t, response) != gtpv2.CauseRequestAccepted {
		t.Fatalf("location-only Modify Bearer response=%#v error=%v", response, err)
	}
}

// The S5 Bearer QoS a PGW-C originates for a PCRF rule follows the configured
// ARP encoding (H6): the PCRF's "may pre-empt, not pre-emptable" VoLTE ARP.
func TestDedicatedBearerQoSFollowsARPEncoding(t *testing.T) {
	previous := gtpv2.CurrentARPEncoding()
	t.Cleanup(func() { gtpv2.SetARPEncoding(previous) })
	for encoding, want := range map[gtpv2.ARPEncoding]uint8{gtpv2.ARPEncodingLegacy: 0x48, gtpv2.ARPEncoding3GPP: 0x09} {
		gtpv2.SetARPEncoding(encoding)
		ie, err := newBearerQoSIE(DedicatedBearerQoS{QCI: 1, ARP: 2, PreemptionCapable: true, UplinkMBR: 128_000, DownlinkMBR: 128_000, UplinkGBR: 128_000, DownlinkGBR: 128_000})
		if err != nil || ie.Value[0] != want {
			t.Fatalf("%s: Bearer QoS ARP octet = %#x, %v; want %#x", encoding, ie.Value[0], err, want)
		}
	}
}
