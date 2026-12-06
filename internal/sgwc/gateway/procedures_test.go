package gateway

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestParseCreateRequestKeepsBearerMBRSeparateFromAPNAMBR(t *testing.T) {
	peer := netip.MustParseAddrPort("10.77.6.10:2123")
	imsi, _ := gtpv2.NewIMSIIE("001010123456789")
	apn, _ := gtpv2.NewAPNIE("lodestartest")
	mme, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{
		InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: 100, IPv4: peer.Addr(),
	})
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	ambr, _ := gtpv2.NewAMBRIE(0, 900_000_000, 1_800_000_000)
	for _, rates := range [][2]uint64{{800_000_000, 1_900_000_000}, {0, 0}} {
		qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 9, 8, rates[0], rates[1], 0, 0)
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos)
		parsed, cause, err := parseCreateRequest(peer, gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest},
			IEs:    []gtpv2.IE{imsi, apn, mme, ambr, bearer},
		})
		if err != nil || cause != 0 {
			t.Fatalf("parse failed: cause=%d err=%v", cause, err)
		}
		if parsed.qos.UplinkMBR != rates[0] || parsed.qos.DownlinkMBR != rates[1] {
			t.Fatalf("bearer MBR replaced with APN-AMBR: got %+v, want %v", parsed.qos, rates)
		}
	}
}

func TestCreateResponseForMMEPreservesPGWPCOAndAMBR(t *testing.T) {
	pco, _ := gtpv2.NewPCOIE(0, gtpv2.PCO{Extension: true, Containers: []gtpv2.PCOContainer{{
		ID: gtpv2.PCOContainerDNSServerIPv4, Contents: []byte{10, 250, 70, 1},
	}}})
	ambr, _ := gtpv2.NewAMBRIE(0, 900_000_000, 1_800_000_000)
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	pgwUser, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{
		InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 200, IPv4: netip.MustParseAddr("10.77.6.20"),
	})
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), pgwUser)
	response := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse, TEID: 300},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), ambr, pco, bearer},
	}
	current := session.Session{
		MMEControl: session.FTEID{TEID: 400, IP: netip.MustParseAddr("10.77.6.10")},
		S11Control: session.FTEID{TEID: 500, IP: netip.MustParseAddr("10.77.6.11")},
		Bearers: map[uint8]session.Bearer{5: {
			EBI: 5, SGWUAccess: session.FTEID{TEID: 600, IP: netip.MustParseAddr("10.77.6.12")},
		}},
	}

	out, err := (&Gateway{}).createResponseForMME(response, current, 5)
	if err != nil {
		t.Fatal(err)
	}
	gotPCO, ok := out.Find(gtpv2.IEPCO, 0)
	if !ok || string(gotPCO.Value) != string(pco.Value) {
		t.Fatalf("PCO changed across SGW-C: got=%x want=%x", gotPCO.Value, pco.Value)
	}
	gotAMBR, ok := out.Find(gtpv2.IEAMBR, 0)
	if !ok || string(gotAMBR.Value) != string(ambr.Value) {
		t.Fatalf("APN-AMBR changed across SGW-C: got=%x want=%x", gotAMBR.Value, ambr.Value)
	}
}

func TestNegotiatedFamilyIsScopedToTheGrantedPAA(t *testing.T) {
	v4 := gtpv2.IE{Type: gtpv2.IEPAA, Value: []byte{1, 10, 45, 0, 2}}
	dual, err := gtpv2.NewPAAIE(netip.MustParseAddr("10.46.0.2"), netip.MustParsePrefix("fd42:161::2/64"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name          string
		request, want uint8
		response      []gtpv2.IE
	}{
		{"historical IPv4 absent", 1, 1, nil}, {"dual must receive address", 3, 0, nil},
		{"dual can receive IPv4", 3, 1, []gtpv2.IE{v4}}, {"unrequested dual", 2, 0, []gtpv2.IE{dual}},
		{"duplicate", 3, 0, []gtpv2.IE{dual, dual}}, {"invalid assigned IPv4", 1, 0, []gtpv2.IE{{Type: gtpv2.IEPAA, Value: []byte{1, 0, 0, 0, 0}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := negotiatedPDNType(test.request, gtpv2.Message{IEs: test.response})
			if got != test.want || (err != nil) != (test.want == 0) {
				t.Fatalf("got %d %v", got, err)
			}
		})
	}
}

// The S5 capability belongs to the pair of nodes. Reducing it must not
// modify the MME request retained for an S11 retransmission.
func TestCreateSessionIndicationForS5(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in, want []byte
	}{
		{"absent", nil, nil},
		{"short DAF only", []byte{0x80}, []byte{0x80}},
		{"PS only", []byte{0, 8}, nil},
		{"CRSI only", []byte{0, 0x10}, []byte{0, 0x10}},
		{"PS plus CRSI", []byte{0, 0x18}, []byte{0, 0x10}},
		{"PS plus later CSG reporting", []byte{0, 8, 1}, []byte{0, 0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var input []gtpv2.IE
			if tc.in != nil {
				input = append(input, gtpv2.IE{Type: gtpv2.IEIndication, Value: bytes.Clone(tc.in)})
			}
			flags, present := gtpv2.FindIE(s5CreateSessionIEs(input), gtpv2.IEIndication, 0)
			if present != (tc.want != nil) || !bytes.Equal(flags.Value, tc.want) {
				t.Fatalf("S5 Indication presence=%t flags=%x, expected %x", present, flags.Value, tc.want)
			}
			if len(input) != 0 && !bytes.Equal(input[0].Value, tc.in) {
				t.Fatal("S5 capability altered the S11 offer")
			}
		})
	}
}
