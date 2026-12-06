package gtpv2

import (
	"net/netip"
	"testing"
)

func TestS2bFTEIDRoundTrip(t *testing.T) {
	for _, kind := range []uint8{InterfaceS2bePDGGTPC, InterfaceS2bUePDGGTPU, InterfaceS2bPGWGTPC, InterfaceS2bUPGWGTPU,
		InterfaceS2aTWANGTPU, InterfaceS2aTWANGTPC, InterfaceS2aPGWGTPC, InterfaceS2aPGWGTPU} {
		want := FTEID{InterfaceType: kind, TEID: 0x1234, IPv4: netip.MustParseAddr("10.70.0.1")}
		ie, err := NewFTEIDIE(5, want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := ie.FTEID()
		if err != nil || got != want || ie.Instance != 5 {
			t.Fatalf("interface %d: got %#v instance %d, %v", kind, got, ie.Instance, err)
		}
	}
}

func TestAPCOUsesThePCOValueFormat(t *testing.T) {
	// TS 24.302: an ePDG asks for P-CSCF and DNS addresses in APCO.
	request := IE{Type: IEAPCO, Value: []byte{0x80, 0x00, 0x0c, 0x00, 0x00, 0x0d, 0x00}}
	pco, err := request.PCO()
	if err != nil || len(pco.Containers) != 2 || pco.Containers[0].ID != PCOContainerPCSCFIPv4 || pco.Containers[1].ID != PCOContainerDNSServerIPv4 {
		t.Fatalf("APCO request = %#v, %v", pco, err)
	}
	response, err := BuildPCOResponse(pco, PCOResponseProfile{
		PCSCFIPv4: []netip.Addr{netip.MustParseAddr("10.250.80.1")},
		DNSIPv4:   []netip.Addr{netip.MustParseAddr("10.250.70.1"), netip.MustParseAddr("10.250.70.2")},
	})
	if err != nil {
		t.Fatal(err)
	}
	ie, err := NewAPCOIE(0, response)
	if err != nil || ie.Type != IEAPCO {
		t.Fatalf("APCO IE = %#v, %v", ie, err)
	}
	decoded, err := ie.DownlinkPCO()
	if err != nil || len(decoded.Containers) != 3 {
		t.Fatalf("APCO response = %#v, %v", decoded, err)
	}
}

func TestHandoverIndication(t *testing.T) {
	m := Message{IEs: []IE{NewHandoverIndicationIE()}}
	if !HandoverIndicated(m) {
		t.Fatal("HI flag not seen")
	}
	// OI (octet 5 bit 4) alone is not a handover.
	if HandoverIndicated(Message{IEs: []IE{{Type: IEIndication, Value: []byte{0x08, 0}}}}) || HandoverIndicated(Message{}) {
		t.Fatal("HI reported without the flag")
	}
	rat, err := IE{Type: IERATType, Value: []byte{RATTypeWLAN}}.RATType()
	if err != nil || rat != RATTypeWLAN {
		t.Fatalf("RAT = %d, %v", rat, err)
	}
	if _, err := (IE{Type: IERATType}).RATType(); err == nil {
		t.Fatal("empty RAT Type accepted")
	}
}
