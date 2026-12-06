package gtpv2

import (
	"bytes"
	"net/netip"
	"testing"
)

func TestAssignedDualStackPAAAndRelay(t *testing.T) {
	v4 := netip.MustParseAddr("10.45.8.5")
	v6 := netip.MustParsePrefix("2001:db8:123:444::2/64")
	ie, err := NewPAAIE(v4, v6)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{3, 64}, v6.Addr().AsSlice()...)
	want = append(want, v4.AsSlice()...)
	if !bytes.Equal(ie.Value, want) {
		t.Fatal("wrong S5 PAA order")
	}
	ip, prefix, e := ParsePAA(ie)
	if e != nil || ip != v4 || prefix != v6 {
		t.Fatal("lost assigned host identifier")
	}
	ie.Value[17] = 0
	if _, _, err = ParsePAA(ie); err == nil {
		t.Fatal("zero native IID")
	}
	if ip, prefix, err = ParsePeerPAA(ie); err != nil || ip != v4 || prefix != v6.Masked() {
		t.Fatal("incumbent prefix-only PAA")
	}
}
func TestDirectionalExtendedPCOAndIPv6Response(t *testing.T) {
	wire := IE{Type: IEEPCO, Value: []byte{0x80, 0, 0x23, 1, 0x41, 0, 3, 0, 0, 1, 0, 0, 1, 0}}
	request, err := wire.PCO()
	if err != nil {
		t.Fatal(err)
	}
	dns := netip.MustParseAddr("2001:db8:16::53")
	cs := netip.MustParseAddr("fd42:16:6:166::3")
	reply, err := BuildPCOResponse(request, PCOResponseProfile{DNSIPv6: []netip.Addr{dns}, PCSCFIPv6: []netip.Addr{cs}})
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Containers) != 2 || !bytes.Equal(reply.Containers[0].Contents, dns.AsSlice()) || !bytes.Equal(reply.Containers[1].Contents, cs.AsSlice()) {
		t.Fatal("unexpected DNS or P-CSCF")
	}
	reply.Containers = append(reply.Containers, PCOContainer{ID: 0x23, Contents: make([]byte, 256)})
	encoded, err := NewEPCOIE(0, reply)
	if err != nil {
		t.Fatal(err)
	}
	got, err := encoded.DownlinkPCO()
	if err != nil || len(got.Containers) != 3 || len(got.Containers[2].Contents) != 256 {
		t.Fatal("downlink extended container length")
	}
}
