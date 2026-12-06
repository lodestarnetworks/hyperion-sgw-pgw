package session

import (
	"net/netip"
	"testing"
)

func TestIndependentS11AndS5ControlFamilies(t *testing.T) {
	s := validSession(12)
	s.S5Control.IP = netip.MustParseAddr("fd20:5::1")
	s.PGWControl = FTEID{TEID: 123, IP: netip.MustParseAddr("fd20:5::2")}
	if _, err := NewStore().Create(s); err != nil {
		t.Fatal(err)
	}
	s.MMEControl.IP = netip.MustParseAddr("fd20:11::2")
	s.S11Control.IP = netip.MustParseAddr("fd20:11::1")
	st := NewStore()
	row, err := st.Create(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.RelocateMME([]Session{row}, FTEID{TEID: 456, IP: netip.MustParseAddr("fd20:11::3")}, nil); err != nil {
		t.Fatal(err)
	}
	s.S5Control.IP = netip.MustParseAddr("192.0.2.4")
	if _, err := NewStore().Create(s); err == nil {
		t.Fatal("accepted incompatible S5-C families")
	}
}
