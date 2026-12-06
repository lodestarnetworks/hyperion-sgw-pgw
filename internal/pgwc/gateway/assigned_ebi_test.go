package gateway

import (
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestCreateBearerConfirmsOneOwnedAssignment(t *testing.T) {
	peer := netip.MustParseAddr("10.25.1.2")
	current := session.Session{PGWControl: session.FTEID{TEID: 41}, EBI: 6}
	local := session.FTEID{TEID: 70, IP: netip.MustParseAddr("10.25.1.1")}
	remoteIE, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8SGWGTPU, TEID: 80, IPv4: peer})
	matched, _ := gtpv2.NewFTEIDIE(3, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 70, IPv4: local.IP})
	stale, _ := gtpv2.NewFTEIDIE(3, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 71, IPv4: local.IP})
	assigned, _ := gtpv2.NewEBIIE(7, 0)
	unassigned := gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}}
	for _, tc := range []struct {
		name      string
		requested uint8
		attrs     []gtpv2.IE
		valid     bool
	}{
		{"automatic", 0, []gtpv2.IE{assigned, matched}, true},
		{"explicit", 7, []gtpv2.IE{assigned, matched}, true},
		{"explicit mismatch", 8, []gtpv2.IE{assigned, matched}, false},
		{"unassigned response", 0, []gtpv2.IE{unassigned, matched}, false},
		{"two assignments", 0, []gtpv2.IE{assigned, assigned, matched}, false},
		{"old PGW tunnel", 0, []gtpv2.IE{assigned, stale}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ies := append([]gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), remoteIE}, tc.attrs...)
			group, err := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ies...)
			if err != nil {
				t.Fatal(err)
			}
			msg := gtpv2.Message{Header: gtpv2.Header{HasTEID: true, TEID: 41, MessageType: gtpv2.MessageCreateBearerResponse}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), group}}
			got, transport, err := parseCreateBearerResponse(msg, current, tc.requested, local)
			if (err == nil) != tc.valid || (tc.valid && (got != 7 || transport.IP != peer || transport.TEID != 80)) {
				t.Fatalf("got EBI %d remote %v error %v", got, transport, err)
			}
		})
	}
}
