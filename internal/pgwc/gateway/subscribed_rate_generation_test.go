package gateway

import (
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestSubscribedCommandCacheFollowsCurrentPeerAndPDN(t *testing.T) {
	ip := netip.MustParseAddr("127.85.0.2")
	s := session.Session{ID: 78, CreatedAt: time.Unix(1234567, 0), State: session.StateActive}
	s.SGWControl.TEID = 22
	s.SGWControl.IP = ip
	s.SGWCommandSender = gtpv2.EndpointFTEID(gtpv2.InterfaceS5S8SGWGTPC, 22, ip)
	ambr, _ := gtpv2.NewAMBRIE(0, 32000, 64000)
	m := gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, TEID: 91, SequenceNumber: 0x9a9a9a, MessageType: gtpv2.MessageModifyBearerCommand}, IEs: []gtpv2.IE{ambr}}
	original := subscribedRateGeneration(m, s, 8)
	piggy := m
	piggy.Header.Piggybacked = true
	if subscribedRateGeneration(piggy, s, 8) != original {
		t.Fatal("datagram packing changed transaction identity")
	}
	ambr2, _ := gtpv2.NewAMBRIE(0, 33000, 64000)
	other := m
	other.IEs = []gtpv2.IE{ambr2}
	if subscribedRateGeneration(other, s, 8) == original {
		t.Fatal("changed rate received the cached outcome")
	}
	other = m
	other.Header.TEID++
	if subscribedRateGeneration(other, s, 8) == original {
		t.Fatal("changed PDN got cached outcome")
	}
	if subscribedRateGeneration(m, s, 9) == original {
		t.Fatal("SGW restart preserved a cached command outcome")
	}
	s.SGWCommandSender.IPv6 = netip.MustParseAddr("2001:db8::1")
	if subscribedRateGeneration(m, s, 8) == original {
		t.Fatal("new advertised sender used a previous receipt")
	}
}
