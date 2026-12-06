package live

import (
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/pathmgmt"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/telemetry"
)

func TestPeerRowsFollowTheirOwnEchoObservation(t *testing.T) {
	peers := []telemetry.Peer{
		{Interface: "S11 / GTPv2-C", Address: "192.0.2.1", State: telemetry.StateHealthy},
		{Interface: "S5 / GTPv2-C", Address: "192.0.2.1:2123", State: telemetry.StateHealthy},
		{Interface: "Sxa / PFCP", Address: "192.0.2.1:8805", State: telemetry.StateHealthy},
	}
	observed := []pathmgmt.PathState{
		{Interface: "S11", Peer: netip.MustParseAddrPort("192.0.2.1:2123"), Up: false},
		{Interface: "S5", Peer: netip.MustParseAddrPort("192.0.2.8:2123"), Up: false},
	}
	got := applyEchoStates(peers, observed)
	if len(got) != 4 || got[0].State != telemetry.StateDown || got[1].State != telemetry.StateHealthy || got[2].State != telemetry.StateHealthy || got[3].Address != "192.0.2.8:2123" || got[3].State != telemetry.StateDown {
		t.Fatalf("NOC peer rows = %+v", got)
	}
}
