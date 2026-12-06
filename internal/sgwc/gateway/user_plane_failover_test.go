package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

// Failover for an SGW-U lost without restart (TS 23.007 clause 16.1A.4)
// scans the whole session store for the lost SGW-U's PDN connections. Once a
// scan has emptied it, the SGW-U is not scanned again until it has been
// associated again; a PDN connection that could not leave keeps it in the
// scan.
func TestFailoverScansAnEmptiedUserPlaneOncePerLoss(t *testing.T) {
	a, b := &statusPlane{}, &statusPlane{}
	g := &Gateway{
		config: Config{UserPlaneFailoverAfter: time.Second, UserPlaneFailoverRate: 1000},
		store:  session.NewStore(),
		planes: testPlanes(t, a, b, UserPlaneSelection{}, UserPlaneSelection{}),
	}
	ctx := context.Background()
	scans := func(second int64) int { return g.failOverUserPlanes(ctx, time.Unix(1000+second, 0)) }
	b.down = true
	if n := scans(0); n != 0 {
		t.Fatalf("%d scans before user_plane_failover_after", n)
	}
	if n := scans(1); n != 1 {
		t.Fatalf("%d scans at user_plane_failover_after", n)
	}
	for s := int64(2); s < 5; s++ {
		if n := scans(s); n != 0 {
			t.Fatalf("emptied SGW-U scanned again after %d s", s)
		}
	}

	// Associated again, then lost again, now with a PDN connection in a
	// prepared SGW relocation, which failover must leave alone.
	b.down = false
	scans(5)
	if _, err := g.store.Create(session.Session{
		SubscriberKey: "failover-subscriber", APN: "internet", State: session.StateActive, Relocation: session.RelocationPrepared,
		MMEControl:      session.FTEID{TEID: 1, IP: netip.MustParseAddr("10.77.6.2")},
		S11Control:      session.FTEID{TEID: 2, IP: netip.MustParseAddr("10.250.10.1")},
		S5Control:       session.FTEID{TEID: 3, IP: netip.MustParseAddr("10.250.20.1")},
		PGWControl:      session.FTEID{TEID: 4, IP: netip.MustParseAddr("10.250.20.2")},
		PFCPControlSEID: 5, PFCPUserSEID: 6,
		Bearers: map[uint8]session.Bearer{5: {
			EBI: 5, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
			ENBUser:    session.FTEID{TEID: 7, IP: netip.MustParseAddr("10.77.6.200")},
			SGWUAccess: session.FTEID{TEID: 8, IP: netip.MustParseAddr("10.1.0.2")}, // b, see testPlanes
			SGWUCore:   session.FTEID{TEID: 9, IP: netip.MustParseAddr("10.2.0.2")},
			PGWUser:    session.FTEID{TEID: 10, IP: netip.MustParseAddr("10.250.50.2")},
			Rules:      session.RuleIDs{UplinkPDR: 1, DownlinkPDR: 2, UplinkFAR: 1, DownlinkFAR: 2, QER: 1, URR: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	b.down = true
	scans(6)
	for s := int64(7); s < 10; s++ {
		if n := scans(s); n != 1 {
			t.Fatalf("SGW-U with a PDN connection left on it not scanned after %d s", s)
		}
	}
	if len(g.store.Snapshot()) != 1 {
		t.Fatal("failover released a PDN connection in a prepared SGW relocation")
	}
}
