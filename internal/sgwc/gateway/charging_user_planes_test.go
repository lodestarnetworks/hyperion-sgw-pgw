package gateway

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/usagereport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

type chargingTestPlane struct {
	UserPlane
	expectedCP uint64
	calls      int
}

func (p *chargingTestPlane) QueryUsage(_ context.Context, s pfcpclient.Session, _ ...uint32) ([]usagereport.Report, error) {
	if s.CPSEID != p.expectedCP || s.UPSEID != 73 {
		return nil, errors.New("query sent to a peer that does not own the PDN")
	}
	p.calls++
	return nil, nil
}

// The same UP-SEID may independently be allocated by two different SGW-Us
// (TS 29.244 clauses 5.6 and 7.5.4.10). Recover both PDNs, then query them
// in the opposite order from the SGW-U configuration.
func TestChargingQueriesRecoveredPDNsOnTheirOwningUserPlane(t *testing.T) {
	source := session.NewStore()
	entries := []session.Session{addReplaySession(t, source, 0), addReplaySession(t, source, 1)}
	peers := make([]UserPlaneConfig, len(entries))
	clients := make([]*chargingTestPlane, len(entries))
	for i, ip := range []string{"10.1.2.3", "10.1.2.4"} {
		address := netip.MustParseAddr(ip)
		s := &entries[i]
		s.PFCPUserSEID = 73
		bearer := s.Bearers[5]
		bearer.SGWUAccess.IP = address
		bearer.SGWUCore.IP = address
		s.Bearers[5] = bearer
		clients[i] = &chargingTestPlane{expectedCP: s.PFCPControlSEID}
		peers[i] = UserPlaneConfig{UserPlaneSelection: UserPlaneSelection{Name: ip}, AccessIP: address, CoreIP: address, Plane: clients[i]}
	}
	planes, err := newUserPlanes(peers[0], peers[1:])
	if err != nil {
		t.Fatal(err)
	}
	store := session.NewStore()
	if err := store.Restore(entries); err != nil {
		t.Fatal(err)
	}
	g := &Gateway{store: store, planes: planes, config: Config{ProcedureTimeout: time.Second}}
	for _, s := range []session.Session{entries[1], entries[0]} {
		if err := g.QueryUsage(context.Background(), s.PFCPControlSEID); err != nil {
			t.Fatal(err)
		}
	}
	if clients[0].calls != 1 || clients[1].calls != 1 {
		t.Fatalf("queries per peer: %d, %d", clients[0].calls, clients[1].calls)
	}
}
