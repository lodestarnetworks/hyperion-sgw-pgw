package gateway

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

func TestRoutedSGWRestoresOnlyAdmittedPGWOwners(t *testing.T) {
	store := session.NewStore()
	pdn := addReplaySession(t, store, 0)
	local := netip.MustParseAddr("127.0.0.1")
	route := netip.MustParseAddrPort("127.0.0.3:2123")
	other := netip.MustParseAddrPort("127.0.0.4:2123")
	alias := netip.AddrPortFrom(pdn.PGWControl.IP, 22123)
	c := Config{S11Listen: netip.AddrPortFrom(local, 0), S11Advertise: local,
		S5Listen: netip.AddrPortFrom(local, 0), S5Advertise: local, PGWControl: route,
		AllowedMME: []netip.Addr{local}, SGWUAccessIP: local, SGWUCoreIP: local,
		ProcedureTimeout: time.Second, Transport: gtptransport.DefaultConfig(),
		PGWRoutes:              map[string]netip.AddrPort{"internet": route, "ims": other},
		AllowedPGWControlPeers: map[netip.Addr]netip.AddrPort{route.Addr(): route, other.Addr(): other}}
	if _, err := New(c, store, &replayUserPlane{}); err == nil || !strings.Contains(err.Error(), "retained PGW control owner") {
		t.Fatalf("narrowed warm configuration: %v", err)
	}
	c.AllowedPGWControlPeers[alias.Addr()] = alias
	g, err := New(c, store, &replayUserPlane{})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	delete(c.AllowedPGWControlPeers, alias.Addr())
	if !g.ownsPGWPeer(pdn, route) || !g.ownsPGWPeer(pdn, alias) || g.ownsPGWPeer(pdn, other) || g.ownsPGWPeer(pdn, netip.AddrPortFrom(alias.Addr(), 2123)) {
		t.Fatal("warm PDN did not preserve its admitted transport and advertised owner")
	}
}
