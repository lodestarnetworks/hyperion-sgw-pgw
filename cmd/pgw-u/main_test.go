package main

import (
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/dataplane"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwu/rules"
)

func TestBuildUEPoolsPreservesEveryAPNRange(t *testing.T) {
	value := config.PGWU{UEPools: []config.PGWUUEPool{
		{APN: "internet", UEPoolPrefix: "10.45.0.0/16", UEGateway: "10.45.0.1"},
		{APN: "ims", UEPoolPrefix: "10.46.0.0/16", UEGateway: "10.46.0.1"},
	}}
	pools, err := buildUEPools(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(pools) != 2 || pools[0].Prefix != netip.MustParsePrefix("10.45.0.0/16") ||
		pools[1].Prefix != netip.MustParsePrefix("10.46.0.0/16") || pools[1].Gateway != netip.MustParseAddr("10.46.0.1") {
		t.Fatalf("built UE pools = %#v", pools)
	}
}

func TestBuildUEPoolsRejectsMalformedAddressing(t *testing.T) {
	value := config.PGWU{UEPools: []config.PGWUUEPool{{
		APN: "internet", UEPoolPrefix: "not-a-prefix", UEGateway: "10.45.0.1",
	}}}
	if _, err := buildUEPools(value); err == nil {
		t.Fatal("malformed UE pool was accepted")
	}
}

// TestEPDGPeersPassThePGWUPeerChecks: S2b-U tunnels terminate on the PGW-U
// (TS 23.402 clause 7). Session admission, which also decides what the eBPF
// fast path may carry, and the per-packet allowlist both use AccessPeers.
func TestEPDGPeersPassThePGWUPeerChecks(t *testing.T) {
	value := config.PGWU{AllowedSGWU: []string{"10.200.50.1"}, AllowedEPDGU: []string{"10.200.51.1"}}
	peers, err := value.AccessPeers()
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddr("10.200.50.2")
	ownership := dataplane.PortableOwnership{
		IPv4: netip.MustParsePrefix("10.45.0.0/16"), Gateway: netip.MustParseAddr("10.45.0.1"), Local: local, Peers: peers,
	}
	session := rules.Session{
		UEIPv4: netip.MustParseAddr("10.45.0.9"),
		Local:  rules.Tunnel{TEID: 1, IP: local}, Remote: rules.Tunnel{TEID: 2, IP: netip.MustParseAddr("10.200.51.1")},
	}
	if err := ownership.Apply(nil, &session); err != nil {
		t.Fatalf("S2b session refused: %v", err)
	}
	session.Remote.IP = netip.MustParseAddr("10.200.52.1")
	if err := ownership.Apply(nil, &session); err == nil {
		t.Fatal("session towards an unknown peer admitted")
	}
}
