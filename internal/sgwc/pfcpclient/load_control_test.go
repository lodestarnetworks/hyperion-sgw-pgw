package pfcpclient_test

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/pfcpserver"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

// TS 29.244 clauses 6.2.3 and 6.2.4: an SGW-U with load control reports its
// load to an SGW-C that announced LOAD, and its overload to one that
// announced OVRL, on session responses; others get neither.
func TestSGWULoadAndOverloadReachTheSGWC(t *testing.T) {
	for _, announce := range []bool{true, false} {
		ctx, cancel := context.WithCancel(context.Background())
		store := rules.NewStoreWithLimit(20)
		server, err := pfcpserver.New(pfcpserver.Config{
			Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
			AccessUserIP: netip.MustParseAddr("127.10.0.1"), CoreUserIP: netip.MustParseAddr("127.20.0.1"),
			AllowedCP: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, StartedAt: time.Unix(1_700_000_000, 0),
			Transport: testTransportConfig(), LoadControl: true,
		}, store)
		if err != nil {
			t.Fatal(err)
		}
		serve(t, ctx, server.Serve)
		client, err := pfcpclient.New(pfcpclient.Config{
			Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
			Remote: server.LocalAddr(), StartedAt: time.Unix(1_700_000_100, 0), Transport: testTransportConfig(),
			LoadControl: announce,
		})
		if err != nil {
			t.Fatal(err)
		}
		serve(t, ctx, client.Serve)
		if err := client.Associate(ctx); err != nil {
			t.Fatal(err)
		}
		var sessions []pfcpclient.Session
		for i := range 18 {
			s, err := client.Establish(ctx, establishment(uint64(100+i), uint32(1000+4*i)))
			if err != nil {
				t.Fatal(err)
			}
			sessions = append(sessions, s)
			got := client.LoadControl()
			if !announce {
				if got.Known || got.Reduction != 0 {
					t.Fatalf("SGW-C without LOAD/OVRL received %+v", got)
				}
				continue
			}
			wantLoad := uint8((i + 1) * 100 / 20 / 5 * 5)
			var wantReduction uint8
			if wantLoad >= 90 {
				wantReduction = (wantLoad - 80) * 5
			}
			if !got.Known || got.Metric != wantLoad || got.Reduction != wantReduction {
				t.Fatalf("after %d of 20 sessions: %+v, want load %d reduction %d", i+1, got, wantLoad, wantReduction)
			}
		}
		if announce {
			if err := client.Delete(ctx, sessions[0]); err != nil {
				t.Fatal(err)
			}
			if got := client.LoadControl(); got.Metric != 85 || got.Reduction != 0 {
				t.Fatalf("after a deletion: %+v", got)
			}
			if metric, reduction := server.LoadControl(); metric != 85 || reduction != 0 {
				t.Fatalf("SGW-U gauges %d %d", metric, reduction)
			}
		}
		cancel()
		client.Close()
		server.Close()
	}
}

func establishment(cpSEID uint64, teid uint32) pfcpclient.Establishment {
	return pfcpclient.Establishment{
		CPSEID: cpSEID, PDNType: 1, QCI: 9, ARP: 8,
		AccessLocal: pfcpclient.Tunnel{TEID: teid, IP: netip.MustParseAddr("127.10.0.1")},
		CoreLocal:   pfcpclient.Tunnel{TEID: teid + 1, IP: netip.MustParseAddr("127.20.0.1")},
		CoreRemote:  pfcpclient.Tunnel{TEID: teid + 2, IP: netip.MustParseAddr("127.30.0.1")},
	}
}
