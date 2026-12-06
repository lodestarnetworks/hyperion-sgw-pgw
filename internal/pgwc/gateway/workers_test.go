package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/ipam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func TestWorkerPlacementAndOwnerRecovery(t *testing.T) {
	peer := netip.MustParseAddrPort("127.0.0.1:2123")
	ready := []bool{true, true}
	var workers []Worker
	var planes []*fakeUserPlane
	for i := 0; i < 2; i++ {
		prefix := netip.MustParsePrefix(fmt.Sprintf("10.91.%d.0/24", i))
		pool, err := ipam.New(prefix, prefix.Addr().Next(), 8)
		if err != nil {
			t.Fatal(err)
		}
		plane := &fakeUserPlane{}
		planes = append(planes, plane)
		workers = append(workers, Worker{UserIP: netip.MustParseAddr(fmt.Sprintf("10.200.0.%d", 21+i)), Pool: pool, Plane: plane, Admit: func() (func(), bool) { return func() {}, ready[i] }})
	}
	cfg := Config{S5Listen: netip.MustParseAddrPort("127.0.0.1:0"), S5Advertise: peer.Addr(), PGWUUserIP: workers[0].UserIP, AllowedSGW: []netip.Addr{peer.Addr()}, Workers: workers, APN: "lodestartest", ProcedureTimeout: time.Second, SubscriberSalt: []byte("unit-test"), Transport: gtptransport.DefaultConfig()}
	store := session.NewStoreWithLimit(32)
	g, err := New(cfg, store, workers[0].Pool, planes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	create := func(i int) *gtpv2.Message {
		r := makeCreateRequestForAPN(t, peer.Addr(), "lodestartest", 5, uint32(100+i), uint32(200+i))
		id, _ := gtpv2.NewIMSIIE(fmt.Sprintf("00101000000%04d", i))
		r.IEs = gtpv2.UpsertIE(r.IEs, id)
		return g.createSession(context.Background(), peer, r)
	}
	if rsp := create(1); responseCause(t, *rsp) != gtpv2.CauseRequestAccepted || !workers[0].Pool.Prefix().Contains(responsePAA(t, *rsp)) {
		t.Fatal("first admission is outside the first worker")
	}
	if rsp := create(2); responseCause(t, *rsp) != gtpv2.CauseRequestAccepted || !workers[1].Pool.Prefix().Contains(responsePAA(t, *rsp)) {
		t.Fatal("second admission is outside the second worker")
	}
	ready[0] = false
	if rsp := create(3); responseCause(t, *rsp) != gtpv2.CauseRequestAccepted || !workers[1].Pool.Prefix().Contains(responsePAA(t, *rsp)) {
		t.Fatal("new admission placed on unavailable worker")
	}
	ready[1] = false
	if rsp := create(4); responseCause(t, *rsp) == gtpv2.CauseRequestAccepted {
		t.Fatal("new admission accepted while both workers unavailable")
	}
	if len(g.Sessions()) != 3 {
		t.Fatal("unavailable worker altered existing sessions")
	}
	// Replay after CP cold restart uses durable owner IP and lease prefix, never admission order.
	restored := session.NewStoreWithLimit(32)
	if err := restored.Restore(store.Snapshot()); err != nil {
		t.Fatal(err)
	}
	second, err := New(cfg, restored, workers[0].Pool, planes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if n, err := second.ReconcileWorker(context.Background(), workers[0].UserIP); err != nil || n != 1 {
		t.Fatalf("worker-only replay: %d, %v", n, err)
	}
	if n, _, _ := planes[0].counts(); n != 2 {
		t.Fatalf("first worker establishments = %d", n)
	}
	if n, _, _ := planes[1].counts(); n != 2 {
		t.Fatalf("unrelated worker was replayed: %d", n)
	}
}
