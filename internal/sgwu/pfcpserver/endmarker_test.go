package pfcpserver

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	pfcptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pfcp/transport"
	sgwclient "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwu/rules"
)

type sentEndMarker struct {
	upSEID uint64
	farID  uint32
	old    rules.FTEID
}

type recordingObserver struct {
	mu      sync.Mutex
	markers []sentEndMarker
	changed int
}

func (o *recordingObserver) SessionChanged(uint64) { o.mu.Lock(); o.changed++; o.mu.Unlock() }
func (o *recordingObserver) SessionDeleted(uint64) {}
func (o *recordingObserver) SendEndMarker(upSEID uint64, farID uint32, old rules.FTEID) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.markers = append(o.markers, sentEndMarker{upSEID: upSEID, farID: farID, old: old})
}

func (o *recordingObserver) take() []sentEndMarker {
	o.mu.Lock()
	defer o.mu.Unlock()
	markers := o.markers
	o.markers = nil
	return markers
}

// SNDEM on a path switch of a forwarding FAR yields one End Marker for the old
// tunnel after the commit (TS 29.244 clause 5.2.2.3). A plain activation, an
// unchanged tunnel or a FAR that was buffering for an idle UE yields none.
func TestPathSwitchWithSNDEMSendsEndMarkerForOldTunnel(t *testing.T) {
	transport := pfcptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	store := rules.NewStoreWithLimit(10)
	server, err := New(Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		AccessUserIP: netip.MustParseAddr("127.10.0.1"), CoreUserIP: netip.MustParseAddr("127.20.0.1"),
		AllowedCP: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, StartedAt: time.Now().UTC(),
		Transport: transport,
	}, store)
	if err != nil {
		t.Fatal(err)
	}
	observer := &recordingObserver{}
	server.SetSessionObserver(observer)
	client, err := sgwclient.New(sgwclient.Config{
		Listen: netip.MustParseAddrPort("127.0.0.1:0"), Advertise: netip.MustParseAddr("127.0.0.1"),
		Remote: server.LocalAddr(), StartedAt: time.Now().UTC(), Transport: transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = client.Close(); _ = server.Close() })
	go func() { _ = server.Serve(ctx) }()
	go func() { _ = client.Serve(ctx) }()
	operation, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if err := client.Associate(operation); err != nil {
		t.Fatal(err)
	}
	plan := graceTestPlan(5000)
	session, err := client.Establish(operation, plan)
	if err != nil {
		t.Fatal(err)
	}
	oldENB := *plan.AccessRemote
	target := sgwclient.Tunnel{TEID: 0x9001, IP: netip.MustParseAddr("127.10.0.3")}

	if err := client.SwitchBearer(operation, &session, sgwclient.DefaultRuleIDs, target); err != nil {
		t.Fatal(err)
	}
	markers := observer.take()
	want := sentEndMarker{upSEID: session.UPSEID, farID: sgwclient.DefaultRuleIDs.DownlinkFAR, old: rules.FTEID{TEID: oldENB.TEID, IP: oldENB.IP}}
	if len(markers) != 1 || markers[0] != want {
		t.Fatalf("End Markers after path switch = %+v, want [%+v]", markers, want)
	}
	if _, far, ok := store.Lookup(rules.SourceCore, plan.CoreLocal.TEID); !ok || far.OuterHeader == nil || far.OuterHeader.TEID != target.TEID || far.OuterHeader.IP != target.IP {
		t.Fatalf("downlink FAR after path switch = %+v", far)
	}

	// Without SNDEM, or to the same tunnel, there is nothing to end.
	if err := client.ActivateBearer(operation, &session, sgwclient.DefaultRuleIDs, sgwclient.Tunnel{TEID: 0x9002, IP: target.IP}); err != nil {
		t.Fatal(err)
	}
	if err := client.SwitchBearer(operation, &session, sgwclient.DefaultRuleIDs, sgwclient.Tunnel{TEID: 0x9002, IP: target.IP}); err != nil {
		t.Fatal(err)
	}
	if markers := observer.take(); len(markers) != 0 {
		t.Fatalf("End Markers without a path switch = %+v", markers)
	}

	// A buffering FAR (idle UE) had no live downlink path.
	if err := client.DeactivateBearer(operation, &session, sgwclient.DefaultRuleIDs); err != nil {
		t.Fatal(err)
	}
	if err := client.SwitchBearer(operation, &session, sgwclient.DefaultRuleIDs, sgwclient.Tunnel{TEID: 0x9003, IP: target.IP}); err != nil {
		t.Fatal(err)
	}
	if markers := observer.take(); len(markers) != 0 {
		t.Fatalf("End Markers after resuming from idle = %+v", markers)
	}

	// The dedicated bearer's FAR is ended independently.
	dedicated := plan.AdditionalBearers[0]
	if err := client.SwitchBearer(operation, &session, dedicated.Rules, sgwclient.Tunnel{TEID: 0x9015, IP: target.IP}); err != nil {
		t.Fatal(err)
	}
	markers = observer.take()
	if len(markers) != 1 || markers[0].farID != dedicated.Rules.DownlinkFAR || markers[0].old != (rules.FTEID{TEID: dedicated.AccessRemote.TEID, IP: dedicated.AccessRemote.IP}) {
		t.Fatalf("dedicated bearer End Markers = %+v", markers)
	}
}
