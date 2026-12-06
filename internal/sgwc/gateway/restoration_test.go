package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// A zero-TEID Create Session clears every PDN of the IMSI, here two with
// different EBIs, and deletes each at its PGW so no address leaks there.
func TestInitialAttachPurgesStaleContextAtPGW(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	if err := h.gateway.purgeForInitialAttach(context.Background(), h.mme, "delete-session-subscriber"); err != nil {
		t.Fatal(err)
	}
	if h.store.Count() != 0 || h.up.deletes != 2 {
		t.Fatalf("stale PDNs kept: SGW-C=%d SGW-U deletes=%d", h.store.Count(), h.up.deletes)
	}
	requests := h.pgw.received()
	if len(requests) != 2 {
		t.Fatalf("PGW received %d requests, want 2 Delete Session", len(requests))
	}
	seen := map[uint32]uint8{}
	for _, request := range requests {
		ebiIE, ok := request.Find(gtpv2.IEEBI, 0)
		ebi, err := ebiIE.EBI()
		if request.Header.MessageType != gtpv2.MessageDeleteSessionRequest || !ok || err != nil {
			t.Fatalf("unexpected PGW request: %+v", request)
		}
		seen[request.Header.TEID] = ebi
	}
	if seen[deleteTestPGWBase] != 5 || seen[deleteTestPGWBase+1] != 6 {
		t.Fatalf("Delete Session did not name each PDN: %v", seen)
	}
	if got := h.gateway.Counters(); got.CreateReplacements != 2 || got.DeletePGWFailures != 0 {
		t.Fatalf("unexpected counters: %+v", got)
	}
}

// A PGW that is down does not stop the SGW from clearing its own stale state.
func TestInitialAttachPurgeSurvivesSilentPGW(t *testing.T) {
	h := newDeleteHarness(t, 0, "internet")
	if err := h.gateway.purgeForInitialAttach(context.Background(), h.mme, "delete-session-subscriber"); err != nil {
		t.Fatal(err)
	}
	if h.store.Count() != 0 || h.gateway.Counters().DeletePGWFailures != 1 {
		t.Fatalf("SGW kept stale state or hid the PGW failure: count=%d %+v", h.store.Count(), h.gateway.Counters())
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func recoveryRequest(counter uint8) gtpv2.Message {
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerRequest},
		IEs:    []gtpv2.IE{gtpv2.NewRecoveryIE(counter)},
	}
}

// An MME restart purges the SGW's PDNs and then deletes each at the PGW, so
// the PGW releases the UE addresses and Gx sessions.
func TestMMERestartDeletesPurgedPDNsAtPGW(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	ctx := context.Background()
	for _, counter := range []uint8{1, 2} {
		if err := h.gateway.observeRecovery(ctx, 0, h.mme, recoveryRequest(counter)); err != nil {
			t.Fatal(err)
		}
	}
	if h.store.Count() != 0 {
		t.Fatalf("MME restart left %d PDNs", h.store.Count())
	}
	waitFor(t, "PGW Delete Session", func() bool { return h.gateway.Counters().RestartNotifications == 2 })
	for _, request := range h.pgw.received() {
		if request.Header.MessageType != gtpv2.MessageDeleteSessionRequest {
			t.Fatalf("PGW got %d, want Delete Session", request.Header.MessageType)
		}
	}
	if got := h.gateway.Counters(); got.PeerRestarts != 1 || got.RestartNotifyFailures != 0 || len(h.pgw.received()) != 2 {
		t.Fatalf("unexpected restart handling: %+v requests=%d", got, len(h.pgw.received()))
	}
}

// A PGW restart purges its PDNs and asks the MME to release each, with cause
// "Reactivation requested" so the UE reconnects.
func TestPGWRestartAsksMMEToReactivatePDNs(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	var mu sync.Mutex
	var deleted []uint8
	mme, err := gtptransport.Listen(h.mme, func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		ebiIE, _ := request.Find(gtpv2.IEEBI, 0)
		ebi, _ := ebiIE.EBI()
		causeIE, _ := request.Find(gtpv2.IECause, 0)
		cause, _ := causeIE.Cause()
		if request.Header.MessageType != gtpv2.MessageDeleteBearerRequest || request.Header.TEID != deleteTestMMETEID || cause.Value != gtpv2.CauseReactivationRequested {
			return nil, fmt.Errorf("unexpected MME request %+v", request)
		}
		mu.Lock()
		deleted = append(deleted, ebi)
		mu.Unlock()
		return successResponse(gtpv2.MessageDeleteBearerResponse, deleteTestS11TEID, 0), nil
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = mme.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	pgw := netip.AddrPortFrom(netip.MustParseAddr("127.86.0.2"), gtpControlPort)
	for _, counter := range []uint8{4, 5} {
		if err := h.gateway.observeRecovery(ctx, 1, pgw, recoveryRequest(counter)); err != nil {
			t.Fatal(err)
		}
	}
	if h.store.Count() != 0 {
		t.Fatalf("PGW restart left %d PDNs", h.store.Count())
	}
	waitFor(t, "MME Delete Bearer", func() bool { return h.gateway.Counters().RestartNotifications == 2 })
	mu.Lock()
	defer mu.Unlock()
	if len(deleted) != 2 || deleted[0]+deleted[1] != 11 {
		t.Fatalf("MME released bearers %v, want default bearers 5 and 6", deleted)
	}
}

func TestS11EchoProbesOnlyMMEsWithSessions(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	h.gateway.config.AllowedMME = append(h.gateway.config.AllowedMME, netip.MustParseAddr("127.86.0.99"))
	peers := h.gateway.s11EchoPeers()
	if len(peers) != 1 || peers[0] != h.mme {
		t.Fatalf("S11 echo peers = %v, want only %v", peers, h.mme)
	}
}

// Mirror of the canary finding on the SGW-C side: a PGW that restarted
// without state reports its new counter in the Create Session Response. The
// SGW-C must purge the PDNs that PGW lost before committing the new one, so a
// later Echo with the same counter leaves the new PDN alone.
func TestPGWRestartInCreateResponsePurgesOnlyOldPDNs(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	ctx := context.Background()
	h.pgw.mu.Lock()
	h.pgw.recovery = 6
	h.pgw.mu.Unlock()
	h.gateway.recovery[peerKey{side: 1, node: netip.MustParseAddr("127.86.0.2")}] = 5

	request := recoveryCreateRequest(h.mme.Addr())
	response := h.gateway.createSession(ctx, h.mme, request)
	causeIE, _ := response.Find(gtpv2.IECause, 0)
	if cause, _ := causeIE.Cause(); cause.Value != gtpv2.CauseRequestAccepted {
		t.Fatalf("create after PGW restart: cause %d", cause.Value)
	}
	sessions := h.store.Snapshot()
	if len(sessions) != 1 || sessions[0].SubscriberKey == "delete-session-subscriber" {
		t.Fatalf("want only the new PDN, got %+v", sessions)
	}
	if got := h.gateway.Counters(); got.PeerRestarts != 1 {
		t.Fatalf("PeerRestarts = %d, want 1", got.PeerRestarts)
	}
	echo := gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse},
		IEs: []gtpv2.IE{gtpv2.NewRecoveryIE(6)}}
	if err := h.gateway.observeRecovery(ctx, 1, netip.AddrPortFrom(netip.MustParseAddr("127.86.0.2"), gtpControlPort), echo); err != nil {
		t.Fatal(err)
	}
	if h.store.Count() != 1 || h.gateway.Counters().PeerRestarts != 1 {
		t.Fatalf("Echo with the already-seen counter purged the new PDN: count=%d", h.store.Count())
	}
}

func recoveryCreateRequest(mmeIP netip.Addr) gtpv2.Message {
	imsi, _ := gtpv2.NewIMSIIE("001010123456789")
	apn, _ := gtpv2.NewAPNIE("internet")
	mme, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: 0x7001, IPv4: mmeIP})
	ebi, _ := gtpv2.NewEBIIE(5, 0)
	qos, _ := gtpv2.NewBearerQoSIE(0, 9, 8)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, qos)
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionRequest},
		IEs:    []gtpv2.IE{imsi, apn, mme, bearer},
	}
}
