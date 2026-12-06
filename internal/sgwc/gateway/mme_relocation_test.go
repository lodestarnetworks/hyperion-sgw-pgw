package gateway

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// The relocation tests move one UE's S11 context (the delete-session test
// PDNs: internet on EBI 5, ims on EBI 6) from an old to a new MME, both in
// allowed_mme, and keep a third address outside it.
var (
	relocationOldMME   = netip.MustParseAddr("127.87.0.9")
	relocationNewMME   = netip.MustParseAddr("127.87.0.10")
	relocationStrayMME = netip.MustParseAddr("127.87.0.11")
	relocationENodeB   = gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0005, IPv4: netip.MustParseAddr("127.87.0.20")}
	relocationSender   = gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: relocationNewMMETEID, IPv4: relocationNewMME}
)

const (
	relocationNewMMETEID   uint32 = 0x0900
	relocationDedicatedEBI uint8  = 7
)

// scriptedMME answers SGW-initiated S11 requests. hold makes it sit on one
// message type until released, which puts a procedure in flight.
type scriptedMME struct {
	mu       sync.Mutex
	ddnCause uint8
	holds    map[uint8]chan struct{}
	received []gtpv2.Message
}

func newScriptedMME() *scriptedMME {
	return &scriptedMME{ddnCause: gtpv2.CauseRequestAccepted, holds: make(map[uint8]chan struct{})}
}

func (m *scriptedMME) hold(messageType uint8) (release func()) {
	gate := make(chan struct{})
	m.mu.Lock()
	m.holds[messageType] = gate
	m.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { close(gate) }) }
}

func (m *scriptedMME) setDDNCause(cause uint8) {
	m.mu.Lock()
	m.ddnCause = cause
	m.mu.Unlock()
}

func (m *scriptedMME) requests(messageType uint8) []gtpv2.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []gtpv2.Message
	for _, request := range m.received {
		if request.Header.MessageType == messageType {
			out = append(out, request.Clone())
		}
	}
	return out
}

func (m *scriptedMME) handle(ctx context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	m.mu.Lock()
	m.received = append(m.received, request.Clone())
	gate := m.holds[request.Header.MessageType]
	ddnCause := m.ddnCause
	m.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	answer := func(messageType uint8, ies ...gtpv2.IE) (*gtpv2.Message, error) {
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: deleteTestS11TEID},
			IEs:    ies,
		}, nil
	}
	accepted := gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)
	switch request.Header.MessageType {
	case gtpv2.MessageDownlinkDataNotification:
		return answer(gtpv2.MessageDownlinkDataNotificationAck, gtpv2.NewCauseIE(ddnCause, 0))
	case gtpv2.MessageCreateBearerRequest:
		ebi, _ := gtpv2.NewEBIIE(relocationDedicatedEBI, 0)
		enodeb, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x2000_0007, IPv4: relocationENodeB.IPv4})
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, accepted, enodeb)
		return answer(gtpv2.MessageCreateBearerResponse, accepted, bearer)
	case gtpv2.MessageUpdateBearerRequest:
		contexts := gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0)
		if len(contexts) != 1 {
			return nil, errors.New("scripted MME: Update Bearer without one bearer context")
		}
		children, err := contexts[0].Children()
		if err != nil {
			return nil, err
		}
		ebi, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		if !ok {
			return nil, errors.New("scripted MME: Update Bearer without EBI")
		}
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, accepted)
		return answer(gtpv2.MessageUpdateBearerResponse, accepted, bearer)
	case gtpv2.MessageDeleteBearerRequest:
		ebi, ok := request.Find(gtpv2.IEEBI, 1)
		if !ok {
			return nil, errors.New("scripted MME: Delete Bearer without a dedicated EBI")
		}
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, accepted)
		return answer(gtpv2.MessageDeleteBearerResponse, accepted, bearer)
	}
	return nil, errors.New("scripted MME: unexpected request")
}

// relocationUserPlane is a fake SGW-U that tolerates concurrent procedures.
type relocationUserPlane struct {
	mu            sync.Mutex
	activations   int
	deactivations int
}

func (*relocationUserPlane) Establish(context.Context, pfcpclient.Establishment) (pfcpclient.Session, error) {
	return pfcpclient.Session{}, errors.New("relocation user plane: unexpected establishment")
}
func (*relocationUserPlane) ActivateDownlink(context.Context, *pfcpclient.Session, pfcpclient.Tunnel) error {
	return nil
}
func (*relocationUserPlane) DeactivateDownlink(context.Context, *pfcpclient.Session) error {
	return nil
}
func (*relocationUserPlane) AddBearer(context.Context, *pfcpclient.Session, pfcpclient.BearerPlan) error {
	return nil
}
func (p *relocationUserPlane) ActivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.activations++
	return nil
}
func (p *relocationUserPlane) SwitchBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, pfcpclient.Tunnel) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.activations++
	return nil
}
func (p *relocationUserPlane) DeactivateBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deactivations++
	return nil
}
func (*relocationUserPlane) UpdateBearerQoS(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs, uint8, uint8, bool, bool, uint64, uint64, ...pfcpclient.Bitrate) error {
	return nil
}
func (*relocationUserPlane) RemoveBearer(context.Context, *pfcpclient.Session, pfcpclient.RuleIDs) error {
	return nil
}
func (*relocationUserPlane) Delete(context.Context, pfcpclient.Session) error {
	return nil
}

func (p *relocationUserPlane) counts() (activations, deactivations int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.activations, p.deactivations
}

type relocationHarness struct {
	gateway          *Gateway
	store            *session.Store
	up               *relocationUserPlane
	pgw              *deletePGW
	pgwPeer          *gtptransport.Endpoint
	oldMME, newMME   *scriptedMME
	oldPeer, newPeer *gtptransport.Endpoint
	stop             func()
}

// newRelocationHarness runs a real SGW-C over store, with both MMEs on their
// GTP-C port, a scripted PGW-C and a fake SGW-U. stop releases every socket.
func newRelocationHarness(t *testing.T, store *session.Store) *relocationHarness {
	t.Helper()
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = time.Second
	transport.MaxRetransmits = 2
	h := &relocationHarness{
		store: store, up: &relocationUserPlane{}, pgw: &deletePGW{cause: gtpv2.CauseRequestAccepted},
		oldMME: newScriptedMME(), newMME: newScriptedMME(),
	}
	var endpoints []*gtptransport.Endpoint
	closeAll := func() {
		for _, endpoint := range endpoints {
			_ = endpoint.Close()
		}
	}
	listen := func(address netip.AddrPort, handler gtptransport.Handler) *gtptransport.Endpoint {
		endpoint, err := gtptransport.Listen(address, handler, transport)
		if err != nil {
			closeAll()
			t.Fatal(err)
		}
		endpoints = append(endpoints, endpoint)
		return endpoint
	}
	h.pgwPeer = listen(netip.MustParseAddrPort("127.87.0.2:0"), h.pgw.handle)
	h.oldPeer = listen(netip.AddrPortFrom(relocationOldMME, gtpControlPort), h.oldMME.handle)
	h.newPeer = listen(netip.AddrPortFrom(relocationNewMME, gtpControlPort), h.newMME.handle)
	gateway, err := New(Config{
		S11Listen: netip.MustParseAddrPort("127.87.0.1:0"), S11Advertise: netip.MustParseAddr("127.87.0.1"),
		S5Listen: netip.MustParseAddrPort("127.87.0.3:0"), S5Advertise: netip.MustParseAddr("127.87.0.3"),
		PGWControl:   h.pgwPeer.LocalAddr(),
		SGWUAccessIP: netip.MustParseAddr("127.87.0.4"), SGWUCoreIP: netip.MustParseAddr("127.87.0.5"),
		AllowedMME:      []netip.Addr{relocationOldMME, relocationNewMME},
		RecoveryCounter: 1, ProcedureTimeout: 4 * time.Second, BearerProcedureTimeout: 4 * time.Second,
		SubscriberSalt: []byte("mme-relocation-test"), Transport: transport,
	}, store, h.up)
	if err != nil {
		closeAll()
		t.Fatal(err)
	}
	h.gateway = gateway
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	for _, serve := range []func(context.Context) error{h.pgwPeer.Serve, h.oldPeer.Serve, h.newPeer.Serve, gateway.Serve} {
		running.Add(1)
		go func() {
			defer running.Done()
			_ = serve(ctx)
		}()
	}
	var once sync.Once
	h.stop = func() {
		once.Do(func() {
			cancel()
			closeAll()
			_ = gateway.Close()
			running.Wait()
		})
	}
	t.Cleanup(h.stop)
	return h
}

// relocationSessions gives the old MME one UE with a PDN per APN on one S11
// context, idle when asked (ready for a DDN).
func relocationSessions(t *testing.T, store *session.Store, idle bool, apns ...string) *session.Store {
	t.Helper()
	for index, apn := range apns {
		createDeleteTestSession(t, store, relocationOldMME, apn, uint32(index))
	}
	if !idle {
		return store
	}
	for _, current := range store.FindAllByS11TEID(deleteTestS11TEID) {
		if _, err := store.Update(current.ID, current.Revision, func(candidate *session.Session) error {
			candidate.State = session.StateIdle
			for ebi, bearer := range candidate.Bearers {
				bearer.State = session.BearerIdle
				bearer.ENBUser = session.FTEID{}
				candidate.Bearers[ebi] = bearer
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	return store
}

type relocationResult struct {
	response gtpv2.Message
	err      error
}

func (h *relocationHarness) modify(from *gtptransport.Endpoint, request gtpv2.Message) relocationResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	response, err := from.Do(ctx, h.gateway.S11Addr(), request)
	return relocationResult{response: response, err: err}
}

func (h *relocationHarness) fromPGW(request gtpv2.Message) relocationResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	response, err := h.pgwPeer.Do(ctx, h.gateway.S5Addr(), request)
	return relocationResult{response: response, err: err}
}

func (r relocationResult) cause(t *testing.T, messageType uint8, teid uint32) uint8 {
	t.Helper()
	if r.err != nil {
		t.Fatalf("transaction failed: %v", r.err)
	}
	if r.response.Header.MessageType != messageType || r.response.Header.TEID != teid {
		t.Fatalf("response type %d TEID %#x, want type %d TEID %#x", r.response.Header.MessageType, r.response.Header.TEID, messageType, teid)
	}
	cause, err := messageCause(r.response)
	if err != nil {
		t.Fatal(err)
	}
	return cause
}

func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// assertS11Owner checks the MME control F-TEID of every PDN on the S11
// context, and its revision when revision is not zero.
func assertS11Owner(t *testing.T, store *session.Store, want session.FTEID, revision uint64) {
	t.Helper()
	contexts := store.FindAllByS11TEID(deleteTestS11TEID)
	if len(contexts) == 0 {
		t.Fatal("the S11 context disappeared")
	}
	for _, current := range contexts {
		if current.MMEControl != want || revision != 0 && current.Revision != revision {
			t.Fatalf("%s: MME %+v revision %d, want %+v revision %d", current.APN, current.MMEControl, current.Revision, want, revision)
		}
	}
}

var (
	oldMMEControl = session.FTEID{TEID: deleteTestMMETEID, IP: relocationOldMME}
	newMMEControl = session.FTEID{TEID: relocationNewMMETEID, IP: relocationNewMME}
)

func ddnEBI(t *testing.T, request gtpv2.Message) uint8 {
	t.Helper()
	ie, ok := request.Find(gtpv2.IEEBI, 0)
	if !ok {
		t.Fatal("DDN without EBI")
	}
	ebi, err := ie.EBI()
	if err != nil {
		t.Fatal(err)
	}
	return ebi
}

// TS 29.274 clause 7.2.7 and TS 23.401 clause 5.3.3.1: an idle-mode TAU with
// MME change ends with a Modify Bearer from the new MME carrying its Sender
// F-TEID. Every PDN of the UE moves to it, the response goes to its TEID, and
// the old MME loses the context.
func TestModifyBearerFromNewMMEMovesTheS11Context(t *testing.T) {
	h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), false, "internet", "ims"))
	tau := modifyRequest(&relocationSender, modifyContext(t, 5, nil), modifyContext(t, 6, nil))
	if cause := h.modify(h.newPeer, tau).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("TAU with MME change cause=%d, want accepted", cause)
	}
	assertS11Owner(t, h.store, newMMEControl, 2)
	if activations, _ := h.up.counts(); activations != 0 || len(h.pgw.received()) != 0 {
		t.Fatal("an idle-mode TAU touched the user plane or the PGW")
	}
	if counters := h.gateway.Counters(); counters.MMERelocations != 1 || counters.ModifyAccepted != 1 {
		t.Fatalf("counters relocations=%d accepted=%d, want 1 and 1", counters.MMERelocations, counters.ModifyAccepted)
	}

	// The old MME no longer owns the context and does not learn the new TEID.
	stale := modifyRequest(nil, modifyContext(t, 5, nil))
	if cause := h.modify(h.oldPeer, stale).cause(t, gtpv2.MessageModifyBearerResponse, 0); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("old MME Modify Bearer cause=%d, want context not found", cause)
	}
	if cause := h.modify(h.oldPeer, deleteRequest(5, 0x08)).cause(t, gtpv2.MessageDeleteSessionResponse, 0); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("old MME Delete Session cause=%d, want context not found", cause)
	}
	// The new MME is now the owner; repeating its F-TEID is not a relocation.
	owner := modifyRequest(&relocationSender, modifyContext(t, 5, nil))
	if cause := h.modify(h.newPeer, owner).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("owner Modify Bearer cause=%d, want accepted", cause)
	}
	assertS11Owner(t, h.store, newMMEControl, 2)

	// A TAU back to the old MME moves the context back.
	back := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: deleteTestMMETEID, IPv4: relocationOldMME}
	if cause := h.modify(h.oldPeer, modifyRequest(&back, modifyContext(t, 5, nil))).cause(t, gtpv2.MessageModifyBearerResponse, deleteTestMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("TAU back cause=%d, want accepted", cause)
	}
	assertS11Owner(t, h.store, oldMMEControl, 3)
	if got := h.gateway.Counters().MMERelocations; got != 2 {
		t.Fatalf("relocations=%d, want 2", got)
	}
}

// An S1 handover with MME change switches S1-U in the same Modify Bearer.
// The tunnel switch and the relocation become durable in one step.
func TestS1HandoverWithMMEChangeCommitsOnce(t *testing.T) {
	h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), false, "internet", "ims"))
	handover := modifyRequest(&relocationSender, modifyContext(t, 5, &relocationENodeB), modifyContext(t, 6, nil))
	if cause := h.modify(h.newPeer, handover).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("handover cause=%d, want accepted", cause)
	}
	assertS11Owner(t, h.store, newMMEControl, 2)
	internet, ok := h.store.FindByOwner(h.store.FindAllByS11TEID(deleteTestS11TEID)[0].SubscriberKey, "internet")
	if !ok || internet.Bearers[5].ENBUser != (session.FTEID{TEID: relocationENodeB.TEID, IP: relocationENodeB.IPv4}) || internet.Bearers[5].State != session.BearerActive {
		t.Fatalf("S1-U switch not recorded with the relocation: %+v", internet.Bearers[5])
	}
	if got := len(h.pgw.received()); got != 1 {
		t.Fatalf("PGW received %d Modify Bearers, want one for the switched PDN", got)
	}
	if activations, _ := h.up.counts(); activations != 1 {
		t.Fatalf("SGW-U activations=%d, want 1", activations)
	}
}

func TestModifyBearerRelocationRefusals(t *testing.T) {
	newMME := relocationNewMME.As4()
	zeroTEID := gtpv2.IE{Type: gtpv2.IEFTEID, Value: []byte{0x80 | gtpv2.InterfaceS11MMEGTPC, 0, 0, 0, 0, newMME[0], newMME[1], newMME[2], newMME[3]}}
	for _, tc := range []struct {
		name     string
		peer     netip.Addr
		sender   *gtpv2.FTEID
		senderIE *gtpv2.IE
		cause    uint8
	}{
		{name: "Sender F-TEID names another address than the request source", peer: relocationOldMME, sender: &relocationSender, cause: gtpv2.CauseMandatoryIEIncorrect},
		{name: "MME outside allowed_mme", peer: relocationStrayMME, cause: gtpv2.CauseContextNotFound,
			sender: &gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS11MMEGTPC, TEID: 0x0901, IPv4: relocationStrayMME}},
		{name: "Sender F-TEID with TEID zero", peer: relocationNewMME, senderIE: &zeroTEID, cause: gtpv2.CauseMandatoryIEIncorrect},
		{name: "another MME without a Sender F-TEID", peer: relocationNewMME, cause: gtpv2.CauseContextNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), false, "internet", "ims"))
			request := modifyRequest(tc.sender, modifyContext(t, 5, &relocationENodeB), modifyContext(t, 6, nil))
			if tc.senderIE != nil {
				request.IEs = append(request.IEs, *tc.senderIE)
			}
			response := h.gateway.modifyBearer(context.Background(), netip.AddrPortFrom(tc.peer, gtpControlPort), request)
			if cause := modifyResponseCause(t, response, 0); cause != tc.cause {
				t.Fatalf("cause=%d, want %d", cause, tc.cause)
			}
			assertS11Owner(t, h.store, oldMMEControl, 1)
			if activations, _ := h.up.counts(); activations != 0 || len(h.pgw.received()) != 0 || h.gateway.Counters().MMERelocations != 0 {
				t.Fatal("a refused relocation reached the SGW-U or the PGW")
			}
		})
	}
}

type relocationRefusingPersister struct{}

func (relocationRefusingPersister) Commit(_, _ *session.Session) error { return nil }
func (relocationRefusingPersister) CommitRelocation(_, _ []session.Session) error {
	return errors.New("synthetic journal failure")
}

// A Modify Bearer that cannot complete leaves the S11 context with the old
// MME and undoes its S1-U changes.
func TestMMERelocationFailureKeepsTheOldMME(t *testing.T) {
	t.Run("PGW rejects the S5 Modify Bearer", func(t *testing.T) {
		h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), false, "internet", "ims"))
		h.pgw.mu.Lock()
		h.pgw.modifyCause = gtpv2.CauseSystemFailure
		h.pgw.mu.Unlock()
		handover := modifyRequest(&relocationSender, modifyContext(t, 5, &relocationENodeB), modifyContext(t, 6, nil))
		if cause := h.modify(h.newPeer, handover).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseSystemFailure {
			t.Fatalf("cause=%d, want the PGW's system failure", cause)
		}
		assertS11Owner(t, h.store, oldMMEControl, 1)
		if activations, deactivations := h.up.counts(); activations != 1 || deactivations != 1 {
			t.Fatalf("SGW-U activations=%d deactivations=%d, want the switch and its rollback", activations, deactivations)
		}
	})
	t.Run("journal cannot record the relocation", func(t *testing.T) {
		store := relocationSessions(t, session.NewStoreWithPersister(10, relocationRefusingPersister{}), false, "internet", "ims")
		h := newRelocationHarness(t, store)
		handover := modifyRequest(&relocationSender, modifyContext(t, 5, &relocationENodeB), modifyContext(t, 6, nil))
		if cause := h.modify(h.newPeer, handover).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseSystemFailure {
			t.Fatalf("cause=%d, want system failure", cause)
		}
		assertS11Owner(t, h.store, oldMMEControl, 1)
		if activations, deactivations := h.up.counts(); activations != 1 || deactivations != 1 {
			t.Fatalf("SGW-U activations=%d deactivations=%d, want the switch and its rollback", activations, deactivations)
		}
	})
}

// The relocation is durable: after a crash (the format 2 record is replayed)
// or a clean stop (the record was folded into snapshots), the restarted SGW-C
// sends DDNs to the new MME and refuses the old one.
func TestMMERelocationSurvivesRestart(t *testing.T) {
	for _, tc := range []struct {
		name           string
		clean          bool
		relocationRecs uint64
	}{
		{name: "crash", clean: false, relocationRecs: 1},
		{name: "clean stop", clean: true, relocationRecs: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The journal refuses a group- or world-writable directory.
			directory := t.TempDir()
			if err := os.Chmod(directory, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(directory, "sgwc.wal")
			identity := []byte("sgwc=mme-relocation-restart")
			log, _, err := session.OpenWAL(path, 1<<20, identity, 1)
			if err != nil {
				t.Fatal(err)
			}
			if err := log.Start(); err != nil {
				t.Fatal(err)
			}
			store := relocationSessions(t, session.NewStoreWithPersister(100, log), true, "internet", "ims")
			other, err := store.Create(session.Session{
				SubscriberKey: "another-subscriber", APN: "internet", State: session.StateActive,
				MMEControl:      session.FTEID{TEID: 0x0700, IP: relocationOldMME},
				S11Control:      session.FTEID{TEID: 0x0202, IP: netip.MustParseAddr("127.87.0.1")},
				S5Control:       session.FTEID{TEID: 0x0250, IP: netip.MustParseAddr("127.87.0.3")},
				PGWControl:      session.FTEID{TEID: 0x0350, IP: netip.MustParseAddr("127.87.0.2")},
				PFCPControlSEID: 0x0450, PFCPUserSEID: 0x0550,
				Bearers: map[uint8]session.Bearer{5: {
					EBI: 5, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
					SGWUAccess: session.FTEID{TEID: 0x0650, IP: netip.MustParseAddr("127.87.0.4")},
					SGWUCore:   session.FTEID{TEID: 0x0651, IP: netip.MustParseAddr("127.87.0.5")},
					PGWUser:    session.FTEID{TEID: 0x0850, IP: netip.MustParseAddr("127.87.0.6")},
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			h := newRelocationHarness(t, store)
			tau := modifyRequest(&relocationSender, modifyContext(t, 5, nil), modifyContext(t, 6, nil))
			if cause := h.modify(h.newPeer, tau).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("TAU with MME change cause=%d, want accepted", cause)
			}
			h.stop()
			replay := path
			if !tc.clean {
				// After SIGKILL the journal holds what was fsynced, and the
				// clean-stop rewrite never ran.
				crashed, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				replay = filepath.Join(directory, "crashed.wal")
				if err := os.WriteFile(replay, crashed, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}

			reopened, recovered, err := session.OpenWAL(replay, 1<<20, identity, 1)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = reopened.Close() })
			if got := reopened.Stats().ExtendedRecords; got != tc.relocationRecs {
				t.Fatalf("replayed journal holds %d relocation records, want %d", got, tc.relocationRecs)
			}
			if err := reopened.Start(); err != nil {
				t.Fatal(err)
			}
			restored := session.NewStoreWithPersister(100, reopened)
			if err := restored.Restore(recovered); err != nil {
				t.Fatal(err)
			}
			assertS11Owner(t, restored, newMMEControl, 0)
			if got, ok := restored.Find(other.ID); !ok || got.MMEControl != other.MMEControl {
				t.Fatalf("another UE's context moved: %+v", got)
			}

			h = newRelocationHarness(t, restored)
			if err := h.gateway.HandleDownlinkReport(context.Background(), pfcpclient.DownlinkReport{CPSEID: 0x0400, PDRID: 2}); err != nil {
				t.Fatalf("DDN after restart: %v", err)
			}
			ddns := h.newMME.requests(gtpv2.MessageDownlinkDataNotification)
			if len(ddns) != 1 || len(h.oldMME.requests(gtpv2.MessageDownlinkDataNotification)) != 0 {
				t.Fatalf("DDNs after restart: new MME %d, old MME %d; want 1 and 0", len(ddns), len(h.oldMME.requests(gtpv2.MessageDownlinkDataNotification)))
			}
			if ddns[0].Header.TEID != relocationNewMMETEID {
				t.Fatalf("DDN after restart addressed to TEID %#x, want %#x", ddns[0].Header.TEID, relocationNewMMETEID)
			}
			stale := modifyRequest(nil, modifyContext(t, 5, nil))
			if cause := h.modify(h.oldPeer, stale).cause(t, gtpv2.MessageModifyBearerResponse, 0); cause != gtpv2.CauseContextNotFound {
				t.Fatalf("old MME after restart cause=%d, want context not found", cause)
			}
			service := modifyRequest(nil, modifyContext(t, 5, &relocationENodeB))
			if cause := h.modify(h.newPeer, service).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("service request through the new MME cause=%d, want accepted", cause)
			}
		})
	}
}

// A DDN in flight to the old MME holds the session. The relocating Modify
// Bearer waits for it, then the SGW-C re-sends a DDN that is still waiting for
// a user plane to the new MME only (TS 23.401 clause 5.3.4.3).
func TestMMERelocationWaitsForInFlightDDNAndResendsIt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		oldCause uint8
		resend   bool
	}{
		{name: "old MME accepted the DDN", oldCause: gtpv2.CauseRequestAccepted, resend: true},
		{name: "old MME deferred it during the TAU", oldCause: gtpv2.CauseTemporarilyRejectedHandover, resend: true},
		{name: "old MME refused it", oldCause: gtpv2.CauseSystemFailure, resend: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), true, "internet", "ims"))
			h.oldMME.setDDNCause(tc.oldCause)
			release := h.oldMME.hold(gtpv2.MessageDownlinkDataNotification)
			defer release()
			notified := make(chan error, 1)
			go func() {
				notified <- h.gateway.HandleDownlinkReport(context.Background(), pfcpclient.DownlinkReport{CPSEID: 0x0400, PDRID: 2})
			}()
			eventually(t, "the DDN at the old MME", func() bool {
				return len(h.oldMME.requests(gtpv2.MessageDownlinkDataNotification)) == 1
			})

			tau := modifyRequest(&relocationSender, modifyContext(t, 5, nil), modifyContext(t, 6, nil))
			modified := make(chan relocationResult, 1)
			go func() { modified <- h.modify(h.newPeer, tau) }()
			eventually(t, "the Modify Bearer at the SGW-C", func() bool { return h.gateway.Counters().ModifyRequests == 1 })
			select {
			case <-modified:
				t.Fatal("the relocation overtook the DDN in flight to the old MME")
			case <-time.After(100 * time.Millisecond):
			}
			assertS11Owner(t, h.store, oldMMEControl, 0)

			release()
			if err := <-notified; (err == nil) != (tc.oldCause != gtpv2.CauseSystemFailure) {
				t.Fatalf("DDN to the old MME error = %v", err)
			}
			if cause := (<-modified).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("TAU with MME change cause=%d, want accepted", cause)
			}
			assertS11Owner(t, h.store, newMMEControl, 0)
			if tc.resend {
				eventually(t, "the DDN re-sent to the new MME", func() bool {
					return len(h.newMME.requests(gtpv2.MessageDownlinkDataNotification)) == 1
				})
				resent := h.newMME.requests(gtpv2.MessageDownlinkDataNotification)[0]
				if resent.Header.TEID != relocationNewMMETEID || ddnEBI(t, resent) != 5 {
					t.Fatalf("re-sent DDN TEID %#x EBI %d, want %#x and 5", resent.Header.TEID, ddnEBI(t, resent), relocationNewMMETEID)
				}
			} else {
				time.Sleep(200 * time.Millisecond)
				if got := len(h.newMME.requests(gtpv2.MessageDownlinkDataNotification)); got != 0 {
					t.Fatalf("new MME received %d DDNs for a request the old MME refused", got)
				}
			}
			if got := len(h.oldMME.requests(gtpv2.MessageDownlinkDataNotification)); got != 1 {
				t.Fatalf("old MME received %d DDNs, want only the original", got)
			}

			// Equal-priority data on another PDN shares the paging episode.
			// If the old MME refused the original request there is no episode.
			before := len(h.newMME.requests(gtpv2.MessageDownlinkDataNotification))
			throttled := h.gateway.Counters().DDNThrottled
			if err := h.gateway.HandleDownlinkReport(context.Background(), pfcpclient.DownlinkReport{CPSEID: 0x0401, PDRID: 2}); err != nil {
				t.Fatalf("DDN after relocation: %v", err)
			}
			ddns := h.newMME.requests(gtpv2.MessageDownlinkDataNotification)
			if tc.resend {
				if len(ddns) != before || h.gateway.Counters().DDNThrottled != throttled+1 {
					t.Fatalf("second PDN started a duplicate paging episode at the new MME")
				}
			} else if len(ddns) != before+1 || ddnEBI(t, ddns[len(ddns)-1]) != 6 || ddns[len(ddns)-1].Header.TEID != relocationNewMMETEID {
				t.Fatalf("DDN after relocation did not reach the new MME for EBI 6: %d DDNs", len(ddns))
			}
		})
	}
}

func relocationCreateBearerRequest() gtpv2.Message {
	linked, _ := gtpv2.NewEBIIE(6, 0)
	pgwUser, _ := gtpv2.NewFTEIDIE(1, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 0x0807, IPv4: netip.MustParseAddr("127.87.0.6")})
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 1, 2, 8_000_000, 12_000_000, 3_000_000, 4_000_000)
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0,
		gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}},
		gtpv2.IE{Type: gtpv2.IEBearerTFT, Value: []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}},
		pgwUser, qos,
	)
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: deleteTestS5Base + 1},
		IEs:    []gtpv2.IE{linked, bearer},
	}
}

// A dedicated bearer setup in flight to the old MME holds the UE. The
// relocating Modify Bearer waits for it, carries the new bearer to the new
// MME, and every later Update, Delete and Create Bearer goes to the new MME.
func TestMMERelocationWaitsForInFlightBearerProcedure(t *testing.T) {
	h := newRelocationHarness(t, relocationSessions(t, session.NewStore(), false, "internet", "ims"))
	release := h.oldMME.hold(gtpv2.MessageCreateBearerRequest)
	defer release()
	created := make(chan relocationResult, 1)
	go func() { created <- h.fromPGW(relocationCreateBearerRequest()) }()
	eventually(t, "the Create Bearer at the old MME", func() bool {
		return len(h.oldMME.requests(gtpv2.MessageCreateBearerRequest)) == 1
	})

	tau := modifyRequest(&relocationSender, modifyContext(t, 5, nil), modifyContext(t, 6, nil))
	modified := make(chan relocationResult, 1)
	go func() { modified <- h.modify(h.newPeer, tau) }()
	eventually(t, "the Modify Bearer at the SGW-C", func() bool { return h.gateway.Counters().ModifyRequests == 1 })
	select {
	case <-modified:
		t.Fatal("the relocation overtook the bearer procedure in flight to the old MME")
	case <-time.After(100 * time.Millisecond):
	}
	assertS11Owner(t, h.store, oldMMEControl, 0)

	release()
	if cause := (<-created).cause(t, gtpv2.MessageCreateBearerResponse, deleteTestPGWBase+1); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Create Bearer cause=%d, want accepted", cause)
	}
	if cause := (<-modified).cause(t, gtpv2.MessageModifyBearerResponse, relocationNewMMETEID); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("TAU with MME change cause=%d, want accepted", cause)
	}
	assertS11Owner(t, h.store, newMMEControl, 0)
	ims, ok := h.store.FindBySubscriberAndEBI(h.store.FindAllByS11TEID(deleteTestS11TEID)[0].SubscriberKey, relocationDedicatedEBI)
	if !ok || ims.APN != "ims" || ims.MMEControl != newMMEControl {
		t.Fatalf("dedicated bearer missing from the relocated context: %+v", ims)
	}

	toNewMME := func(messageType uint8) {
		t.Helper()
		toNew, toOld := h.newMME.requests(messageType), h.oldMME.requests(messageType)
		if len(toNew) != 1 || toNew[0].Header.TEID != relocationNewMMETEID {
			t.Fatalf("message type %d after relocation: %d at the new MME, want one addressed to TEID %#x", messageType, len(toNew), relocationNewMMETEID)
		}
		if messageType != gtpv2.MessageCreateBearerRequest && len(toOld) != 0 || messageType == gtpv2.MessageCreateBearerRequest && len(toOld) != 1 {
			t.Fatalf("message type %d after relocation also reached the old MME (%d)", messageType, len(toOld))
		}
	}
	ebi, _ := gtpv2.NewEBIIE(relocationDedicatedEBI, 0)
	updateContext, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi)
	updateBearer := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageUpdateBearerRequest, TEID: deleteTestS5Base + 1},
		IEs:    []gtpv2.IE{updateContext},
	}
	if cause := h.fromPGW(updateBearer).cause(t, gtpv2.MessageUpdateBearerResponse, deleteTestPGWBase+1); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Update Bearer cause=%d, want accepted", cause)
	}
	toNewMME(gtpv2.MessageUpdateBearerRequest)

	dedicated, _ := gtpv2.NewEBIIE(relocationDedicatedEBI, 1)
	deleteBearer := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteBearerRequest, TEID: deleteTestS5Base + 1},
		IEs:    []gtpv2.IE{dedicated},
	}
	if cause := h.fromPGW(deleteBearer).cause(t, gtpv2.MessageDeleteBearerResponse, deleteTestPGWBase+1); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Delete Bearer cause=%d, want accepted", cause)
	}
	toNewMME(gtpv2.MessageDeleteBearerRequest)
	if _, still := h.store.FindBySubscriberAndEBI(ims.SubscriberKey, relocationDedicatedEBI); still {
		t.Fatal("dedicated bearer survived its deletion through the new MME")
	}

	if cause := h.fromPGW(relocationCreateBearerRequest()).cause(t, gtpv2.MessageCreateBearerResponse, deleteTestPGWBase+1); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("Create Bearer after relocation cause=%d, want accepted", cause)
	}
	toNewMME(gtpv2.MessageCreateBearerRequest)
}

func (*relocationUserPlane) DropBufferedPackets(context.Context, pfcpclient.Session) error {
	return nil
}
