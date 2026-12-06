package gateway

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

const (
	deleteTestS11TEID  uint32 = 0x0101
	deleteTestMMETEID  uint32 = 0x0100
	deleteTestS5Base   uint32 = 0x0200
	deleteTestPGWBase  uint32 = 0x0300
	deleteTestUserBase uint32 = 0x0600
)

// deletePGW stands in for a PGW-C. It answers Delete Session with a fixed
// cause, or stays silent when the cause is zero. It accepts Create Session,
// adding its restart counter when recovery is set.
type deletePGW struct {
	mu       sync.Mutex
	cause    uint8
	recovery uint8
	requests []gtpv2.Message
	// modifyCause, when set, rejects relayed Modify Bearers with that cause.
	modifyCause uint8
	// modifyCauseFor rejects relayed Modify Bearers for one PDN, by PGW TEID.
	modifyCauseFor map[uint32]uint8
	// changeCauseFor rejects Change Notifications for one PDN, by PGW TEID.
	changeCauseFor map[uint32]uint8
	// resourceCommand, when set, answers Bearer Resource Command.
	resourceCommand func(context.Context, netip.AddrPort, gtpv2.Message) (*gtpv2.Message, error)
	endpoint        *gtptransport.Endpoint
}

// handleChangeNotification accepts a relayed Change Notification and asks the
// MME to stop reporting, so the test can see the Change Reporting Action relayed.
func (p *deletePGW) handleChangeNotification(request gtpv2.Message) *gtpv2.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, request.Clone())
	cause := gtpv2.CauseRequestAccepted
	if refused, ok := p.changeCauseFor[request.Header.TEID]; ok {
		cause = refused
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationResponse, TEID: deleteTestS5Base + request.Header.TEID - deleteTestPGWBase},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(cause, 0), {Type: gtpv2.IEChangeReportingAction, Value: []byte{gtpv2.ChangeReportingStop}}},
	}
}

func (p *deletePGW) handle(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
	if request.Header.MessageType == gtpv2.MessageBearerResourceCommand {
		p.mu.Lock()
		hook := p.resourceCommand
		p.mu.Unlock()
		if hook != nil {
			return hook(ctx, peer, request)
		}
	}
	if request.Header.MessageType == gtpv2.MessageEchoRequest {
		// A live PGW for tests that run S5 path management; no Recovery IE,
		// so Echo never looks like a restart.
		return &gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, MessageType: gtpv2.MessageEchoResponse}}, nil
	}
	if request.Header.MessageType == gtpv2.MessageModifyBearerRequest {
		return p.handleModify(request)
	}
	if request.Header.MessageType == gtpv2.MessageChangeNotificationRequest {
		return p.handleChangeNotification(request), nil
	}
	if request.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest || request.Header.MessageType == gtpv2.MessageUpdatePDNConnectionSetRequest {
		p.mu.Lock()
		p.requests = append(p.requests, request.Clone())
		p.mu.Unlock()
		response := &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: request.Header.MessageType + 1},
			IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)},
		}
		if request.Header.MessageType == gtpv2.MessageUpdatePDNConnectionSetRequest {
			response.Header.TEID = deleteTestS5Base + request.Header.TEID - deleteTestPGWBase
			pgwSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDPGWResponse, gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.86.0.2"), 5))
			response.IEs = append(response.IEs, pgwSet)
		}
		return response, nil
	}
	if request.Header.MessageType == gtpv2.MessageSuspendNotification || request.Header.MessageType == gtpv2.MessageResumeNotification {
		p.mu.Lock()
		p.requests = append(p.requests, request.Clone())
		p.mu.Unlock()
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: request.Header.MessageType + 1, TEID: deleteTestS5Base + request.Header.TEID - deleteTestPGWBase},
			IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)},
		}, nil
	}
	if request.Header.MessageType == gtpv2.MessageCreateSessionRequest {
		return p.handleCreate(request)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, request.Clone())
	if p.cause == 0 {
		return nil, nil
	}
	senderIE, ok := request.Find(gtpv2.IEFTEID, 0)
	if !ok {
		return nil, errors.New("delete PGW: missing Sender F-TEID")
	}
	sender, err := senderIE.FTEID()
	if err != nil {
		return nil, err
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionResponse, TEID: sender.TEID},
		IEs:    []gtpv2.IE{gtpv2.NewCauseIE(p.cause, 0)},
	}, nil
}

// handleCreate accepts a Create Session for a new PDN.
func (p *deletePGW) handleCreate(request gtpv2.Message) (*gtpv2.Message, error) {
	p.mu.Lock()
	p.requests = append(p.requests, request.Clone())
	recovery := p.recovery
	p.mu.Unlock()
	senderIE, ok := request.Find(gtpv2.IEFTEID, 0)
	if !ok {
		return nil, errors.New("create PGW: missing Sender F-TEID")
	}
	sender, err := senderIE.FTEID()
	if err != nil {
		return nil, err
	}
	bearerIE, ok := request.Find(gtpv2.IEBearerContext, 0)
	if !ok {
		return nil, errors.New("create PGW: missing bearer context")
	}
	children, err := bearerIE.Children()
	if err != nil {
		return nil, err
	}
	ebiIE, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
	if !ok {
		return nil, errors.New("create PGW: missing EBI")
	}
	control, _ := gtpv2.NewFTEIDIE(1, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPC, TEID: 0x6001, IPv4: netip.MustParseAddr("127.86.0.2")})
	user, _ := gtpv2.NewFTEIDIE(2, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 0x6101, IPv4: netip.MustParseAddr("127.86.0.6")})
	bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebiIE, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), user)
	ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), control, bearer}
	if recovery != 0 {
		ies = append(ies, gtpv2.NewRecoveryIE(recovery))
	}
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateSessionResponse, TEID: sender.TEID},
		IEs:    ies,
	}, nil
}

// handleModify answers a relayed Modify Bearer for one PDN of the harness.
func (p *deletePGW) handleModify(request gtpv2.Message) (*gtpv2.Message, error) {
	p.mu.Lock()
	p.requests = append(p.requests, request.Clone())
	rejection := p.modifyCause
	if cause, ok := p.modifyCauseFor[request.Header.TEID]; ok {
		rejection = cause
	}
	p.mu.Unlock()
	if rejection != 0 {
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse,
				TEID: deleteTestS5Base + request.Header.TEID - deleteTestPGWBase},
			IEs: []gtpv2.IE{gtpv2.NewCauseIE(rejection, 0)},
		}, nil
	}
	if _, hasSender := request.Find(gtpv2.IEFTEID, 0); hasSender {
		return nil, errors.New("PGW received an MME Sender F-TEID on S5")
	}
	if _, hasRecovery := request.Find(gtpv2.IERecovery, 0); hasRecovery {
		return nil, errors.New("PGW received a relayed Recovery IE")
	}
	ies := []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)}
	for _, grouped := range gtpv2.FindAllIEs(request.IEs, gtpv2.IEBearerContext, 0) {
		children, err := grouped.Children()
		if err != nil {
			return nil, err
		}
		ebi, ok := gtpv2.FindIE(children, gtpv2.IEEBI, 0)
		if !ok {
			return nil, errors.New("PGW Modify Bearer without EBI")
		}
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0))
		ies = append(ies, bearer)
	}
	// Each PDN's S5 TEID is deleteTestS5Base plus its index, as is its PGW TEID.
	return &gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageModifyBearerResponse,
			TEID: deleteTestS5Base + request.Header.TEID - deleteTestPGWBase},
		IEs: ies,
	}, nil
}

// rejectModifyFor makes the PGW reject relayed Modify Bearers sent to one PGW
// TEID with cause.
func (p *deletePGW) rejectModifyFor(teid uint32, cause uint8) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.modifyCauseFor == nil {
		p.modifyCauseFor = make(map[uint32]uint8)
	}
	p.modifyCauseFor[teid] = cause
}

func (p *deletePGW) received() []gtpv2.Message {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]gtpv2.Message(nil), p.requests...)
}

type deleteHarness struct {
	gateway *Gateway
	store   *session.Store
	up      *recoveryUserPlane
	pgw     *deletePGW
	mme     netip.AddrPort
}

// newDeleteHarness runs a real SGW-C with one PDN connection per APN, all on
// one S11 context, against a scripted PGW-C and a fake SGW-U.
func newDeleteHarness(t *testing.T, pgwCause uint8, apns ...string) *deleteHarness {
	t.Helper()
	return configuredDeleteHarness(t, pgwCause, nil, apns...)
}
func configuredDeleteHarness(t *testing.T, pgwCause uint8, configure func(*Config), apns ...string) *deleteHarness {
	t.Helper()
	mmeIP := netip.MustParseAddr("127.86.0.9")
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	pgw := &deletePGW{cause: pgwCause}
	pgwEndpoint, err := gtptransport.Listen(netip.MustParseAddrPort("127.86.0.2:0"), pgw.handle, transport)
	if err != nil {
		t.Fatal(err)
	}
	pgw.endpoint = pgwEndpoint
	store := session.NewStore()
	for index, apn := range apns {
		createDeleteTestSession(t, store, mmeIP, apn, uint32(index))
	}
	up := &recoveryUserPlane{}
	cfg := Config{
		S11Listen: netip.MustParseAddrPort("127.86.0.1:0"), S11Advertise: netip.MustParseAddr("127.86.0.1"),
		S5Listen: netip.MustParseAddrPort("127.86.0.3:0"), S5Advertise: netip.MustParseAddr("127.86.0.3"),
		PGWControl:   pgwEndpoint.LocalAddr(),
		SGWUAccessIP: netip.MustParseAddr("127.86.0.4"), SGWUCoreIP: netip.MustParseAddr("127.86.0.5"),
		AllowedMME: []netip.Addr{mmeIP}, RecoveryCounter: 1, ProcedureTimeout: 2 * time.Second,
		SubscriberSalt: []byte("delete-session-test"), Transport: transport,
	}
	if configure != nil {
		configure(&cfg)
	}
	gateway, err := New(cfg, store, up)
	if err != nil {
		_ = pgwEndpoint.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{}, 2)
	go func() { _ = pgwEndpoint.Serve(ctx); stopped <- struct{}{} }()
	go func() { _ = gateway.Serve(ctx); stopped <- struct{}{} }()
	t.Cleanup(func() {
		cancel()
		<-stopped
		<-stopped
	})
	return &deleteHarness{gateway: gateway, store: store, up: up, pgw: pgw, mme: netip.AddrPortFrom(mmeIP, gtpControlPort)}
}

// createDeleteTestSession adds a PDN connection whose default bearer is EBI
// 5+index, sharing the harness S11 context.
func createDeleteTestSession(t *testing.T, store *session.Store, mme netip.Addr, apn string, index uint32) {
	t.Helper()
	ebi := uint8(5 + index)
	_, err := store.Create(session.Session{
		SubscriberKey: "delete-session-subscriber", APN: apn, State: session.StateActive,
		MMEControl:      session.FTEID{TEID: deleteTestMMETEID, IP: mme},
		S11Control:      session.FTEID{TEID: deleteTestS11TEID, IP: netip.MustParseAddr("127.86.0.1")},
		S5Control:       session.FTEID{TEID: deleteTestS5Base + index, IP: netip.MustParseAddr("127.86.0.3")},
		PGWControl:      session.FTEID{TEID: deleteTestPGWBase + index, IP: netip.MustParseAddr("127.86.0.2")},
		PFCPControlSEID: 0x0400 + uint64(index), PFCPUserSEID: 0x0500 + uint64(index),
		Bearers: map[uint8]session.Bearer{ebi: {
			EBI: ebi, QCI: 9, ARP: 8, Default: true, State: session.BearerActive,
			SGWUAccess: session.FTEID{TEID: deleteTestUserBase + 2*index, IP: netip.MustParseAddr("127.86.0.4")},
			SGWUCore:   session.FTEID{TEID: deleteTestUserBase + 2*index + 1, IP: netip.MustParseAddr("127.86.0.5")},
			PGWUser:    session.FTEID{TEID: 0x0800 + index, IP: netip.MustParseAddr("127.86.0.6")},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func deleteRequest(linkedEBI uint8, indication ...byte) gtpv2.Message {
	ies := make([]gtpv2.IE, 0, 2)
	if linkedEBI != 0 {
		ebi, _ := gtpv2.NewEBIIE(linkedEBI, 0)
		ies = append(ies, ebi)
	}
	if indication != nil {
		ies = append(ies, gtpv2.IE{Type: gtpv2.IEIndication, Value: indication})
	}
	return gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: deleteTestS11TEID},
		IEs:    ies,
	}
}

func deleteResponseCause(t *testing.T, response *gtpv2.Message) uint8 {
	t.Helper()
	if response == nil {
		t.Fatal("no Delete Session Response")
	}
	if response.Header.MessageType != gtpv2.MessageDeleteSessionResponse || response.Header.TEID != deleteTestMMETEID {
		t.Fatalf("response type=%d TEID=%#x, want %d and %#x", response.Header.MessageType, response.Header.TEID, gtpv2.MessageDeleteSessionResponse, deleteTestMMETEID)
	}
	ie, ok := response.Find(gtpv2.IECause, 0)
	if !ok {
		t.Fatal("response has no Cause IE")
	}
	cause, err := ie.Cause()
	if err != nil {
		t.Fatal(err)
	}
	return cause.Value
}

// TS 29.274 clause 7.2.9.1: OI=1 relays the deletion to the PGW, OI=0 (TAU or
// handover with SGW change) releases only this SGW. An MME that omits the
// Indication IE keeps the earlier relaying behaviour.
func TestDeleteSessionHonoursOperationIndication(t *testing.T) {
	for _, tc := range []struct {
		name       string
		indication []byte
		forwarded  bool
	}{
		{name: "absent Indication IE relays", indication: nil, forwarded: true},
		{name: "OI set relays", indication: []byte{0x08, 0x00}, forwarded: true},
		{name: "OI clear stays local", indication: []byte{0x00, 0x00}, forwarded: false},
		{name: "single-octet Indication with OI clear stays local", indication: []byte{0x00}, forwarded: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
			response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(5, tc.indication...))
			if cause := deleteResponseCause(t, response); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("cause=%d, want accepted", cause)
			}
			requests := h.pgw.received()
			if tc.forwarded != (len(requests) == 1) || len(requests) > 1 {
				t.Fatalf("PGW received %d Delete Session(s), forwarded=%v", len(requests), tc.forwarded)
			}
			if tc.forwarded {
				sender, err := mustDeleteFTEID(requests[0])
				if err != nil || requests[0].Header.TEID != deleteTestPGWBase || sender.TEID != deleteTestS5Base || sender.InterfaceType != gtpv2.InterfaceS5S8SGWGTPC {
					t.Fatalf("relayed request header TEID=%#x sender=%#v err=%v", requests[0].Header.TEID, sender, err)
				}
			}
			if h.store.Count() != 0 || h.up.deletes != 1 {
				t.Fatalf("SGW state left behind: sessions=%d SGW-U deletes=%d", h.store.Count(), h.up.deletes)
			}
			if !h.gateway.ids.reserveTEID(deleteTestS11TEID) {
				t.Fatal("S11 TEID was not released with the last PDN connection")
			}
		})
	}
}

// SI=1 names every PDN connection on the S11 context, and the MME sends no
// LBI. With OI=1 each PGW is told about its own PDN by its default bearer.
func TestDeleteSessionScopeIndicationReleasesEveryPDN(t *testing.T) {
	for _, tc := range []struct {
		name       string
		indication []byte
		forwarded  int
	}{
		{name: "SI with OI clear stays local", indication: []byte{0x00, 0x02}, forwarded: 0},
		{name: "SI with OI set relays every PDN", indication: []byte{0x08, 0x02}, forwarded: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
			response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(0, tc.indication...))
			if cause := deleteResponseCause(t, response); cause != gtpv2.CauseRequestAccepted {
				t.Fatalf("cause=%d, want accepted", cause)
			}
			if h.store.Count() != 0 || h.up.deletes != 2 {
				t.Fatalf("scope-wide delete left state: sessions=%d SGW-U deletes=%d", h.store.Count(), h.up.deletes)
			}
			requests := h.pgw.received()
			if len(requests) != tc.forwarded {
				t.Fatalf("PGW received %d Delete Session(s), want %d", len(requests), tc.forwarded)
			}
			linked := make(map[uint8]uint32)
			for _, request := range requests {
				ebiIE, ok := request.Find(gtpv2.IEEBI, 0)
				if !ok {
					t.Fatal("scope-wide relay omitted the linked EBI")
				}
				ebi, err := ebiIE.EBI()
				if err != nil {
					t.Fatal(err)
				}
				linked[ebi] = request.Header.TEID
			}
			if tc.forwarded == 2 && (linked[5] != deleteTestPGWBase || linked[6] != deleteTestPGWBase+1) {
				t.Fatalf("relayed PDNs by LBI = %#v", linked)
			}
			if !h.gateway.ids.reserveTEID(deleteTestS11TEID) {
				t.Fatal("S11 TEID was not released with the last PDN connection")
			}
		})
	}
}

// The MME deletes its context whatever the PGW says, so a failed PGW leg must
// not leave the SGW-C and SGW-U contexts behind.
func TestDeleteSessionReleasesSGWStateWhenPGWLegFails(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pgwCause    uint8
		wantCause   uint8
		pgwFailures uint64
	}{
		{name: "PGW already released the PDN", pgwCause: gtpv2.CauseContextNotFound, wantCause: gtpv2.CauseRequestAccepted},
		{name: "PGW rejects", pgwCause: gtpv2.CauseSystemFailure, wantCause: gtpv2.CauseSystemFailure, pgwFailures: 1},
		{name: "PGW silent", pgwCause: 0, wantCause: gtpv2.CauseRemotePeerNotResponding, pgwFailures: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDeleteHarness(t, tc.pgwCause, "internet")
			response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(5, 0x08))
			if cause := deleteResponseCause(t, response); cause != tc.wantCause {
				t.Fatalf("cause=%d, want %d", cause, tc.wantCause)
			}
			if len(h.pgw.received()) == 0 {
				t.Fatal("PGW was not contacted")
			}
			if h.store.Count() != 0 || h.up.deletes != 1 {
				t.Fatalf("SGW state leaked after PGW failure: sessions=%d SGW-U deletes=%d", h.store.Count(), h.up.deletes)
			}
			counters := h.gateway.Counters()
			if counters.DeleteAccepted != 1 || counters.DeleteRejected != 0 || counters.DeletePGWFailures != tc.pgwFailures {
				t.Fatalf("counters accepted=%d rejected=%d pgwFailures=%d, want 1/0/%d", counters.DeleteAccepted, counters.DeleteRejected, counters.DeletePGWFailures, tc.pgwFailures)
			}
		})
	}
}

// When the SGW-U cannot confirm the deletion its rules may still hold the
// tunnel IDs, so the SGW-C keeps the context instead of reallocating them.
func TestDeleteSessionKeepsStateWhenSGWUCannotDelete(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	h.up.deleteErr = errors.New("synthetic PFCP delete failure")
	response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(5, 0x08))
	if cause := deleteResponseCause(t, response); cause != gtpv2.CauseSystemFailure {
		t.Fatalf("cause=%d, want system failure", cause)
	}
	if h.store.Count() != 1 || h.gateway.ids.reserveTEID(deleteTestUserBase) {
		t.Fatal("SGW-C context or its tunnel IDs were released while the SGW-U still held the session")
	}
}

func TestDeleteSessionRejectsEmptyIndication(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(5, []byte{}...))
	if cause := deleteResponseCause(t, response); cause != gtpv2.CauseMandatoryIEIncorrect {
		t.Fatalf("cause=%d, want mandatory IE incorrect", cause)
	}
	if h.store.Count() != 1 || h.up.deletes != 0 || len(h.pgw.received()) != 0 {
		t.Fatal("malformed Indication IE changed state")
	}
}

func mustDeleteFTEID(request gtpv2.Message) (gtpv2.FTEID, error) {
	ie, ok := request.Find(gtpv2.IEFTEID, 0)
	if !ok {
		return gtpv2.FTEID{}, errors.New("missing Sender F-TEID")
	}
	return ie.FTEID()
}

// a Delete Session for every PDN connection (SI) keeps releasing
// the others when the SGW-U fails one of them. The MME drops its whole
// context whatever the answer, so stopping at the first failure stranded the
// remaining PDNs at the SGW and the PGW.
func TestDeleteSessionReleasesRemainingPDNsAfterOneFailure(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet", "ims")
	h.up.deleteErrFor = map[uint64]error{0x0400: errors.New("SGW-U unreachable")}
	response := h.gateway.deleteSession(context.Background(), h.mme, deleteRequest(0, 0x08, 0x02))
	if cause := deleteResponseCause(t, response); cause != gtpv2.CauseSystemFailure {
		t.Fatalf("cause=%d, want system failure for the PDN the SGW-U kept", cause)
	}
	if got := len(h.pgw.received()); got != 2 {
		t.Fatalf("PGW received %d Delete Sessions, want one per PDN", got)
	}
	remaining := h.store.Snapshot()
	if len(remaining) != 1 || remaining[0].PFCPControlSEID != 0x0400 {
		t.Fatalf("remaining PDNs %+v, want only the one the SGW-U failed to delete", remaining)
	}
}
