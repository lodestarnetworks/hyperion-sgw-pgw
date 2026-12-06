package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/pfcpclient"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type notifiedDDN struct {
	cause    uint8
	hasCause bool
	ebi      uint8
}

// After an eNodeB Error Indication the MME gets a Downlink Data Notification
// with cause #6 and the bearer's EBI at once (TS 23.007 clause 21.7, TS 29.274
// table 7.2.11.1-1), not only when downlink data next arrives. A bearer that a
// Modify Bearer has restored in the meantime is not notified.
func TestErrorIndicationNotifiesMMEWithCause(t *testing.T) {
	mmeAddress := netip.MustParseAddrPort("127.86.0.19:2123")
	transport := gtptransport.DefaultConfig()
	transport.RetransmitTimeout = 50 * time.Millisecond
	transport.MaxRetransmits = 1
	store := session.NewStore()
	createDeleteTestSession(t, store, mmeAddress.Addr(), "internet", 0)
	enodeb := session.FTEID{TEID: 0x55, IP: netip.MustParseAddr("192.0.2.40")}
	current := store.Snapshot()[0]
	current, err := store.Update(current.ID, current.Revision, func(next *session.Session) error {
		bearer := next.Bearers[5]
		bearer.ENBUser = enodeb
		bearer.Rules.DownlinkFAR = 2
		next.Bearers[5] = bearer
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	up := &bufferingPlane{recoveryUserPlane: &recoveryUserPlane{}}
	gateway, err := New(Config{
		S11Listen: netip.MustParseAddrPort("127.86.0.17:0"), S11Advertise: netip.MustParseAddr("127.86.0.17"),
		S5Listen: netip.MustParseAddrPort("127.86.0.18:0"), S5Advertise: netip.MustParseAddr("127.86.0.18"),
		PGWControl:   netip.MustParseAddrPort("127.86.0.2:2123"),
		SGWUAccessIP: netip.MustParseAddr("127.86.0.4"), SGWUCoreIP: netip.MustParseAddr("127.86.0.5"),
		AllowedMME: []netip.Addr{mmeAddress.Addr()}, RecoveryCounter: 1, ProcedureTimeout: 2 * time.Second,
		SubscriberSalt: []byte("error-indication-ddn"), Transport: transport,
	}, store, up)
	if err != nil {
		t.Fatal(err)
	}
	ddns := make(chan notifiedDDN, 4)
	mme, err := gtptransport.Listen(mmeAddress, func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		record := notifiedDDN{}
		if causeIE, ok := request.Find(gtpv2.IECause, 0); ok {
			if cause, err := causeIE.Cause(); err == nil {
				record.cause, record.hasCause = cause.Value, true
			}
		}
		if ebiIE, ok := request.Find(gtpv2.IEEBI, 0); ok {
			record.ebi, _ = ebiIE.EBI()
		}
		if _, ok := request.Find(gtpv2.IEARP, 0); request.Header.MessageType != gtpv2.MessageDownlinkDataNotification || !ok {
			record = notifiedDDN{}
		}
		ddns <- record
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDownlinkDataNotificationAck, TEID: deleteTestS11TEID},
			IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0)},
		}, nil
	}, transport)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan struct{}, 2)
	go func() { _ = mme.Serve(ctx); served <- struct{}{} }()
	go func() { _ = gateway.Serve(ctx); served <- struct{}{} }()
	t.Cleanup(func() { cancel(); <-served; <-served })

	report := pfcpclient.ErrorIndication{CPSEID: current.PFCPControlSEID, UPSEID: current.PFCPUserSEID, Remote: pfcpclient.Tunnel{TEID: enodeb.TEID, IP: enodeb.IP}}
	if err := gateway.HandleErrorIndication(context.Background(), report); err != nil {
		t.Fatal(err)
	}
	select {
	case ddn := <-ddns:
		if !ddn.hasCause || ddn.cause != causeErrorIndicationReceived || ddn.ebi != 5 {
			t.Fatalf("DDN = %+v, want cause 6 for EBI 5", ddn)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no Downlink Data Notification after the Error Indication")
	}
	deadline := time.Now().Add(2 * time.Second)
	for gateway.Counters().DDNAccepted != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if counters := gateway.Counters(); counters.DDNAccepted != 1 || counters.DDNRequests != 1 {
		t.Fatalf("DDN counters = requests %d accepted %d", counters.DDNRequests, counters.DDNAccepted)
	}
	if next, _ := store.Find(current.ID); next.Bearers[5].State != session.BearerIdle || len(up.buffered) != 1 {
		t.Fatalf("bearer after the Error Indication = %+v, buffered=%d", next.Bearers[5], len(up.buffered))
	}

	// Restored before the notification ran: nothing is sent.
	restored, err := store.Update(current.ID, current.Revision+1, func(next *session.Session) error {
		bearer := next.Bearers[5]
		bearer.State, bearer.ENBUser = session.BearerActive, session.FTEID{TEID: 0x56, IP: enodeb.IP}
		next.Bearers[5] = bearer
		next.State = session.StateActive
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	gateway.notifyErrorIndication(context.Background(), restored.ID, 5)
	select {
	case ddn := <-ddns:
		t.Fatalf("DDN sent for a restored bearer: %+v", ddn)
	case <-time.After(200 * time.Millisecond):
	}
}
