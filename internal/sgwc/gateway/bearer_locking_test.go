package gateway

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// TS 23.401 clause 5.4.1: for an ECM-IDLE UE the MME pages before answering a
// Create Bearer Request, and the UE's Service Request reaches the SGW as a
// Modify Bearer for the same PDN. That Modify Bearer must complete while the
// Create Bearer is still outstanding.
func TestServiceRequestCompletesDuringNetworkInitiatedBearer(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	h.gateway.config.BearerProcedureTimeout = 2 * time.Second
	enodeb := gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x777, IPv4: netip.MustParseAddr("127.86.0.30")}
	modifyDone := make(chan time.Duration, 1)
	mme, err := gtptransport.Listen(h.mme, func(ctx context.Context, peer netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		if request.Header.MessageType != gtpv2.MessageCreateBearerRequest {
			return nil, nil
		}
		// Paging succeeded: the Service Request's Modify Bearer comes first.
		started := time.Now()
		response, _ := h.gateway.handleS11(ctx, h.mme, modifyRequest(nil, modifyContext(t, 5, &enodeb)))
		modifyDone <- time.Since(started)
		if response == nil {
			return nil, nil
		}
		ebi, _ := gtpv2.NewEBIIE(7, 0)
		access, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS1UENodeBGTPU, TEID: 0x778, IPv4: enodeb.IPv4})
		bearer, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, ebi, gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), access)
		return &gtpv2.Message{
			Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerResponse, TEID: deleteTestS11TEID},
			IEs:    []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestAccepted, 0), bearer},
		}, nil
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = mme.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	linked, _ := gtpv2.NewEBIIE(5, 0)
	unassigned := gtpv2.IE{Type: gtpv2.IEEBI, Value: []byte{0}}
	pgwUser, _ := gtpv2.NewFTEIDIE(1, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS5S8PGWGTPU, TEID: 0x901, IPv4: netip.MustParseAddr("127.86.0.6")})
	qos, _ := gtpv2.NewBearerQoSIEWithBitrates(0, 1, 2, 64_000, 64_000, 64_000, 64_000)
	tft := gtpv2.IE{Type: gtpv2.IEBearerTFT, Value: []byte{0x21, 0x31, 0x10, 0x02, 0x30, 0x11}}
	context5, _ := gtpv2.NewGroupedIE(gtpv2.IEBearerContext, 0, unassigned, tft, pgwUser, qos)
	request := gtpv2.Message{
		Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageCreateBearerRequest, TEID: deleteTestS5Base},
		IEs:    []gtpv2.IE{linked, context5},
	}
	response := h.gateway.createBearer(ctx, netip.AddrPortFrom(netip.MustParseAddr("127.86.0.2"), gtpControlPort), request)

	select {
	case waited := <-modifyDone:
		if waited > time.Second {
			t.Fatalf("Modify Bearer waited %v behind the Create Bearer", waited)
		}
	default:
		t.Fatal("MME never sent the Service Request's Modify Bearer")
	}
	cause, _ := response.Find(gtpv2.IECause, 0)
	if value, _ := cause.Cause(); value.Value != gtpv2.CauseRequestAccepted {
		t.Fatalf("Create Bearer response cause %d", value.Value)
	}
	if sessions := h.store.Snapshot(); len(sessions) != 1 || len(sessions[0].Bearers) != 2 {
		t.Fatalf("dedicated bearer not committed: %+v", sessions)
	}
}
