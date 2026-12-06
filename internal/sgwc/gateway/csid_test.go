package gateway

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	gtptransport "github.com/lodestarnetworks/hyperion-sgw-pgw/internal/gtpv2/transport"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func connectionSetRequest(t *testing.T, instance uint8, owner netip.Addr, csid uint16) gtpv2.Message {
	t.Helper()
	ie, err := gtpv2.NewFQCSIDIE(instance, gtpv2.FQCSIDForAddress(owner, csid))
	if err != nil {
		t.Fatal(err)
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeletePDNConnectionSetRequest}, IEs: []gtpv2.IE{ie}}
}

func pdnID(t *testing.T, h *deleteHarness, ebi uint8) uint64 {
	t.Helper()
	current, ok := h.store.FindBySubscriberAndEBI("delete-session-subscriber", ebi)
	if !ok {
		t.Fatalf("no PDN for EBI %d", ebi)
	}
	return current.ID
}

// An MME's failed connection set releases exactly its PDN connections here and
// is passed to their PGW (TS 23.007 clause 17).
func TestMMEConnectionSetFailureReleasesItsPDNs(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.FQCSID = true }, "internet", "ims")
	mme := h.mme.Addr()
	h.gateway.csids.set(0, pdnID(t, h, 5), gtpv2.FQCSIDForAddress(mme, 7))
	h.gateway.csids.set(0, pdnID(t, h, 6), gtpv2.FQCSIDForAddress(mme, 8))
	response, err := h.gateway.handleS11(context.Background(), h.mme, connectionSetRequest(t, gtpv2.FQCSIDMMEInstance, mme, 7))
	if cause, _ := messageCause(*response); err != nil || response.Header.MessageType != gtpv2.MessageDeletePDNConnectionSetResponse || response.Header.TEID != 0 || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("answer %+v %v", response, err)
	}
	if _, kept := h.store.FindBySubscriberAndEBI("delete-session-subscriber", 6); !kept || h.store.Count() != 1 {
		t.Fatalf("%d PDNs left, want only the other connection set's", h.store.Count())
	}
	waitFor(t, "Delete PDN Connection Set at the PGW", func() bool {
		for _, request := range h.pgw.received() {
			if request.Header.MessageType == gtpv2.MessageDeletePDNConnectionSetRequest && request.Header.TEID == 0 {
				_, f, ok := connectionSetIE(request, gtpv2.FQCSIDMMEInstance)
				return ok && f.Shares(gtpv2.FQCSIDForAddress(mme, 7))
			}
		}
		return false
	})
	if got := h.gateway.Counters(); got.ConnectionSetDeletes != 1 || got.ConnectionSetPDNs != 1 {
		t.Fatalf("counters %+v", got)
	}
}

// A PGW's failed connection set releases its PDN connections and reaches the
// MME, which is told PDN by PDN when it does not accept the set.
func TestPGWConnectionSetFailureReachesMME(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.FQCSID = true }, "internet", "ims")
	pgw := netip.MustParseAddr("127.86.0.2")
	h.gateway.csids.set(1, pdnID(t, h, 5), gtpv2.FQCSIDForAddress(pgw, 3))
	h.gateway.csids.set(1, pdnID(t, h, 6), gtpv2.FQCSIDForAddress(pgw, 3))
	var mu sync.Mutex
	var sets, bearers int
	mmeEndpoint, err := gtptransport.Listen(h.mme, func(_ context.Context, _ netip.AddrPort, request gtpv2.Message) (*gtpv2.Message, error) {
		mu.Lock()
		defer mu.Unlock()
		switch request.Header.MessageType {
		case gtpv2.MessageDeletePDNConnectionSetRequest:
			sets++
			// An MME without partial-failure support declines.
			return &gtpv2.Message{Header: gtpv2.Header{Version: 2, HasTEID: true, MessageType: gtpv2.MessageDeletePDNConnectionSetResponse}, IEs: []gtpv2.IE{gtpv2.NewCauseIE(gtpv2.CauseRequestRejected, 0)}}, nil
		case gtpv2.MessageDeleteBearerRequest:
			bearers++
			return successResponse(gtpv2.MessageDeleteBearerResponse, deleteTestS11TEID, 0), nil
		}
		return nil, fmt.Errorf("unexpected %d", request.Header.MessageType)
	}, gtptransport.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = mmeEndpoint.Serve(ctx) }()
	defer func() { cancel(); <-done }()

	response, _ := h.gateway.handleS5(ctx, h.gateway.config.PGWControl, connectionSetRequest(t, gtpv2.FQCSIDPGWInstance, pgw, 3))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseRequestAccepted || h.store.Count() != 0 {
		t.Fatalf("cause %d, %d PDNs left", cause, h.store.Count())
	}
	waitFor(t, "fallback Delete Bearer at the MME", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return sets == 1 && bearers == 2
	})
}

// Create Session carries the MME's set and this SGW's set to the PGW, and the
// PGW's set and this SGW's back to the MME (TS 29.274 tables 7.2.1-1, 7.2.2-1);
// a Modify Bearer from a new MME updates the PGW.
func TestConnectionSetsInCreateSessionAndModifyBearer(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.FQCSID = true }, "internet")
	mmeSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDForAddress(h.mme.Addr(), 4))
	request := gtpv2.Message{IEs: []gtpv2.IE{mmeSet}}
	var toPGW gtpv2.Message
	h.gateway.createConnectionSets(request, &toPGW)
	if _, f, ok := connectionSetIE(toPGW, gtpv2.FQCSIDSGWInstance); !ok || f.CSIDs[0] != sgwConnectionSet {
		t.Fatal("no SGW-FQ-CSID towards the PGW")
	}
	if _, _, ok := connectionSetIE(toPGW, gtpv2.FQCSIDMMEInstance); !ok {
		t.Fatal("MME-FQ-CSID not relayed to the PGW")
	}
	pgwSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDPGWResponse, gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.86.0.2"), 2))
	response := &gtpv2.Message{}
	id := pdnID(t, h, 5)
	h.gateway.recordCreateConnectionSets(id, request, gtpv2.Message{IEs: []gtpv2.IE{pgwSet}}, response)
	if _, _, ok := connectionSetIE(*response, gtpv2.FQCSIDPGWResponse); !ok {
		t.Fatal("PGW-FQ-CSID not relayed to the MME")
	}
	if _, f, ok := connectionSetIE(*response, gtpv2.FQCSIDSGWInstance); !ok || !f.Shares(gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.86.0.1"), sgwConnectionSet)) {
		t.Fatal("no SGW-FQ-CSID towards the MME")
	}
	newSet, _ := gtpv2.NewFQCSIDIE(gtpv2.FQCSIDMMEInstance, gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.86.0.19"), 1))
	h.gateway.updateMMEConnectionSet(gtpv2.Message{Header: gtpv2.Header{TEID: deleteTestS11TEID}, IEs: []gtpv2.IE{newSet}})
	waitFor(t, "Update PDN Connection Set at the PGW", func() bool {
		f, ok := h.gateway.csids.get(1, id)
		return ok && f.CSIDs[0] == 5
	})
	if f, _ := h.gateway.csids.get(0, id); !f.Shares(gtpv2.FQCSIDForAddress(netip.MustParseAddr("127.86.0.19"), 1)) {
		t.Fatal("MME connection set not updated")
	}
}

// Without the setting the requests are declined as before.
func TestConnectionSetOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	response, _ := h.gateway.handleS11(context.Background(), h.mme, connectionSetRequest(t, gtpv2.FQCSIDMMEInstance, h.mme.Addr(), 7))
	if cause, _ := messageCause(*response); cause == gtpv2.CauseRequestAccepted || h.store.Count() != 1 {
		t.Fatalf("accepted with partial-failure handling off: cause %d", cause)
	}
}
