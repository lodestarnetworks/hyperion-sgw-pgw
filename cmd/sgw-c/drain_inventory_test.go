package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
)

func TestInventoryUsesPublishedS11Identity(t *testing.T) {
	store := session.NewStore()
	mme := netip.MustParseAddr("172.22.10.2")
	advertised := netip.MustParseAddr("172.22.10.1")
	pdn := session.Session{APN: "internet", SubscriberKey: "000000000000000000000001", State: session.StatePending,
		S11Control: session.FTEID{IP: advertised, TEID: 123}, MMEControl: session.FTEID{IP: mme, TEID: 333},
		S5Control: session.FTEID{TEID: 321}, PFCPControlSEID: 88, PFCPUserSEID: 99,
		Bearers: map[uint8]session.Bearer{5: {EBI: 5, QCI: 9, Default: true, State: session.BearerPending}}}
	if _, err := store.Create(pdn); err != nil {
		t.Fatal(err)
	}
	reply := httptest.NewRecorder()
	handler := drainInventoryHandler(store, netip.MustParseAddrPort("172.22.10.44:2123"), advertised, mme)
	handler.ServeHTTP(reply, httptest.NewRequest("GET", "/s11-drain/v1/sessions", nil))
	var v struct {
		SGW   string
		MME   string
		Total int
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &v); err != nil || reply.Code != 200 || v.SGW != "172.22.10.1:2123" || v.MME != mme.String() || v.Total != 1 {
		t.Fatalf("unexpected inventory or HTTP error: %d %v", reply.Code, err)
	}
}
