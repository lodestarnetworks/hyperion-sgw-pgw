package gateway

import (
	"context"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func s11ChangeNotification(t *testing.T, lbi uint8, rat bool) gtpv2.Message {
	t.Helper()
	ies := []gtpv2.IE{
		{Type: gtpv2.IEULI, Value: []byte{0x18, 0x00, 0xf1, 0x10, 0x00, 0x01, 0x00, 0xf1, 0x10, 0x00, 0x00, 0x01, 0x02}},
		{Type: gtpv2.IEIPAddress, Value: []byte{127, 86, 0, 2}}, // the PGW S5/S8 address of the S11 message
	}
	if rat {
		ies = append(ies, gtpv2.IE{Type: gtpv2.IERATType, Value: []byte{6}})
	}
	if lbi != 0 {
		ebi, _ := gtpv2.NewEBIIE(lbi, 0)
		ies = append(ies, ebi)
	}
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageChangeNotificationRequest, TEID: deleteTestS11TEID}, IEs: ies}
}

func changeNotificationsAtPGW(h *deleteHarness) []gtpv2.Message {
	var out []gtpv2.Message
	for _, request := range h.pgw.received() {
		if request.Header.MessageType == gtpv2.MessageChangeNotificationRequest {
			out = append(out, request)
		}
	}
	return out
}

// Without a Linked EPS Bearer ID the SGW tells the PGW of every PDN connection
// and relays the PGW's Change Reporting Action back (TS 29.274 clauses
// 7.3.14-7.3.15).
func TestChangeNotificationRelayedToEveryPDN(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.ChangeNotification = true }, "internet", "ims")
	response, err := h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 0, true))
	if err != nil || response == nil {
		t.Fatalf("no answer: %v", err)
	}
	cause, _ := messageCause(*response)
	action, relayed := response.Find(gtpv2.IEChangeReportingAction, 0)
	if response.Header.MessageType != gtpv2.MessageChangeNotificationResponse || response.Header.TEID != deleteTestMMETEID || cause != gtpv2.CauseRequestAccepted || !relayed || action.Value[0] != gtpv2.ChangeReportingStop {
		t.Fatalf("answer %+v", response)
	}
	forwarded := changeNotificationsAtPGW(h)
	if len(forwarded) != 2 {
		t.Fatalf("PGW got %d Change Notifications, want 2", len(forwarded))
	}
	seen := map[uint32]bool{}
	for _, request := range forwarded {
		seen[request.Header.TEID] = true
		if _, s11Only := request.Find(gtpv2.IEIPAddress, 0); s11Only {
			t.Fatal("S11 PGW address IE relayed to the PGW")
		}
		if _, ok := request.Find(gtpv2.IEULI, 0); !ok {
			t.Fatal("ULI not relayed")
		}
	}
	if !seen[deleteTestPGWBase] || !seen[deleteTestPGWBase+1] {
		t.Fatalf("PGW TEIDs %v", seen)
	}
	if h.gateway.Counters().ChangeNotifications != 1 {
		t.Fatalf("counters %+v", h.gateway.Counters())
	}
}

// A Linked EPS Bearer ID selects one PDN connection, a PGW refusal reaches the
// MME, and RAT Type is mandatory.
func TestChangeNotificationSelectsPDNAndRelaysRefusal(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.ChangeNotification = true }, "internet", "ims")
	response, _ := h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 6, true))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("cause %d", cause)
	}
	if forwarded := changeNotificationsAtPGW(h); len(forwarded) != 1 || forwarded[0].Header.TEID != deleteTestPGWBase+1 {
		t.Fatalf("forwarded %d", len(forwarded))
	}
	h.pgw.mu.Lock()
	h.pgw.changeCauseFor = map[uint32]uint8{deleteTestPGWBase: gtpv2.CauseContextNotFound}
	h.pgw.mu.Unlock()
	response, _ = h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 5, true))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("refusal relayed as cause %d", cause)
	}
	response, _ = h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 0, false))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseMandatoryIEMissing {
		t.Fatalf("missing RAT Type: cause %d", cause)
	}
	response, _ = h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 9, true))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseContextNotFound {
		t.Fatalf("unknown LBI: cause %d", cause)
	}
}

// Without the setting Change Notification keeps its #68 answer.
func TestChangeNotificationRelayOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	response, _ := h.gateway.handleS11(context.Background(), h.mme, s11ChangeNotification(t, 0, true))
	if cause, _ := messageCause(*response); cause != gtpv2.CauseServiceNotSupported || len(changeNotificationsAtPGW(h)) != 0 {
		t.Fatalf("cause %d", cause)
	}
}
