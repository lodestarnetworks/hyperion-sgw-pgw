package gateway

import (
	"context"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/sgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

func suspendRequest(messageType uint8) gtpv2.Message {
	return gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: messageType, TEID: deleteTestS11TEID}}
}

func atPGW(h *deleteHarness, messageType uint8) map[uint32]uint8 {
	out := map[uint32]uint8{}
	for _, request := range h.pgw.received() {
		if request.Header.MessageType != messageType {
			continue
		}
		lbi, _ := request.Find(gtpv2.IEEBI, 0)
		ebi, _ := lbi.EBI()
		out[request.Header.TEID] = ebi
	}
	return out
}

// Suspend Notification suspends the UE at this SGW and at each PGW; while it
// is suspended its downlink is discarded instead of paged; Resume
// Notification ends it (TS 23.272 clauses 6.3 and 6.5, TS 29.274 7.4.3-7.4.6).
func TestSuspendStopsPagingUntilResume(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.SuspendNotification = true }, "internet", "ims")
	ctx := context.Background()
	response, err := h.gateway.handleS11(ctx, h.mme, suspendRequest(gtpv2.MessageSuspendNotification))
	if cause, _ := messageCause(*response); err != nil || response.Header.MessageType != gtpv2.MessageSuspendAcknowledge || response.Header.TEID != deleteTestMMETEID || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("suspend answered %+v %v", response, err)
	}
	if got := atPGW(h, gtpv2.MessageSuspendNotification); got[deleteTestPGWBase] != 5 || got[deleteTestPGWBase+1] != 6 {
		t.Fatalf("PGWs told %v", got)
	}
	// An idle bearer with downlink is not paged while suspended.
	current, _ := h.store.FindBySubscriberAndEBI("delete-session-subscriber", 5)
	if _, err := h.store.Update(current.ID, current.Revision, func(s *session.Session) error {
		s.State = session.StateIdle
		b := s.Bearers[5]
		b.State, b.ENBUser = session.BearerIdle, session.FTEID{}
		s.Bearers[5] = b
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := h.gateway.notifyDownlink(ctx, current.ID, defaultBearer); err != nil {
		t.Fatal(err)
	}
	if got := h.gateway.Counters(); got.DDNRequests != 0 || got.SuspendedDrops != 1 || got.SuspendedUEs != 1 || got.Suspends != 1 {
		t.Fatalf("suspended downlink: %+v", got)
	}
	response, _ = h.gateway.handleS11(ctx, h.mme, suspendRequest(gtpv2.MessageResumeNotification))
	if cause, _ := messageCause(*response); response.Header.MessageType != gtpv2.MessageResumeAcknowledge || cause != gtpv2.CauseRequestAccepted {
		t.Fatalf("resume answered %+v", response)
	}
	if got := atPGW(h, gtpv2.MessageResumeNotification); len(got) != 2 {
		t.Fatalf("PGWs resumed %v", got)
	}
	if got := h.gateway.Counters(); got.SuspendedUEs != 0 || got.Resumes != 1 {
		t.Fatalf("after resume: %+v", got)
	}
}

// Modify Bearer on the UE's return to E-UTRAN also resumes it, and the PGWs
// are told.
func TestModifyBearerResumesSuspendedUE(t *testing.T) {
	h := configuredDeleteHarness(t, gtpv2.CauseRequestAccepted, func(c *Config) { c.SuspendNotification = true }, "internet")
	if _, err := h.gateway.handleS11(context.Background(), h.mme, suspendRequest(gtpv2.MessageSuspendNotification)); err != nil {
		t.Fatal(err)
	}
	h.gateway.resumeOnReturn(deleteTestS11TEID)
	waitFor(t, "Resume Notification at the PGW", func() bool { return len(atPGW(h, gtpv2.MessageResumeNotification)) == 1 })
	if got := h.gateway.Counters(); got.SuspendedUEs != 0 || got.Resumes != 1 {
		t.Fatalf("counters %+v", got)
	}
	// A second return without a suspension tells nobody.
	h.gateway.resumeOnReturn(deleteTestS11TEID)
	if got := h.gateway.Counters(); got.Resumes != 1 {
		t.Fatalf("resumed twice: %+v", got)
	}
}

// Without the setting both notifications keep their #68 answer.
func TestSuspendOffByDefault(t *testing.T) {
	h := newDeleteHarness(t, gtpv2.CauseRequestAccepted, "internet")
	for _, messageType := range []uint8{gtpv2.MessageSuspendNotification, gtpv2.MessageResumeNotification} {
		response, _ := h.gateway.handleS11(context.Background(), h.mme, suspendRequest(messageType))
		if cause, _ := messageCause(*response); cause != gtpv2.CauseServiceNotSupported || response.Header.MessageType != messageType+1 {
			t.Fatalf("message %d answered %+v", messageType, response)
		}
	}
}
