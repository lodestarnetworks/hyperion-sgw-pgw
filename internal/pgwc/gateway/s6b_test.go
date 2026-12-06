package gateway

import (
	"context"
	"errors"
	"testing"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

type testAccessAuthorizer struct {
	id    string
	err   error
	calls chan AccessAuthorization
	ended chan string
}

func (a *testAccessAuthorizer) Authorize(_ context.Context, r AccessAuthorization) (string, error) {
	a.calls <- r
	return a.id, a.err
}
func (a *testAccessAuthorizer) Terminate(id string, cause AccessTerminationCause) { a.ended <- id }

func TestS6bAuthorizationAtAccessEntry(t *testing.T) {
	for _, tc := range []struct {
		name     string
		access   session.Access
		optional bool
		err      error
		id       string
		want     uint8
	}{
		{"wifi grant", session.AccessS2b, false, nil, "pgw.test;1;2", gtpv2.CauseRequestAccepted},
		{"trusted wifi refusal", session.AccessS2a, false, ErrAccessDenied, "", gtpv2.CauseAPNAccessDenied},
		{"wifi offline", session.AccessS2b, false, errors.New("unavailable"), "", gtpv2.CauseSystemFailure},
		{"wifi missing binding", session.AccessS2b, false, nil, "", gtpv2.CauseSystemFailure},
		{"ordinary LTE", session.AccessS5, false, ErrAccessDenied, "", gtpv2.CauseRequestAccepted},
		{"LTE optional registration offline", session.AccessS5, true, errors.New("unavailable"), "", gtpv2.CauseRequestAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &testAccessAuthorizer{tc.id, tc.err, make(chan AccessAuthorization, 1), make(chan string, 2)}
			h := newAccessHarness(t, func(c *Config) { withTWAN(c); c.AccessAuthorizer = a; c.S6bThreeGPPAccess = tc.optional })
			rsp := h.do(tc.access, h.createRequest(tc.access, "ims", 5, 0x6001))
			if got := responseCause(t, rsp); got != tc.want {
				t.Fatalf("cause %d, want %d", got, tc.want)
			}
			if tc.access.NonThreeGPP() || tc.optional {
				select {
				case req := <-a.calls:
					if req.Access != tc.access || req.APN != "ims" || req.IMSI == "" || !req.PGW.IsValid() {
						t.Fatal("invalid authorization request")
					}
				default:
					t.Fatal("AAA not called")
				}
			} else if len(a.calls) != 0 {
				t.Fatal("LTE contacted AAA without opt-in")
			}
			if tc.want != gtpv2.CauseRequestAccepted {
				if len(h.gateway.Sessions()) != 0 || h.pools["ims"].Used() != 0 {
					t.Fatal("refused request created state")
				}
				return
			}
			if tc.id == "" {
				return
			}
			if !h.gateway.KnownAAASession(tc.id) {
				t.Fatal("unindexed authorization")
			}
			s := h.sessionFor("ims")
			sender, _ := gtpv2.NewFTEIDIE(0, gtpv2.FTEID{InterfaceType: gtpv2.InterfaceS2bePDGGTPC, TEID: 0x6001, IPv4: testEPDGAddr})
			ebi, _ := gtpv2.NewEBIIE(5, 0)
			deleted := h.do(tc.access, gtpv2.Message{Header: gtpv2.Header{Version: gtpv2.Version, HasTEID: true, MessageType: gtpv2.MessageDeleteSessionRequest, TEID: s.PGWControl.TEID}, IEs: []gtpv2.IE{ebi, sender}})
			if responseCause(t, deleted) != gtpv2.CauseRequestAccepted || h.gateway.KnownAAASession(tc.id) {
				t.Fatal("authorization survived PDN deletion")
			}
			select {
			case id := <-a.ended:
				if id != tc.id {
					t.Fatal("terminated wrong AAA binding")
				}
			default:
				t.Fatal("no termination")
			}
		})
	}
}

func TestS6bAbortReleasesOnlyTheBoundPDN(t *testing.T) {
	a := &testAccessAuthorizer{"pgw.test;1;4", nil, make(chan AccessAuthorization, 1), make(chan string, 2)}
	h := newAccessHarness(t, func(c *Config) { c.AccessAuthorizer = a })
	rsp := h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x6001))
	if responseCause(t, rsp) != gtpv2.CauseRequestAccepted {
		t.Fatal("create failed")
	}
	s := h.sessionFor("ims")
	h.gateway.ReleaseAAASession(context.Background(), "unknown")
	if got := h.sessionFor("ims"); got.State != session.StateActive {
		t.Fatal("unknown binding changed PDN")
	}
	h.gateway.ReleaseAAASession(context.Background(), a.id)
	if err := h.gateway.withdrawMarked(context.Background(), s.ID, s.PGWUser.IP, false); err != nil {
		t.Fatal(err)
	}
	if h.gateway.KnownAAASession(a.id) || h.gateway.Counters().S6bReleases != 1 || h.pools["ims"].Used() != 0 {
		t.Fatal("AAA release left PDN resources")
	}
	select {
	case id := <-a.ended:
		if id != a.id {
			t.Fatal("wrong termination")
		}
	default:
		t.Fatal("AAA session not closed")
	}
}

func TestUnregisteredLTEHandoverClosesWLANAuthorization(t *testing.T) {
	a := &testAccessAuthorizer{"pgw.test;1;5", nil, make(chan AccessAuthorization, 1), make(chan string, 2)}
	h := newAccessHarness(t, func(c *Config) { c.AccessAuthorizer = a })
	ue := responsePAA(t, h.do(session.AccessS2b, h.createRequest(session.AccessS2b, "ims", 5, 0x6001)))
	rsp := h.do(session.AccessS5, h.handoverRequest(session.AccessS5, "ims", 6, 0x2001, ue))
	if responseCause(t, rsp) != gtpv2.CauseRequestAccepted || responsePAA(t, rsp) != ue {
		t.Fatal("handover lost the PDN address")
	}
	if h.gateway.KnownAAASession(a.id) || h.sessionFor("ims").AAASessionID != "" {
		t.Fatal("moved WLAN session still bound to AAA")
	}
	select {
	case id := <-a.ended:
		if id != a.id {
			t.Fatal("wrong termination")
		}
	default:
		t.Fatal("no termination on WLAN to LTE handover")
	}
}

type refuseWLAN struct{ *testAccessAuthorizer }

func (a refuseWLAN) Authorize(ctx context.Context, r AccessAuthorization) (string, error) {
	if r.Access.NonThreeGPP() {
		a.calls <- r
		return "", ErrAccessDenied
	}
	return a.testAccessAuthorizer.Authorize(ctx, r)
}

func TestWLANHandoverRechecksAdvisoryLTEGrant(t *testing.T) {
	a := &testAccessAuthorizer{"pgw.test;1;7", nil, make(chan AccessAuthorization, 2), make(chan string, 2)}
	h := newAccessHarness(t, func(c *Config) { c.AccessAuthorizer = refuseWLAN{a}; c.S6bThreeGPPAccess = true })
	ue := responsePAA(t, h.do(session.AccessS5, h.createRequest(session.AccessS5, "ims", 5, 0x2001)))
	<-a.calls
	rsp := h.do(session.AccessS2b, h.handoverRequest(session.AccessS2b, "ims", 6, 0x6001, ue))
	if responseCause(t, rsp) != gtpv2.CauseAPNAccessDenied {
		t.Fatal("LTE advisory authorization bypassed WLAN authorization")
	}
	r := <-a.calls
	if r.ExistingSession != a.id || r.Access != session.AccessS2b || h.sessionFor("ims").Access != session.AccessS5 || h.sessionFor("ims").UEIPv4 != ue || len(a.ended) != 0 {
		t.Fatal("denied handover damaged the serving leg")
	}
}
