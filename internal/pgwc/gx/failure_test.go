package gx

import (
	"fmt"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/config"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gx/gxtest"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// initialOnly answers CCR-I with answer and every other CCR as a normal PCRF.
func initialOnly(answer func(*gxtest.PCRF, gxtest.Request) *diam.Message) gxtest.Responder {
	return func(p *gxtest.PCRF, r gxtest.Request) *diam.Message {
		if r.Type != gxtest.CreditInitial {
			return gxtest.DefaultResponder(p, r)
		}
		return answer(p, r)
	}
}

func baseResult(code uint32) gxtest.Responder {
	return initialOnly(func(p *gxtest.PCRF, r gxtest.Request) *diam.Message { return p.Answer(r, code) })
}

func experimentalResult(code uint32) gxtest.Responder {
	return initialOnly(func(p *gxtest.PCRF, r gxtest.Request) *diam.Message { return p.ExperimentalAnswer(r, code) })
}

// TS 29.274 clause 8.4 and Annex C: a temporarily unavailable PCRF must not
// look like a permanent refusal or a fault of this PGW.
func TestInitialAuthorizationFailureCauses(t *testing.T) {
	for _, standard := range []bool{false, true} {
		t.Run(fmt.Sprintf("standard=%v", standard), func(t *testing.T) {
			r := newPGWRig(t, rigOptions{gx: func(c *config.GxPeer) { c.StandardFailureCauses = standard }})
			mapped := func(cause uint8) uint8 {
				if standard {
					return cause
				}
				return gtpv2.CauseSystemFailure
			}
			silent := initialOnly(func(*gxtest.PCRF, gxtest.Request) *diam.Message { return nil })
			for i, tc := range []struct {
				name    string
				respond gxtest.Responder
				want    uint8
			}{
				{"accepted", nil, gtpv2.CauseRequestAccepted},
				{"user unknown", baseResult(5030), mapped(gtpv2.CauseAPNAccessDenied)},
				{"too busy", baseResult(diam.TooBusy), mapped(gtpv2.CauseNoResourcesAvailable)},
				{"unable to deliver", baseResult(diam.UnableToDeliver), mapped(gtpv2.CauseNoResourcesAvailable)},
				{"transient", baseResult(4001), mapped(gtpv2.CauseNoResourcesAvailable)},
				{"timed out request", experimentalResult(5454), mapped(gtpv2.CauseNoResourcesAvailable)},
				{"initial parameters", experimentalResult(5140), mapped(gtpv2.CauseRequestRejected)},
				{"unable to comply", baseResult(diam.UnableToComply), mapped(gtpv2.CauseRequestRejected)},
				{"authorization rejected", baseResult(diam.AuthorizationRejected), gtpv2.CauseRequestRejected},
				{"bearer not authorized", experimentalResult(5143), gtpv2.CauseRequestRejected},
				{"no answer", silent, mapped(gtpv2.CauseNoResourcesAvailable)},
			} {
				r.pcrf.SetResponder(tc.respond)
				if cause, _ := r.attach(fmt.Sprintf("0010100000001%02d", i)); cause != tc.want {
					t.Fatalf("%s: Create Session cause %d, want %d", tc.name, cause, tc.want)
				}
			}
			r.pcrf.SetResponder(nil)
			r.pcrf.Disconnect()
			r.wait(func() bool { return !r.peer.Ready() })
			if cause, _ := r.attach("001010000000199"); cause != mapped(gtpv2.CauseNoResourcesAvailable) {
				t.Fatalf("unreachable PCRF: Create Session cause %d", cause)
			}
		})
	}
}
