package policyapi

import (
	"context"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/session"
	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// twoSessions serves sessions 1 and 257; a create for session 1 blocks until
// release is closed, like a bearer procedure waiting for paging.
type twoSessions struct {
	mu      sync.Mutex
	release chan struct{}
	entered chan struct{}
}

func (g *twoSessions) Sessions() []session.Session {
	out := make([]session.Session, 0, 2)
	for _, id := range []uint64{1, 257} {
		out = append(out, session.Session{ID: id, Revision: 1, APN: "ims", State: session.StateActive, EBI: 5,
			UEIPv4: netip.AddrFrom4([4]byte{10, 46, 0, byte(id)}), DedicatedBearers: map[uint8]session.Bearer{}})
	}
	return out
}

func (g *twoSessions) CreateDedicatedBearer(_ context.Context, id uint64, plan gateway.DedicatedBearerPlan) (session.Bearer, error) {
	if id == 1 {
		close(g.entered)
		<-g.release
	}
	raw, err := gtpv2.MarshalBearerTFT(plan.TFT)
	if err != nil {
		return session.Bearer{}, err
	}
	return session.Bearer{PolicyID: plan.PolicyID, EBI: 6, QCI: plan.QCI, ARP: plan.ARP, TFT: raw}, nil
}

func (g *twoSessions) UpdateDedicatedBearer(context.Context, uint64, uint8, gateway.DedicatedBearerQoS) (session.Bearer, error) {
	return session.Bearer{}, nil
}

func (g *twoSessions) DeleteDedicatedBearer(context.Context, uint64, uint8) error { return nil }
func (g *twoSessions) RestorePCSCF(context.Context, uint64, []netip.Addr) gateway.PCSCFOutcome {
	return gateway.PCSCFUpdated
}

// the policy API serialised operations on byte(sessionID), so a
// bearer procedure for session 1 waiting on paging held up session 257.
func TestPolicyOperationsForDifferentSessionsDoNotWaitForEachOther(t *testing.T) {
	control := &twoSessions{release: make(chan struct{}), entered: make(chan struct{})}
	handler, err := New(Config{Token: testToken, RequestTimeout: 5 * time.Second}, control)
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan int, 1)
	go func() {
		first <- request(handler, http.MethodPut, "/v1/sessions/1/policies/ims-voice", validPolicyRequest(), true).Code
	}()
	<-control.entered
	second := make(chan int, 1)
	go func() {
		second <- request(handler, http.MethodPut, "/v1/sessions/257/policies/ims-voice", validPolicyRequest(), true).Code
	}()
	select {
	case code := <-second:
		if code != http.StatusCreated {
			t.Fatalf("session 257 create = %d", code)
		}
	case <-time.After(time.Second):
		close(control.release)
		t.Fatal("session 257 waited for session 1's bearer procedure")
	}
	close(control.release)
	if code := <-first; code != http.StatusCreated {
		t.Fatalf("session 1 create = %d", code)
	}
}
