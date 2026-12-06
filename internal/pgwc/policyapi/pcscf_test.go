package policyapi

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/internal/pgwc/gateway"
)

// The P-CSCF restoration call is authenticated, validates the failed
// addresses, passes them on, and maps each outcome to a status.
func TestPCSCFRestorationCall(t *testing.T) {
	control := newFakeGateway()
	handler, err := New(Config{Token: testToken, RequestTimeout: time.Second}, control)
	if err != nil {
		t.Fatal(err)
	}
	if r := request(handler, http.MethodPost, "/v1/sessions/42/pcscf-restoration", nil, false); r.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", r.Code)
	}
	if r := request(handler, http.MethodPost, "/v1/sessions/42/pcscf-restoration", nil, true); r.Code != http.StatusOK {
		t.Fatalf("without body: %d %s", r.Code, r.Body)
	}
	body := map[string]any{"failed": []string{"192.0.2.10", "::ffff:192.0.2.11"}}
	if r := request(handler, http.MethodPost, "/v1/sessions/42/pcscf-restoration", body, true); r.Code != http.StatusOK {
		t.Fatalf("with failed list: %d %s", r.Code, r.Body)
	}
	control.mu.Lock()
	got := control.restoredFailed
	control.mu.Unlock()
	want := []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11")}
	if len(got) != 2 || len(got[0]) != 0 || !slices.Equal(got[1], want) {
		t.Fatalf("failed addresses passed on: %v", got)
	}
	for _, bad := range []map[string]any{
		{"failed": []string{"p-cscf.example"}},
		{"failed": []string{"fe80::1%eth0"}},
		{"unknown": true},
	} {
		if r := request(handler, http.MethodPost, "/v1/sessions/42/pcscf-restoration", bad, true); r.Code != http.StatusBadRequest {
			t.Fatalf("body %v: %d", bad, r.Code)
		}
	}
	if r := request(handler, http.MethodPost, "/v1/sessions/7/pcscf-restoration", nil, true); r.Code != http.StatusNotFound {
		t.Fatalf("unknown session: %d", r.Code)
	}
	for outcome, status := range map[gateway.PCSCFOutcome]int{
		gateway.PCSCFReleased:      http.StatusOK,
		gateway.PCSCFDisabled:      http.StatusConflict,
		gateway.PCSCFNotApplicable: http.StatusConflict,
		gateway.PCSCFGone:          http.StatusNotFound,
		gateway.PCSCFBusy:          http.StatusServiceUnavailable,
		gateway.PCSCFFailed:        http.StatusBadGateway,
	} {
		control.mu.Lock()
		control.restoreOutcome = outcome
		control.mu.Unlock()
		if r := request(handler, http.MethodPost, "/v1/sessions/42/pcscf-restoration", nil, true); r.Code != status {
			t.Fatalf("outcome %s: status %d, want %d", outcome, r.Code, status)
		}
	}
}
