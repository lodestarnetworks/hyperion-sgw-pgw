package gatewayui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAddToListSavesLikeTheConsole(t *testing.T) {
	store := testConfigStore(t)
	path, _ := store.path("sgw-u")
	before := readTestRole(t, path)
	changed, err := AddToList(store.dir, "sgw-u", "allowed_access_peers", "10.77.0.9", "10.80.0.0/24")
	if err != nil || !changed {
		t.Fatalf("changed=%v, %v", changed, err)
	}
	after := string(readTestRole(t, path))
	if !strings.Contains(after, "allowed_access_peers: [10.77.0.3, 10.77.0.9, 10.80.0.0/24]") {
		t.Fatalf("saved list:\n%s", after)
	}
	if backup, err := os.ReadFile(path + ".bak"); err != nil || string(backup) != string(before) {
		t.Fatalf("no backup of the previous file: %v", err)
	}
	if changed, err := AddToList(store.dir, "sgw-u", "allowed_access_peers", "10.77.0.9"); err != nil || changed {
		t.Fatalf("an entry that is already there: changed=%v, %v", changed, err)
	}
	for _, refused := range []struct{ role, field, value string }{
		{"sgw-u", "allowed_access_peers", "8.8.8.8"}, {"sgw-c", "s11_listen", "10.77.0.9"}, {"sgw-c", "subscriber_salt", "x"}, {"mme", "allowed_mme", "10.77.0.9"},
	} {
		if changed, err := AddToList(store.dir, refused.role, refused.field, refused.value); err == nil || changed {
			t.Errorf("%+v was accepted", refused)
		}
	}
	if string(readTestRole(t, path)) != after {
		t.Fatal("a refused change altered the file")
	}
}

func TestRefusalsNameEachMMEOnce(t *testing.T) {
	servers := map[string]string{
		"sgw-c": `{"events":[
			{"at":"2026-12-31T07:00:09Z","kind":"s11","summary":"request from non-allowlisted MME dropped","context":{"peer":"192.168.1.20:2123"}},
			{"at":"2026-12-31T07:00:01Z","kind":"s11","summary":"request from non-allowlisted MME dropped","context":{"peer":"192.168.1.20:2123"}},
			{"at":"2026-12-31T07:00:05Z","kind":"s11","summary":"request from non-allowlisted MME dropped","context":{"peer":"192.168.1.21:2123"}},
			{"kind":"create-session","summary":"default bearer created","context":{"peer":"10.77.0.2:2123"}}]}`,
		"sgw-u": `{"sgwu":{"unauthorizedPeers":7}}`,
	}
	endpoints := map[string]string{}
	for role, body := range servers {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		defer server.Close()
		endpoints[role] = server.URL
	}
	mmes, packets := collectRefusals(context.Background(), func(role string) (string, error) { return endpoints[role], nil })
	last := func(second int) time.Time { return time.Date(2026, 12, 31, 7, 0, second, 0, time.UTC) }
	if !slices.Equal(mmes, []RefusedMME{{netip.MustParseAddr("192.168.1.20"), last(9)}, {netip.MustParseAddr("192.168.1.21"), last(5)}}) || packets != 7 {
		t.Fatalf("MMEs %v, packets %d", mmes, packets)
	}
	if mmes, packets := collectRefusals(context.Background(), func(string) (string, error) { return "", errConfigInput }); mmes != nil || packets != 0 {
		t.Fatalf("without a running gateway: MMEs %v, packets %d", mmes, packets)
	}
}

func TestAMistakeIsNamedByItsField(t *testing.T) {
	store := testConfigStore(t)
	view, err := store.get("pgw-c")
	if err != nil {
		t.Fatal(err)
	}
	for field, change := range map[string]map[string]any{
		"Subscriber DNS servers": {"dns_ipv4": []string{"10.77.0.53"}},
		"Subscriber gateway":     {"ue_pool_prefix": "10.90.0.0/16"},
		"APN uplink bit rate":    {"apn_ambr_uplink_bps": float64(50)},
		"APN":                    {"apn": "not an apn"},
	} {
		if _, err := store.update("pgw-c", view.Revision, change, false); err == nil || !strings.Contains(err.Error(), "rejected "+field+".") {
			t.Errorf("%v: %v, want %q", change, err, field)
		}
	}
}

func TestActiveSessionsComesFromTheSharedCounters(t *testing.T) {
	sgwc := roleStatus{Role: "sgw-c"}
	readSGW(&sgwc, []byte(`{"sgwc":{"activeSessions":3,"activeBearers":4}}`))
	pgwc := roleStatus{Role: "pgw-c"}
	readPGW(&pgwc, []byte("pfcp_sessions_active{apn=\"internet\",node=\"pgw-c\"} 2\n"), "")
	sgwu := roleStatus{Role: "sgw-u"}
	readSGW(&sgwu, []byte(`{"sgwu":{"pfcpSessions":4}}`))
	for _, tc := range []struct {
		role  RoleStatus
		count int
		known bool
	}{{sgwu, 4, true}, {sgwc, 3, true}, {pgwc, 2, true}, {roleStatus{Role: "sgw-u"}, 0, false}} {
		if count, known := tc.role.ActiveSessions(); count != tc.count || known != tc.known {
			t.Errorf("%s: %d, %v", tc.role.Role, count, known)
		}
	}
}
