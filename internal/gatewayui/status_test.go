package gatewayui

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCollectStatusMatchesRolesAndDoesNotExposeSubscriber(t *testing.T) {
	sgw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			fmt.Fprint(w, `{"mode":"live-lte","status":"degraded","components":{"sgw-c":"healthy","sgw-u":"degraded"}}`)
		case "/api/v1/dashboard":
			fmt.Fprint(w, `{"sgwc":{"activeSessions":9007199254740993,"activeBearers":0},"events":[{"kind":"create-session","severity":"info","component":"sgw-c","summary":"subscriber 001010000000001","context":{"subscriber":"001010000000001"}},{"kind":"001010000000001","component":"sgw-c"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sgw.Close()
	pgw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusServiceUnavailable)
			fmt.Fprint(w, `{"component":"pgw-c","status":"PFCP association unavailable","healthy":false}`)
		case "/metrics":
			fmt.Fprintln(w, `pfcp_sessions_active{apn="internet",node="pgw-c"} 3`)
			fmt.Fprintln(w, `pfcp_sessions_active{apn="ims",node="pgw-c"} 1`)
			fmt.Fprintln(w, `pfcp_sessions_active{apn="internet",node="pgw-u"} 12`)
		}
	}))
	defer pgw.Close()
	status := collectStatus(context.Background(), func(role string) (string, error) {
		switch role {
		case "sgw-c", "sgw-u":
			return sgw.URL, nil
		case "pgw-c":
			return pgw.URL, nil
		default:
			return "", fmt.Errorf("private diagnostic")
		}
	})
	c, u, p, missing := status.Roles[0], status.Roles[1], status.Roles[2], status.Roles[3]
	if !c.Reachable || c.Healthy || c.Status != "degraded" || c.Error != "" || len(c.Metrics) != 2 || c.Metrics[0].Value != "9007199254740993" || c.Metrics[1].Value != "0" || len(c.Events) != 2 || strings.Contains(strings.Join(c.Events, " "), "001010") {
		t.Fatalf("SGW-C: %#v", c)
	}
	if u.Error == "" || u.Healthy || len(u.Metrics) != 0 {
		t.Fatalf("wrong role accepted: %#v", u)
	}
	if !p.Reachable || p.Healthy || len(p.Metrics) != 1 || p.Metrics[0].Value != "4" {
		t.Fatalf("PGW-C: %#v", p)
	}
	if missing.Reachable || missing.Healthy || missing.Error == "" || strings.Contains(missing.Error, "private") {
		t.Fatalf("missing: %#v", missing)
	}
}

func TestStatusRefusesRedirectAndOversizedDashboard(t *testing.T) {
	var requests atomic.Int64
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer destination.Close()
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			fmt.Fprint(w, `{"component":"pgw-u","healthy":true,"status":"associated"}`)
			return
		}
		fmt.Fprint(w, strings.Repeat("x", (2<<20)+1))
	}))
	defer peer.Close()
	redirect := httptest.NewServer(http.RedirectHandler(destination.URL, http.StatusFound))
	defer redirect.Close()
	rows := collectStatus(context.Background(), func(role string) (string, error) {
		if role == "pgw-u" {
			return peer.URL, nil
		}
		return redirect.URL, nil
	}).Roles
	if requests.Load() != 0 || rows[0].Healthy || !strings.Contains(rows[0].Error, "302") {
		t.Fatal(rows[0])
	}
	if !rows[3].Healthy || !rows[3].Reachable || !strings.Contains(rows[3].Error, "too large") {
		t.Fatal(rows[3])
	}
	for _, bad := range []string{"https://127.0.0.1:80", "http://127.0.0.1:80/secret", "http://user@127.0.0.1:80", "example.org:80", "0.0.0.0:80"} {
		if _, ok := managementBase(bad); ok {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestRoleRespondingRequiresMatchingIdentityAtStartup(t *testing.T) {
	for _, tc := range []struct {
		name string
		role string
		body string
		want bool
	}{
		{"SGW control awaiting association", "sgw-c", `{"mode":"live-lte","components":{"sgw-c":"degraded","sgw-u":"unknown"},"status":"degraded"}`, true},
		{"SGW control includes user plane", "sgw-u", `{"mode":"live-lte","components":{"sgw-c":"healthy","sgw-u":"healthy"},"status":"healthy"}`, false},
		{"PGW user awaiting association", "pgw-u", `{"component":"pgw-u","healthy":false,"status":"associating"}`, true},
		{"Other PGW role", "pgw-u", `{"component":"pgw-c","healthy":true,"status":"associated"}`, false},
		{"No gateway identity", "pgw-u", `{"status":"ok"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/healthz" {
					t.Errorf("unexpected management path %s", r.URL.Path)
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprint(w, tc.body)
			}))
			defer peer.Close()
			if got := RoleResponding(context.Background(), tc.role, peer.URL); got != tc.want {
				t.Fatalf("RoleResponding = %t, want %t", got, tc.want)
			}
		})
	}
}
