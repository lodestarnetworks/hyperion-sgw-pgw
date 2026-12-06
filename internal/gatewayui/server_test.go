package gatewayui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Exercise the browser's sign-in, read, save and apply sequence as one session.
func TestOperatorWorkflow(t *testing.T) {
	dir := t.TempDir()
	const role = "sgw-u"
	b, err := os.ReadFile("../../configs/single-host/" + role + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, role+".yaml"), b, 0600); err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	var restarted string
	h, err := NewHandler(Options{ConfigDir: dir, StateDir: state, RestartRole: func(_ context.Context, r string) error { restarted = r; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	var cookie *http.Cookie
	var csrf string
	call := func(method, path string, data any, code int) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(method, "http://127.0.0.1:8090"+path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "http://127.0.0.1:8090")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != code {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, code, rec.Body.String())
		}
		return rec
	}
	call("GET", "/api/config/"+role, nil, 401)
	pw, err := os.ReadFile(filepath.Join(state, "admin-password"))
	if err != nil {
		t.Fatal(err)
	}
	login := call("POST", "/api/login", map[string]string{"password": string(bytes.TrimSpace(pw))}, 200)
	cookie = login.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("operator cookie attributes")
	}
	url := "/api/config/" + role
	var before configView
	if err := json.Unmarshal(call("GET", url, nil, 200).Body.Bytes(), &before); err != nil {
		t.Fatal(err)
	}
	change := map[string]any{"revision": before.Revision, "values": map[string]any{"management_listen": "10.77.0.31:8091"}}
	call("PUT", url, change, 403)
	var session struct {
		CSRF       string
		CanRestart bool
	}
	if err := json.Unmarshal(call("GET", "/api/session", nil, 200).Body.Bytes(), &session); err != nil || session.CSRF == "" || !session.CanRestart {
		t.Fatalf("session info: %v", err)
	}
	csrf = session.CSRF
	call("POST", url+"/validate", change, 200)
	var after configView
	if err := json.Unmarshal(call("PUT", url, change, 200).Body.Bytes(), &after); err != nil || after.Revision == before.Revision {
		t.Fatal("save did not produce a new revision")
	}
	call("POST", "/api/restart/"+role, map[string]string{"revision": before.Revision}, 409)
	if restarted != "" {
		t.Fatal("stale revision restarted service")
	}
	call("POST", "/api/restart/"+role, map[string]string{"revision": after.Revision}, 200)
	if restarted != role {
		t.Fatal("saved revision was not applied")
	}
	call("POST", "/api/logout", nil, 200)
	call("GET", url, nil, 401)
}
