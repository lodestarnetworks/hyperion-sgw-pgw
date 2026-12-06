package gatewayui

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestFirstStartPassword(t *testing.T) {
	dir := t.TempDir()
	const instances = 8
	results := make(chan [32]byte, instances)
	var wg sync.WaitGroup
	for range instances {
		wg.Go(func() {
			hash, err := loadPassword(dir)
			if err != nil {
				t.Error(err)
				return
			}
			results <- hash
		})
	}
	wg.Wait()
	close(results)
	path := filepath.Join(dir, "admin-password")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected := sha256.Sum256([]byte(strings.TrimRight(string(b), "\r\n")))
	for hash := range results {
		if hash != expected {
			t.Fatal("concurrent starts loaded different passwords")
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("first-login file must be private", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPassword(dir); err == nil {
		t.Fatal("loaded a public password file")
	}
}

func TestOperatorSignInBoundaries(t *testing.T) {
	h, err := NewHandler(Options{ConfigDir: t.TempDir(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, host, origin, path string
		want                       int
	}{
		{"GET", "localhost:8090", "", "/", http.StatusOK},
		{"GET", "localhost:8090", "", "/app.js", http.StatusOK},
		{"GET", "192.0.2.5:8090", "", "/", http.StatusForbidden},
		{"GET", "localhost:8090", "", "/api/status", http.StatusUnauthorized},
		{"POST", "localhost:8090", "http://example.test", "/api/login", http.StatusForbidden},
	} {
		req := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		req.Header.Set("Origin", tc.origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s %s: got HTTP %d, want %d", tc.method, tc.path, rec.Code, tc.want)
		}
	}
}
