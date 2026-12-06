// Package gatewayui serves the operator console for the four gateway processes.
package gatewayui

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed static
var assets embed.FS

type Options struct {
	ConfigDir, StateDir, ServiceManager, BinDir string
	// RestartRole manages only the four child processes owned by the isolated demo.
	RestartRole func(context.Context, string) error
}

type server struct {
	store     *configStore
	auth      auth
	opts      Options
	systemctl string
}

func NewHandler(opts Options) (http.Handler, error) {
	store, err := newConfigStore(opts.ConfigDir)
	if err != nil {
		return nil, err
	}
	password, err := loadPassword(opts.StateDir)
	if err != nil {
		return nil, err
	}
	s := &server{store: store, opts: opts, auth: auth{password: password, sessions: make(map[string]session), attempts: make(map[string]attempts)}}
	switch opts.ServiceManager {
	case "", "none":
	case "systemd", "systemd-user":
		s.systemctl, err = exec.LookPath("systemctl")
		if err != nil {
			return nil, err
		}
		if !filepath.IsAbs(opts.BinDir) {
			return nil, errors.New("restart control requires an absolute -bin-dir for the installed gateway daemons")
		}
	default:
		return nil, errors.New("unknown -service-manager (choose none, systemd or systemd-user)")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/session", s.sessionInfo)
	mux.HandleFunc("POST /api/login", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Password string `json:"password"`
		}
		if readJSON(w, r, &req) {
			s.auth.login(w, r, req.Password)
		}
	})
	mux.HandleFunc("POST /api/logout", s.protect(func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie(cookieName)
		s.auth.mu.Lock()
		delete(s.auth.sessions, c.Value)
		s.auth.mu.Unlock()
		setCookie(w, r, "", -1)
		reply(w, 200, map[string]bool{"authenticated": false})
	}))
	mux.HandleFunc("GET /api/status", s.protect(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, collectStatus(r.Context(), s.store.managementEndpoint))
	}))
	mux.HandleFunc("GET /api/config/{role}", s.protect(func(w http.ResponseWriter, r *http.Request) {
		view, err := s.store.get(r.PathValue("role"))
		configResult(w, view, err)
	}))
	mux.HandleFunc("POST /api/config/{role}/validate", s.protect(s.edit))
	mux.HandleFunc("PUT /api/config/{role}", s.protect(s.edit))
	mux.HandleFunc("POST /api/restart/{role}", s.protect(s.restart))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { fail(w, 404, "Unknown endpoint.") })
	static, _ := fs.Sub(assets, "static")
	files := http.FileServerFS(static)
	for _, path := range []string{"/{$}", "/app.js", "/style.css"} {
		mux.Handle("GET "+path, files)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		if r.TLS == nil && !localHost(r.Host) {
			fail(w, 403, "Use the local address for HTTP, or configure HTTPS.")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			origin := r.Header.Get("Origin")
			if origin != "" {
				u, err := url.Parse(origin)
				scheme := "http"
				if r.TLS != nil {
					scheme = "https"
				}
				if err != nil || u.Scheme != scheme || !strings.EqualFold(u.Host, r.Host) {
					fail(w, 403, "Origin does not match this console.")
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}

func localHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.EqualFold(host, "localhost") || net.ParseIP(strings.Trim(host, "[]")).IsLoopback()
}
func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, message string) {
	reply(w, status, map[string]string{"error": message})
}
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt != "application/json" {
		fail(w, 415, "Use application/json.")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "Invalid JSON request.")
		return false
	}
	return true
}
func (s *server) protect(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, ses, ok := s.auth.lookup(r)
		if !ok {
			fail(w, 401, "Sign in to continue.")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(ses.csrf)) != 1 {
			fail(w, 403, "Session check failed. Refresh the page and try again.")
			return
		}
		next(w, r)
	}
}
func (s *server) sessionInfo(w http.ResponseWriter, r *http.Request) {
	_, ses, ok := s.auth.lookup(r)
	reply(w, 200, map[string]any{"authenticated": ok, "csrf": ses.csrf, "canRestart": ok && (s.systemctl != "" || s.opts.RestartRole != nil)})
}
func configResult(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		reply(w, 200, v)
	case errors.Is(err, errConfigRole):
		fail(w, 404, "Unknown gateway role.")
	case errors.Is(err, errConfigConflict):
		fail(w, 409, "Configuration changed on disk. Reload it before continuing.")
	case errors.Is(err, errConfigInput):
		fail(w, 400, err.Error())
	default:
		log.Printf("Configuration operation failed: %v", err)
		fail(w, 500, "Configuration operation failed. Check the console log and file permissions.")
	}
}
func (s *server) edit(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Revision string         `json:"revision"`
		Values   map[string]any `json:"values"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if req.Revision == "" || req.Values == nil {
		fail(w, 400, "Supply a configuration revision and field values.")
		return
	}
	save := r.Method == "PUT"
	role := r.PathValue("role")
	v, err := s.store.update(role, req.Revision, req.Values, save)
	if err == nil && save {
		log.Printf("Saved configuration for %s", role)
	}
	configResult(w, v, err)
}

var errRestart = errors.New("restart failed")

func (s *server) restart(w http.ResponseWriter, r *http.Request) {
	if s.systemctl == "" && s.opts.RestartRole == nil {
		fail(w, 403, "Service restart control is disabled on this console.")
		return
	}
	var req struct {
		Revision string `json:"revision"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	role := r.PathValue("role")
	err := s.store.withRevision(role, req.Revision, func() error {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		if s.opts.RestartRole != nil {
			return s.opts.RestartRole(ctx, role)
		}
		return restartSystemd(ctx, s.systemctl, s.opts.ServiceManager, s.opts.BinDir, s.store.dir, role)
	})
	if errors.Is(err, errConfigInput) || errors.Is(err, errConfigRole) || errors.Is(err, errConfigConflict) {
		configResult(w, nil, err)
		return
	}
	if err != nil {
		log.Printf("Restart for %s did not complete: %v", role, err)
		fail(w, 503, "Restart could not be confirmed. Check the console log, controller state preflight and service journal.")
		return
	}
	log.Printf("Restarted %s", role)
	reply(w, 200, map[string]string{"message": "Service restarted. Check the role's live health."})
}

// Listen permits plain HTTP only on loopback. An inherited TCP listener lets
// the local demo keep the web port outside its private gateway network.
func Listen(address string, fd int, tls bool) (net.Listener, error) {
	var listener net.Listener
	var err error
	if fd >= 0 {
		if fd < 3 {
			return nil, errors.New("invalid listener descriptor")
		}
		file := os.NewFile(uintptr(fd), "console-listener")
		if file == nil {
			return nil, errors.New("invalid listener descriptor")
		}
		listener, err = net.FileListener(file)
		file.Close()
	} else {
		listener, err = net.Listen("tcp", address)
	}
	if err != nil {
		return nil, err
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || (!tls && !addr.IP.IsLoopback()) {
		listener.Close()
		return nil, errors.New("HTTP requires a loopback listener; provide -tls-cert and -tls-key for a network listener")
	}
	return listener, nil
}
