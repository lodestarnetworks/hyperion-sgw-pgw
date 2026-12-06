package gatewayui

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const cookieName = "hyperion_gateway_session"

type session struct {
	csrf    string
	expires time.Time
}

type attempts struct {
	count int
	until time.Time
}

type auth struct {
	mu       sync.Mutex
	password [32]byte
	sessions map[string]session
	attempts map[string]attempts
}

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// A hard link publishes a fully written first-login password even if two
// consoles start at the same time. An existing operator password wins.
func loadPassword(dir string) ([32]byte, error) {
	var empty [32]byte
	if err := os.MkdirAll(dir, 0700); err != nil {
		return empty, err
	}
	path := filepath.Join(dir, "admin-password")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		f, err := os.CreateTemp(dir, ".password-*")
		if err != nil {
			return empty, err
		}
		defer os.Remove(f.Name())
		_, err = fmt.Fprintln(f, token())
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return empty, err
		}
		if closeErr != nil {
			return empty, closeErr
		}
		if err = os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
			return empty, err
		}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 2048 {
		return empty, errors.New("admin-password must be a private regular file (mode 0600)")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty, err
	}
	for len(data) > 0 && (data[len(data)-1] == '\n' || data[len(data)-1] == '\r') {
		data = data[:len(data)-1]
	}
	if len(data) < 16 {
		return empty, errors.New("admin-password requires at least 16 characters")
	}
	return sha256.Sum256(data), nil
}

func (a *auth) lookup(r *http.Request) (string, session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return "", session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok || !s.expires.After(time.Now()) {
		delete(a.sessions, c.Value)
		return "", session{}, false
	}
	return c.Value, s, true
}

func setCookie(w http.ResponseWriter, r *http.Request, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (a *auth) login(w http.ResponseWriter, r *http.Request, password string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	for k, v := range a.attempts {
		if !v.until.After(now) {
			delete(a.attempts, k)
		}
	}
	last := a.attempts[peer]
	if last.count >= 8 || len(a.attempts) >= 4096 {
		w.Header().Set("Retry-After", "60")
		fail(w, 429, "Too many sign-in attempts. Try again in a minute.")
		return
	}
	digest := sha256.Sum256([]byte(password))
	if subtle.ConstantTimeCompare(a.password[:], digest[:]) != 1 {
		a.attempts[peer] = attempts{last.count + 1, now.Add(time.Minute)}
		fail(w, 401, "Incorrect operator password.")
		return
	}
	delete(a.attempts, peer)
	for k, v := range a.sessions {
		if !v.expires.After(now) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 256 {
		fail(w, 503, "Too many active sessions.")
		return
	}
	if c, err := r.Cookie(cookieName); err == nil {
		delete(a.sessions, c.Value)
	}
	id := token()
	s := session{token(), now.Add(8 * time.Hour)}
	a.sessions[id] = s
	setCookie(w, r, id, 8*3600)
	reply(w, 200, map[string]any{"authenticated": true, "csrf": s.csrf})
}
