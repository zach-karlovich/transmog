package serve

// Admin sign-in for changing settings, with the router's admin password
// (root's, which is also the GL admin page's).
//
// The page is plain http, so the password must never cross the network. As
// in GL's own login, this is a challenge-response: the server hands out the
// salt part of root's crypt(3) hash from /etc/shadow and a one-time nonce;
// the browser computes crypt(password, salt), then HMAC-SHA256 of the nonce
// keyed with that hash, and sends only the HMAC. The server computes the
// same HMAC from the stored hash and compares in constant time. The stored
// hash therefore never leaves the router, and a captured HMAC is useless
// once its nonce is spent.
//
// Sessions are random tokens held in memory only (a restart signs everyone
// out), sent as an HttpOnly, SameSite=Strict cookie. Too many failures lock
// sign-in for a while, for everyone: the LAN is small, and a lockout is a
// cheaper annoyance than a guessed password.

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookie = "transmog_admin"
	nonceTTL      = 2 * time.Minute
	sessionIdle   = 15 * time.Minute
	sessionMax    = 12 * time.Hour
	maxFailures   = 5
	failWindow    = 5 * time.Minute
	lockFor       = 5 * time.Minute
)

// Errors a sign-in can end with.
var (
	ErrLocked    = errors.New("too many failed sign-ins; try again in a few minutes")
	ErrBadLogin  = errors.New("wrong password")
	ErrNoAuth    = errors.New("sign-in is not available here")
	errBadNonce  = errors.New("the sign-in challenge expired; try again")
	errBadFormat = errors.New("malformed sign-in")
)

// Auth verifies the admin password against a shadow file.
type Auth struct {
	ShadowPath string // /etc/shadow on the router; "" disables sign-in
	User       string // "root"
	Now        func() time.Time
	// OnEvent, if set, records sign-ins and failures (the journal).
	OnEvent func(text string)

	mu          sync.Mutex
	nonces      map[string]time.Time // nonce -> expiry
	sessions    map[string]*session  // token -> session
	failures    []time.Time          // recent failed attempts
	lockedUntil time.Time
}

type session struct {
	created, used time.Time
	addr          string
}

func (a *Auth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// storedHash reads the user's crypt(3) hash. Only formats the page can
// compute are accepted: md5-crypt ($1$), sha256-crypt ($5$), sha512-crypt ($6$).
func (a *Auth) storedHash() (string, error) {
	if a == nil || a.ShadowPath == "" {
		return "", ErrNoAuth
	}
	f, err := os.Open(a.ShadowPath)
	if err != nil {
		return "", fmt.Errorf("%w: cannot read %s", ErrNoAuth, a.ShadowPath)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Split(sc.Text(), ":")
		if len(fields) < 2 || fields[0] != a.User {
			continue
		}
		h := fields[1]
		switch {
		case h == "" || strings.HasPrefix(h, "!") || strings.HasPrefix(h, "*"):
			return "", fmt.Errorf("%w: %s has no password set; set one in the router's admin page first", ErrNoAuth, a.User)
		case strings.HasPrefix(h, "$1$"), strings.HasPrefix(h, "$5$"), strings.HasPrefix(h, "$6$"):
			return h, nil
		}
		return "", fmt.Errorf("%w: the password hash format (%s) is not supported", ErrNoAuth, hashKind(h))
	}
	return "", fmt.Errorf("%w: no %s entry", ErrNoAuth, a.User)
}

func hashKind(h string) string {
	if i := strings.Index(h[1:], "$"); strings.HasPrefix(h, "$") && i > 0 {
		return h[:i+2]
	}
	return "DES"
}

// saltSpec is everything but the hash itself: "$6$rounds=5000$salt".
func saltSpec(hash string) string {
	return hash[:strings.LastIndex(hash, "$")]
}

// Available says whether sign-in can work here, and why not.
func (a *Auth) Available() (bool, string) {
	if _, err := a.storedHash(); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// Challenge returns the salt spec and a fresh one-time nonce.
func (a *Auth) Challenge() (spec, nonce string, err error) {
	h, err := a.storedHash()
	if err != nil {
		return "", "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked() {
		return "", "", ErrLocked
	}
	if a.nonces == nil {
		a.nonces = map[string]time.Time{}
	}
	now := a.now()
	for n, exp := range a.nonces {
		if now.After(exp) {
			delete(a.nonces, n)
		}
	}
	if len(a.nonces) > 64 { // nobody legitimate needs this many open
		return "", "", ErrLocked
	}
	nonce = randomHex(16)
	a.nonces[nonce] = now.Add(nonceTTL)
	return saltSpec(h), nonce, nil
}

// Login checks proof = hex(HMAC-SHA256(key: crypt hash, msg: nonce)) and
// returns a session token. The nonce is spent whatever the outcome.
func (a *Auth) Login(nonce, proof, addr string) (string, error) {
	h, err := a.storedHash()
	if err != nil {
		return "", err
	}
	want := hmac.New(sha256.New, []byte(h))
	want.Write([]byte(nonce))
	got, decErr := hex.DecodeString(proof)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked() {
		return "", ErrLocked
	}
	exp, ok := a.nonces[nonce]
	delete(a.nonces, nonce)
	switch {
	case !ok || a.now().After(exp):
		return "", errBadNonce
	case decErr != nil || len(got) != sha256.Size:
		return "", errBadFormat
	case subtle.ConstantTimeCompare(got, want.Sum(nil)) != 1:
		a.fail(addr)
		return "", ErrBadLogin
	}
	a.failures = nil
	if a.sessions == nil {
		a.sessions = map[string]*session{}
	}
	token := randomHex(32)
	now := a.now()
	a.sessions[token] = &session{created: now, used: now, addr: addr}
	a.event("admin signed in from " + addr)
	return token, nil
}

// fail records a failed attempt and locks sign-in after too many. Callers hold mu.
func (a *Auth) fail(addr string) {
	now := a.now()
	recent := a.failures[:0]
	for _, t := range a.failures {
		if now.Sub(t) < failWindow {
			recent = append(recent, t)
		}
	}
	a.failures = append(recent, now)
	a.event("failed admin sign-in from " + addr)
	if len(a.failures) >= maxFailures {
		a.lockedUntil = now.Add(lockFor)
		a.failures = nil
		a.event(fmt.Sprintf("admin sign-in locked for %v after %d failures", lockFor, maxFailures))
	}
}

func (a *Auth) locked() bool { return a.now().Before(a.lockedUntil) }

// event reports outside the lock's critical work; OnEvent must not call back.
func (a *Auth) event(text string) {
	if a.OnEvent != nil {
		go a.OnEvent(text)
	}
}

// Session reports whether r carries a live session, refreshing it.
func (a *Auth) Session(r *http.Request) bool {
	if a == nil {
		return false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	now := a.now()
	if !ok || now.Sub(s.used) > sessionIdle || now.Sub(s.created) > sessionMax {
		delete(a.sessions, c.Value)
		return false
	}
	s.used = now
	return true
}

// Logout ends the session r carries.
func (a *Auth) Logout(r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && a != nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
}

func sessionCookieFor(token string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error()) // never happens on Linux or macOS
	}
	return hex.EncodeToString(b)
}
