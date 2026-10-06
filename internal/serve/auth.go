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
// Plain http still has limits, documented in SECURITY.md: someone who can
// watch the exchange (an open Wi-Fi LAN, a shared network) can try
// passwords against the captured salt, nonce and HMAC offline, at the speed
// the crypt(3) format allows; md5-crypt ($1$) is fast to guess, so the page
// says so (editState.WeakHash). Over the tailnet the exchange is encrypted.
//
// Sessions are random tokens held in memory only (a restart signs everyone
// out), sent as an HttpOnly, SameSite=Strict cookie, and valid only from the
// address that signed in: a cookie copied off the wire is no use elsewhere.
// Nonces are tied to the address that asked for them. Too many failures
// lock sign-in for that address for a while; many failures from many
// addresses lock it for everyone, since a LAN client can claim several
// addresses and a lockout is a cheaper annoyance than a guessed password.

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
	sessionCookie  = "transmog_admin"
	nonceTTL       = 2 * time.Minute
	sessionIdle    = 15 * time.Minute
	sessionMax     = 12 * time.Hour
	maxFailures    = 5  // per address, within failWindow
	maxFailuresAll = 30 // from all addresses together
	failWindow     = 5 * time.Minute
	lockFor        = 5 * time.Minute
	maxNoncesPer   = 8    // open challenges per address
	maxNoncesAll   = 256  // open challenges in all
	maxClients     = 1024 // addresses with recent failures kept in memory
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
	nonces      map[string]nonce    // nonce -> issue
	sessions    map[string]*session // token -> session
	clients     map[string]*client  // address -> recent failures
	failures    []time.Time         // recent failed attempts, all addresses
	lockedUntil time.Time           // sign-in locked for everyone
}

type nonce struct {
	expires time.Time
	addr    string
}

type session struct {
	created, used time.Time
	addr          string
}

// client is one address's failed sign-ins.
type client struct {
	failures    []time.Time
	lockedUntil time.Time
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

// hashKind names a crypt(3) format by its prefix ("$6$"); a hash without
// one is traditional DES.
func hashKind(h string) string {
	if !strings.HasPrefix(h, "$") {
		return "DES"
	}
	if i := strings.Index(h[1:], "$"); i > 0 {
		return h[:i+2]
	}
	return "DES"
}

// WeakHash reports whether the admin password is stored as md5-crypt
// ($1$), which a captured sign-in lets an eavesdropper guess against
// quickly. The page suggests signing in over the tailnet, or changing the
// password so the router stores a stronger hash.
func (a *Auth) WeakHash() bool {
	h, err := a.storedHash()
	return err == nil && hashKind(h) == "$1$"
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

// Challenge returns the salt spec and a fresh one-time nonce for addr.
func (a *Auth) Challenge(addr string) (spec, nonceHex string, err error) {
	h, err := a.storedHash()
	if err != nil {
		return "", "", err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked(addr) {
		return "", "", ErrLocked
	}
	if a.nonces == nil {
		a.nonces = map[string]nonce{}
	}
	now := a.now()
	mine := 0
	for n, x := range a.nonces {
		switch {
		case now.After(x.expires):
			delete(a.nonces, n)
		case x.addr == addr:
			mine++
		}
	}
	// Nobody legitimate needs this many open.
	if mine >= maxNoncesPer || len(a.nonces) >= maxNoncesAll {
		return "", "", ErrLocked
	}
	nonceHex = randomHex(16)
	a.nonces[nonceHex] = nonce{expires: now.Add(nonceTTL), addr: addr}
	return saltSpec(h), nonceHex, nil
}

// Login checks proof = hex(HMAC-SHA256(key: crypt hash, msg: nonce)) and
// returns a session token. The nonce must have been issued to addr, and is
// spent whatever the outcome.
func (a *Auth) Login(nonceHex, proof, addr string) (string, error) {
	h, err := a.storedHash()
	if err != nil {
		return "", err
	}
	want := hmac.New(sha256.New, []byte(h))
	want.Write([]byte(nonceHex))
	got, decErr := hex.DecodeString(proof)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked(addr) {
		return "", ErrLocked
	}
	n, ok := a.nonces[nonceHex]
	delete(a.nonces, nonceHex)
	switch {
	case !ok || a.now().After(n.expires) || n.addr != addr:
		return "", errBadNonce
	case decErr != nil || len(got) != sha256.Size:
		return "", errBadFormat
	case subtle.ConstantTimeCompare(got, want.Sum(nil)) != 1:
		a.fail(addr)
		return "", ErrBadLogin
	}
	// The admin is in: earlier failures were typos, here or elsewhere.
	delete(a.clients, addr)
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

// fail records a failed attempt and locks sign-in after too many: for addr
// after maxFailures, for everyone after maxFailuresAll. Callers hold mu.
func (a *Auth) fail(addr string) {
	now := a.now()
	a.event("failed admin sign-in from " + addr)

	a.failures = append(recentOnly(a.failures, now), now)
	if len(a.failures) >= maxFailuresAll {
		a.lockedUntil = now.Add(lockFor)
		a.failures = nil
		a.event(fmt.Sprintf("admin sign-in locked for everyone for %v after %d failures from several addresses", lockFor, maxFailuresAll))
	}

	if a.clients == nil {
		a.clients = map[string]*client{}
	}
	for k, c := range a.clients { // forget addresses that went quiet
		if c.failures = recentOnly(c.failures, now); len(c.failures) == 0 && !now.Before(c.lockedUntil) {
			delete(a.clients, k)
		}
	}
	c := a.clients[addr]
	if c == nil {
		if len(a.clients) >= maxClients {
			// Failures from this many addresses at once are an attack.
			a.lockedUntil = now.Add(lockFor)
			a.event(fmt.Sprintf("admin sign-in locked for everyone for %v after failures from %d addresses", lockFor, maxClients))
			return
		}
		c = &client{}
		a.clients[addr] = c
	}
	c.failures = append(c.failures, now)
	if len(c.failures) >= maxFailures {
		c.lockedUntil = now.Add(lockFor)
		c.failures = nil
		a.event(fmt.Sprintf("admin sign-in locked for %s for %v after %d failures", addr, lockFor, maxFailures))
	}
}

// recentOnly keeps the times within failWindow of now.
func recentOnly(ts []time.Time, now time.Time) []time.Time {
	out := ts[:0]
	for _, t := range ts {
		if now.Sub(t) < failWindow {
			out = append(out, t)
		}
	}
	return out
}

// locked reports whether addr may not sign in now. Callers hold mu.
func (a *Auth) locked(addr string) bool {
	now := a.now()
	if now.Before(a.lockedUntil) {
		return true
	}
	c := a.clients[addr]
	return c != nil && now.Before(c.lockedUntil)
}

// event reports outside the lock's critical work; OnEvent must not call back.
func (a *Auth) event(text string) {
	if a.OnEvent != nil {
		go a.OnEvent(text)
	}
}

// Session reports whether r carries a live session from the address that
// signed in, refreshing it. The same cookie from another address is
// refused but leaves the session alone, so a copied cookie cannot sign
// the admin out either.
func (a *Auth) Session(r *http.Request) bool {
	if a == nil {
		return false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	addr := peerAddr(r)
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	if !ok {
		return false
	}
	now := a.now()
	if now.Sub(s.used) > sessionIdle || now.Sub(s.created) > sessionMax {
		delete(a.sessions, c.Value)
		return false
	}
	if s.addr != addr {
		return false
	}
	s.used = now
	return true
}

// Logout ends the session r carries, when r comes from its address.
func (a *Auth) Logout(r *http.Request) {
	if a == nil {
		return
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return
	}
	addr := peerAddr(r)
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[c.Value]; ok && s.addr == addr {
		delete(a.sessions, c.Value)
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
