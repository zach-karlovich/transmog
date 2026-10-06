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
// Nonces are tied to the address that asked for them.
//
// Guessing is slowed in two ways. Too many failures lock sign-in for that
// address for a while. And each path (the LAN, the tailnet) has a hold:
// after a failure on a path, every attempt on that path waits, 1 s after
// one recent failure, doubling with each further failure in the last 5
// minutes, up to 30 s. A LAN client can claim many addresses, so the hold
// is shared by everyone on the path, which caps guessing there at about 10
// tries in 5 minutes without letting one device lock the admin out. The
// paths are kept apart so a device on the Wi-Fi can never hold sign-in
// over the tailnet, which is where the page suggests signing in.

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
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

const (
	sessionCookie = "transmog_admin"
	nonceTTL      = 2 * time.Minute
	sessionIdle   = 15 * time.Minute
	sessionMax    = 12 * time.Hour
	maxFailures   = 5 // per address, within failWindow
	failWindow    = 5 * time.Minute
	lockFor       = 5 * time.Minute
	holdFirst     = time.Second      // the path's hold after one recent failure
	holdMax       = 30 * time.Second // the longest hold, reached after 6 recent failures
	maxNoncesPer  = 8                // open challenges per address
	maxNoncesAll  = 256              // open challenges per path
	maxClients    = 1024             // addresses with recent failures kept in memory
	hashCacheTTL  = 30 * time.Second
)

// signPath is the way a sign-in reached the router. Each has its own hold
// and its own pool of open challenges, so the LAN cannot crowd out the
// tailnet.
type signPath int

const (
	pathLAN signPath = iota
	pathTailnet
	numPaths
)

// pathOf sorts a client by its source address. The source, not the
// listener, decides: Linux delivers a packet for the router's tailnet
// address that arrives on br-lan too, so a LAN device can reach the
// tailnet listener, but it cannot complete a connection from a tailnet
// source address: the router routes its answer to Tailscale, not back to
// the LAN, and tailscaled drops such a source arriving off tailscale0.
func pathOf(addr string) signPath {
	if a, err := netip.ParseAddr(addr); err == nil && config.IsTailnet(a.Unmap()) {
		return pathTailnet
	}
	return pathLAN
}

// Errors a sign-in can end with.
var (
	ErrLocked    = errors.New("too many failed sign-ins; try again in a few minutes")
	ErrThrottled = errors.New("sign-in is held after a failed attempt")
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

	mu       sync.Mutex
	nonces   map[string]nonce    // nonce -> issue
	sessions map[string]*session // token -> session
	clients  map[string]*client  // address -> recent failures
	// holds are the recent failures on each path, from any address. They
	// are never evicted, so cycling addresses does not reset them.
	holds [numPaths][]time.Time

	hashMu sync.Mutex
	hash   hashCache
}

// hashCache is the shadow entry as last read, so a burst of challenges
// does not become a burst of reads of a root-only file on flash. It is
// read again when it is older than hashCacheTTL or the file changed.
type hashCache struct {
	hash  string
	err   error
	at    time.Time
	mtime time.Time
	size  int64
}

type nonce struct {
	issued, expires time.Time
	addr            string
}

// HoldError is ErrThrottled with how long the path is held for.
type HoldError struct{ Wait time.Duration }

func (e HoldError) Error() string {
	return fmt.Sprintf("a sign-in failed recently; try again in %d s", retrySeconds(e.Wait))
}

func (e HoldError) Is(target error) bool { return target == ErrThrottled }

// retrySeconds rounds a wait up to whole seconds, at least one, for
// Retry-After.
func retrySeconds(d time.Duration) int {
	s := int((d + time.Second - 1) / time.Second)
	return max(s, 1)
}

type session struct {
	created, used time.Time
	addr          string
	// secure: issued over TLS, so the cookie was marked Secure and the
	// session is never accepted over plain HTTP.
	secure bool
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

// storedHash returns the user's crypt(3) hash, from the cache when the
// shadow file has not changed since it was read.
func (a *Auth) storedHash() (string, error) {
	if a == nil || a.ShadowPath == "" {
		return "", ErrNoAuth
	}
	st, err := os.Stat(a.ShadowPath)
	if err != nil {
		return "", fmt.Errorf("%w: cannot read %s", ErrNoAuth, a.ShadowPath)
	}
	now := a.now()
	a.hashMu.Lock()
	defer a.hashMu.Unlock()
	c := a.hash
	if !c.at.IsZero() && now.Sub(c.at) < hashCacheTTL && now.Sub(c.at) >= 0 && c.mtime.Equal(st.ModTime()) && c.size == st.Size() {
		return c.hash, c.err
	}
	h, err := a.readHash()
	a.hash = hashCache{hash: h, err: err, at: now, mtime: st.ModTime(), size: st.Size()}
	return h, err
}

// readHash reads the user's crypt(3) hash. Only formats the page can
// compute are accepted: md5-crypt ($1$), sha256-crypt ($5$), sha512-crypt ($6$).
func (a *Auth) readHash() (string, error) {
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
// One address may hold maxNoncesPer open challenges. When a path's pool is
// full, the oldest challenge of whichever address holds the most is
// dropped to make room: a newcomer is never refused because others asked
// first.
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
	p := pathOf(addr)
	mine, pool := 0, 0
	for n, x := range a.nonces {
		switch {
		case now.After(x.expires):
			delete(a.nonces, n)
		case pathOf(x.addr) != p:
		case x.addr == addr:
			mine++
			pool++
		default:
			pool++
		}
	}
	// Nobody legitimate needs this many open.
	if mine >= maxNoncesPer {
		return "", "", ErrLocked
	}
	if pool >= maxNoncesAll {
		a.evictBusiest(p)
	}
	nonceHex = randomHex(16)
	a.nonces[nonceHex] = nonce{issued: now, expires: now.Add(nonceTTL), addr: addr}
	return saltSpec(h), nonceHex, nil
}

// evictBusiest drops the oldest open challenge of the address on path p
// that holds the most (the one with the oldest challenge among equals).
// Callers hold mu.
func (a *Auth) evictBusiest(p signPath) {
	type holder struct {
		count  int
		oldest string // nonce
	}
	by := map[string]*holder{}
	for n, x := range a.nonces {
		if pathOf(x.addr) != p {
			continue
		}
		h := by[x.addr]
		if h == nil {
			h = &holder{}
			by[x.addr] = h
		}
		h.count++
		if h.oldest == "" || x.issued.Before(a.nonces[h.oldest].issued) {
			h.oldest = n
		}
	}
	var victim *holder
	for _, h := range by {
		if victim == nil || h.count > victim.count ||
			(h.count == victim.count && a.nonces[h.oldest].issued.Before(a.nonces[victim.oldest].issued)) {
			victim = h
		}
	}
	if victim != nil {
		delete(a.nonces, victim.oldest)
	}
}

// Login checks proof = hex(HMAC-SHA256(key: crypt hash, msg: nonce)) and
// returns a session token. The nonce must have been issued to addr, and is
// spent whatever the outcome. secure records that the sign-in arrived over
// TLS; the session is then only ever accepted over TLS.
func (a *Auth) Login(nonceHex, proof, addr string, secure bool) (string, error) {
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
	// Held, not spent: the admin's own retry after the wait still has its
	// nonce.
	p := pathOf(addr)
	if wait := a.holdLeft(p); wait > 0 {
		return "", HoldError{Wait: wait}
	}
	n, ok := a.nonces[nonceHex]
	delete(a.nonces, nonceHex)
	switch {
	case !ok || a.now().After(n.expires) || n.addr != addr:
		return "", errBadNonce
	case decErr != nil || len(got) != sha256.Size:
		return "", errBadFormat
	case subtle.ConstantTimeCompare(got, want.Sum(nil)) != 1:
		a.fail(addr, p)
		return "", ErrBadLogin
	}
	// The admin is in: earlier failures from here were typos.
	delete(a.clients, addr)
	if a.sessions == nil {
		a.sessions = map[string]*session{}
	}
	token := randomHex(32)
	now := a.now()
	a.sessions[token] = &session{created: now, used: now, addr: addr, secure: secure}
	a.event("admin signed in from " + addr)
	return token, nil
}

// fail records a failed attempt: it holds the path (see holdLeft) and
// locks addr after maxFailures. Callers hold mu.
func (a *Auth) fail(addr string, p signPath) {
	now := a.now()
	a.event("failed admin sign-in from " + addr)
	// Only the count up to the cap matters; older entries beyond it would
	// not lengthen the hold.
	h := append(recentOnly(a.holds[p], now), now)
	if len(h) > holdSteps {
		h = append(h[:0], h[len(h)-holdSteps:]...)
	}
	a.holds[p] = h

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
			// Failures from this many addresses at once are an attack the
			// path's hold already slows (it is not evicted); keep memory
			// bounded by forgetting the address that failed longest ago.
			a.evictQuietest()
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

// holdSteps is how many recent failures it takes to reach holdMax:
// holdFirst doubled holdSteps-1 times is past it.
const holdSteps = 6

// holdLeft is how long attempts on path p must still wait: holdFirst after
// the last failure on the path, doubled for each other failure there in
// the last failWindow, at most holdMax. Callers hold mu.
func (a *Auth) holdLeft(p signPath) time.Duration {
	now := a.now()
	h := recentOnly(a.holds[p], now)
	a.holds[p] = h
	if len(h) == 0 {
		return 0
	}
	hold := min(holdFirst<<(len(h)-1), holdMax)
	if left := h[len(h)-1].Add(hold).Sub(now); left > 0 {
		return left
	}
	return 0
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

// evictQuietest drops the tracked address whose last failure is oldest.
// Callers hold mu.
func (a *Auth) evictQuietest() {
	var (
		victim string
		oldest time.Time
	)
	for k, c := range a.clients {
		last := c.lockedUntil
		if n := len(c.failures); n > 0 && c.failures[n-1].After(last) {
			last = c.failures[n-1]
		}
		if victim == "" || last.Before(oldest) {
			victim, oldest = k, last
		}
	}
	delete(a.clients, victim)
}

// locked reports whether addr may not sign in now. Callers hold mu.
func (a *Auth) locked(addr string) bool {
	c := a.clients[addr]
	return c != nil && a.now().Before(c.lockedUntil)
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
	if s.addr != addr || (s.secure && r.TLS == nil) {
		return false
	}
	s.used = now
	return true
}

// Logout ends the session r carries, when r comes from its address and,
// for a session issued over TLS, over TLS: the same rules as Session, so a
// cookie replayed on plain HTTP cannot sign the admin out either.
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
	if s, ok := a.sessions[c.Value]; ok && s.addr == addr && (!s.secure || r.TLS != nil) {
		delete(a.sessions, c.Value)
	}
}

// sessionCookieFor builds the session cookie; secure marks it for HTTPS
// only, so a browser never sends it over plain HTTP.
func sessionCookieFor(token string, maxAge int, secure bool) *http.Cookie {
	return &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: secure,
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand: " + err.Error()) // never happens on Linux or macOS
	}
	return hex.EncodeToString(b)
}
