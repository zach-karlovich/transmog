package serve

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// ---- where the page listens ---------------------------------------------

// routerOnCGNAT is a router whose uplink (a phone hotspot) hands out an
// address in 100.64.0.0/10, the range Tailscale also uses.
var routerOnCGNAT = NetState{
	Locals: []platform.LocalAddr{
		{Interface: "lo", Addr: netip.MustParseAddr("127.0.0.1")},
		{Interface: "br-lan", Addr: netip.MustParseAddr("192.168.8.1")},
		{Interface: "apclix0", Addr: netip.MustParseAddr("100.64.0.77")},
		{Interface: "eth0", Addr: netip.MustParseAddr("10.20.0.5")},
		{Interface: "tailscale0", Addr: netip.MustParseAddr("100.64.0.7")},
		{Interface: "tailscale0", Addr: netip.MustParseAddr("fd7a:115c:a1e0::7")},
	},
	Uplinks: []string{"apclix0", "eth0"},
}

func TestCheckBindNeverServesTheUplink(t *testing.T) {
	cases := []struct {
		addr   string
		router bool
		ok     bool
	}{
		{"127.0.0.1:8088", true, true},
		{"192.168.8.1:8088", true, true},
		{"100.64.0.7:8088", true, true},          // tailscale0
		{"100.64.0.77:8088", true, false},        // CGNAT address on the uplink
		{"100.64.0.77:8088", false, false},       // refused off the router too: not a Tailscale interface
		{"10.20.0.5:8088", true, false},          // the upstream network, private but the WAN
		{"0.0.0.0:8088", true, false},            // wildcard
		{"192.168.8.99:8088", true, false},       // not on any interface (retried later)
		{"[fd7a:115c:a1e0::7]:8088", true, true}, // tailnet IPv6 on tailscale0
	}
	for _, c := range cases {
		err := checkBind(netip.MustParseAddrPort(c.addr), routerOnCGNAT, c.router)
		if (err == nil) != c.ok {
			t.Errorf("%s (router %v): err %v, want ok %v", c.addr, c.router, err, c.ok)
		}
	}
	err := checkBind(netip.MustParseAddrPort("192.168.8.99:8088"), routerOnCGNAT, true)
	if !errors.Is(err, errNotLocal) {
		t.Errorf("an address not up yet should be retried: %v", err)
	}
	// A LAN address that ends up on the uplink (a misdetected
	// router_lan_ip) is refused like any other WAN address.
	st := routerOnCGNAT
	st.Uplinks = []string{"br-lan"}
	if err := checkBind(netip.MustParseAddrPort("192.168.8.1:8088"), st, true); err == nil {
		t.Error("an address on an uplink interface was accepted")
	}
}

func TestTailnetCandidatesComeOnlyFromTailscale(t *testing.T) {
	// tailscaled not answering: interface addresses only, and only from a
	// Tailscale interface. The hotspot's CGNAT address never qualifies.
	got := tailnetCandidates(nil, routerOnCGNAT.Locals)
	if want := []netip.Addr{netip.MustParseAddr("100.64.0.7")}; !reflect.DeepEqual(got, want) {
		t.Fatalf("without tailscaled: %v, want %v", got, want)
	}
	// tailscaled answering: it must also claim the address.
	reported := []netip.Addr{netip.MustParseAddr("100.64.0.77"), netip.MustParseAddr("100.64.0.9")}
	if got := tailnetCandidates(reported, routerOnCGNAT.Locals); len(got) != 0 {
		t.Fatalf("an address tailscaled reports must also sit on tailscale0: %v", got)
	}
	reported = append(reported, netip.MustParseAddr("100.64.0.7"))
	if got := tailnetCandidates(reported, routerOnCGNAT.Locals); len(got) != 1 || got[0] != netip.MustParseAddr("100.64.0.7") {
		t.Fatalf("with tailscaled: %v", got)
	}
}

func freeLoopbackPort(t *testing.T) netip.AddrPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	ln.Close()
	return ap
}

func listening(ap netip.AddrPort) bool {
	c, err := net.DialTimeout("tcp", ap.String(), 200*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// A refused address is never bound; an address the check starts refusing
// while it is served is closed, and bound again once it passes.
func TestListenersFollowTheCheck(t *testing.T) {
	ap := freeLoopbackPort(t)
	var refuse atomic.Bool
	refuse.Store(true)
	hosts := NewHostSet()
	l := &Listeners{
		Server: &http.Server{Handler: http.NotFoundHandler()},
		Hosts:  hosts,
		Port:   ap.Port(),
		Fixed:  []netip.AddrPort{ap},
		Check: func(aps []netip.AddrPort) []error {
			errs := make([]error, len(aps))
			if refuse.Load() {
				for i := range errs {
					errs[i] = errors.New("on the uplink")
				}
			}
			return errs
		},
		every: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	time.Sleep(100 * time.Millisecond)
	if listening(ap) || hosts.Allowed(ap.String()) {
		t.Fatal("a refused address was bound")
	}
	refuse.Store(false)
	waitFor(t, func() bool { return listening(ap) && hosts.Allowed(ap.String()) })
	refuse.Store(true)
	waitFor(t, func() bool { return !listening(ap) && !hosts.Allowed(ap.String()) })
	refuse.Store(false)
	waitFor(t, func() bool { return listening(ap) })
}

// selfSignedPEM is a throwaway key and certificate for name (and
// 127.0.0.1), valid until notAfter, as the pair tailscaled hands out: key
// and chain in one PEM.
func selfSignedPEM(t *testing.T, name string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		DNSNames: []string{name}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalPKCS8PrivateKey(key)
	var out []byte
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})...)
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	return out
}

// Without a certificate the address is served over plain HTTP; once
// tailscaled hands one out, the listener comes back as HTTPS and a session
// signed in there carries a Secure cookie.
func TestListenersUpgradeToTLSWhenACertificateArrives(t *testing.T) {
	ap := freeLoopbackPort(t)
	var haveCert atomic.Bool
	pemPair := selfSignedPEM(t, "beryl.tail1234.ts.net", time.Now().Add(90*24*time.Hour))
	var fetches atomic.Int32
	tt := &TailnetTLS{Refresh: 30 * time.Millisecond, Fetch: func(context.Context) (string, []byte, error) {
		fetches.Add(1)
		if !haveCert.Load() {
			return "", nil, errors.New("HTTPS is not enabled for this tailnet")
		}
		return "beryl.tail1234.ts.net", pemPair, nil
	}}
	var sawTLS atomic.Bool
	l := &Listeners{
		Server: &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawTLS.Store(r.TLS != nil)
			w.WriteHeader(http.StatusNoContent)
		})},
		Hosts: NewHostSet(), Port: ap.Port(), Fixed: []netip.AddrPort{ap},
		TLS:        tt,
		secureAddr: func(a netip.Addr) bool { return a.IsLoopback() },
		every:      20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { l.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	waitFor(t, func() bool { return listening(ap) })
	if tt.Config() != nil {
		t.Fatal("a config without a certificate")
	}
	plain := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if resp, err := plain.Get("http://" + ap.String() + "/"); err != nil || resp.StatusCode != 204 || sawTLS.Load() {
		t.Fatalf("plain http before the certificate: %v %v", resp, err)
	}

	haveCert.Store(true)
	secure := &http.Client{Timeout: time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	waitFor(t, func() bool {
		resp, err := secure.Get("https://" + ap.String() + "/")
		return err == nil && resp.StatusCode == 204
	})
	if !sawTLS.Load() || tt.Domain() != "beryl.tail1234.ts.net" {
		t.Fatalf("not served over TLS: saw %v, domain %q", sawTLS.Load(), tt.Domain())
	}
	if resp, err := plain.Get("http://" + ap.String() + "/"); err != nil || resp.StatusCode != http.StatusMovedPermanently {
		t.Fatalf("plain http on the TLS listener: %v %v", resp, err)
	}
	// Read again every Refresh (30 ms here), not every tick (20 ms).
	n := fetches.Load()
	time.Sleep(200 * time.Millisecond)
	if more := fetches.Load() - n; more < 3 || more > 8 {
		t.Errorf("fetched %d more times in 200 ms with a 30 ms refresh", more)
	}
}

func TestNewListenersDefaults(t *testing.T) {
	lan := netip.MustParseAddr("192.168.8.1")
	r := NewListeners(&http.Server{}, NewHostSet(), 8088, true, lan, nil)
	if len(r.Fixed) != 1 || r.Fixed[0] != netip.AddrPortFrom(lan, 8088) || r.Discover == nil || r.Check == nil {
		t.Fatalf("router: %+v", r)
	}
	c := NewListeners(&http.Server{}, NewHostSet(), 8088, false, lan, nil)
	if len(c.Fixed) != 1 || !c.Fixed[0].Addr().IsLoopback() || c.Discover != nil {
		t.Fatalf("client: %+v", c)
	}
	flag := []netip.AddrPort{netip.MustParseAddrPort("100.64.0.7:9000")}
	f := NewListeners(&http.Server{}, NewHostSet(), 8088, true, lan, flag)
	if !reflect.DeepEqual(f.Fixed, flag) || f.Discover != nil || f.Check == nil {
		t.Fatalf("--listen: %+v", f)
	}
}

// ---- sign-in -------------------------------------------------------------

func newTestAuth(t *testing.T, hash string) *Auth {
	t.Helper()
	shadow := filepath.Join(t.TempDir(), "shadow")
	if err := os.WriteFile(shadow, []byte("root:"+hash+":19000:0:99999:7:::\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Auth{ShadowPath: shadow, User: "root"}
}

func proofFor(hash, nonce string) string {
	m := hmac.New(sha256.New, []byte(hash))
	m.Write([]byte(nonce))
	return hex.EncodeToString(m.Sum(nil))
}

func signInAs(t *testing.T, a *Auth, hash, addr string) (string, error) {
	t.Helper()
	_, n, err := a.Challenge(addr)
	if err != nil {
		return "", err
	}
	return a.Login(n, proofFor(hash, n), addr, false)
}

func requestFrom(addr, token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	r.RemoteAddr = addr + ":40000"
	if token != "" {
		r.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	}
	return r
}

func TestSessionIsBoundToTheAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	token, err := signInAs(t, a, testHash, "192.168.8.23")
	if err != nil {
		t.Fatal(err)
	}
	if !a.Session(requestFrom("192.168.8.23", token)) {
		t.Fatal("own address refused")
	}
	if a.Session(requestFrom("192.168.8.66", token)) {
		t.Fatal("a copied cookie worked from another address")
	}
	// The stranger's attempt neither works nor signs the admin out.
	a.Logout(requestFrom("192.168.8.66", token))
	if !a.Session(requestFrom("192.168.8.23", token)) {
		t.Fatal("the session ended after a stranger used its cookie")
	}
	a.Logout(requestFrom("192.168.8.23", token))
	if a.Session(requestFrom("192.168.8.23", token)) {
		t.Fatal("still signed in after Logout")
	}
	// Logout without a session, or without Auth at all, is harmless.
	a.Logout(requestFrom("192.168.8.23", ""))
	var none *Auth
	none.Logout(requestFrom("192.168.8.23", token))
	if none.Session(requestFrom("192.168.8.23", token)) {
		t.Fatal("nil Auth has a session")
	}
}

// A session issued over HTTPS is marked Secure and never accepted over
// plain HTTP, even from the same address: the cookie must not be replayed
// on the unencrypted side.
func TestSessionIssuedOverTLSStaysOnTLS(t *testing.T) {
	a := newTestAuth(t, testHash)
	_, n, err := a.Challenge("100.64.0.9")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Login(n, proofFor(testHash, n), "100.64.0.9", true)
	if err != nil {
		t.Fatal(err)
	}
	plain := requestFrom("100.64.0.9", token)
	if a.Session(plain) {
		t.Fatal("a TLS session was accepted over plain http")
	}
	secure := requestFrom("100.64.0.9", token)
	secure.TLS = &tls.ConnectionState{}
	if !a.Session(secure) {
		t.Fatal("a TLS session was refused over TLS")
	}
	// A plain-HTTP session still works over TLS: nothing is lost by upgrading.
	token2, err := signInAs(t, a, testHash, "192.168.8.23")
	if err != nil {
		t.Fatal(err)
	}
	both := requestFrom("192.168.8.23", token2)
	both.TLS = &tls.ConnectionState{}
	if !a.Session(both) || !a.Session(requestFrom("192.168.8.23", token2)) {
		t.Fatal("a plain session must work on either side")
	}
	if c := sessionCookieFor("x", 1, true); !c.Secure || !c.HttpOnly {
		t.Errorf("cookie over TLS: %+v", c)
	}
	if c := sessionCookieFor("x", 1, false); c.Secure {
		t.Errorf("a Secure cookie over plain http would never come back: %+v", c)
	}
}

// Logout follows Session's rules: a session issued over TLS is not ended
// by its cookie replayed over plain HTTP, even from the same address.
func TestLogoutOfASecureSessionNeedsTLS(t *testing.T) {
	a := newTestAuth(t, testHash)
	_, n, err := a.Challenge("100.64.0.9")
	if err != nil {
		t.Fatal(err)
	}
	token, err := a.Login(n, proofFor(testHash, n), "100.64.0.9", true)
	if err != nil {
		t.Fatal(err)
	}
	a.Logout(requestFrom("100.64.0.9", token))
	secure := requestFrom("100.64.0.9", token)
	secure.TLS = &tls.ConnectionState{}
	if !a.Session(secure) {
		t.Fatal("a plain-HTTP Logout ended a TLS session")
	}
	a.Logout(secure)
	if a.Session(secure) {
		t.Fatal("still signed in after Logout over TLS")
	}
}

func TestSessionExpires(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	token, err := signInAs(t, a, testHash, "192.168.8.23")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(sessionIdle + time.Second)
	if a.Session(requestFrom("192.168.8.23", token)) {
		t.Fatal("an idle session lived on")
	}
}

func TestNonceBelongsToItsAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	_, n, err := a.Challenge("192.168.8.23")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Login(n, proofFor(testHash, n), "192.168.8.66", false); !errors.Is(err, errBadNonce) {
		t.Fatalf("a nonce answered from another address: %v", err)
	}
}

func TestLockoutIsPerAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for range maxFailures {
		now = now.Add(holdMax)
		if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	now = now.Add(holdMax)
	if _, err := signInAs(t, a, testHash, "192.168.8.66"); !errors.Is(err, ErrLocked) {
		t.Fatalf("the guessing address is not locked: %v", err)
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); err != nil {
		t.Fatalf("one address locked out everyone: %v", err)
	}
	now = now.Add(lockFor + time.Second)
	if _, err := signInAs(t, a, testHash, "192.168.8.66"); err != nil {
		t.Fatalf("still locked after %v: %v", lockFor, err)
	}
}

// A failure holds every attempt on its path, from any address, so
// guessing from many addresses is slowed; nobody is locked out by someone
// else's failures, and the held attempt keeps its nonce.
func TestFailureHoldsThePathAndKeepsTheNonce(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
		t.Fatalf("wrong password: %v", err)
	}
	_, nonce, err := a.Challenge("192.168.8.23")
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Login(nonce, proofFor(testHash, nonce), "192.168.8.23", false)
	var hold HoldError
	if !errors.As(err, &hold) || !errors.Is(err, ErrThrottled) || hold.Wait != holdFirst {
		t.Fatalf("right after a failure elsewhere: %v", err)
	}
	now = now.Add(hold.Wait)
	if _, err := a.Login(nonce, proofFor(testHash, nonce), "192.168.8.23", false); err != nil {
		t.Fatalf("after the wait, with the same nonce: %v", err)
	}
}

// The hold grows with recent failures on the path (1, 2, 4, 8, 16 s, then
// 30 s) and falls back as failures leave the 5 minute window.
func TestHoldGrowsAndDecays(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for i, w := range want {
		// A different address each time: cycling addresses does not help.
		if _, err := signInAs(t, a, "wrong", fmt.Sprintf("192.168.8.%d", 100+i)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("attempt %d: %v", i, err)
		}
		if got := a.holdLeft(pathLAN); got != w*time.Second {
			t.Fatalf("after %d failures the hold is %v, want %v", i+1, got, w*time.Second)
		}
		_, err := signInAs(t, a, testHash, "192.168.8.23")
		if !errors.Is(err, ErrThrottled) {
			t.Fatalf("attempt during the hold: %v", err)
		}
		now = now.Add(w * time.Second)
	}
	// Twelve minutes of quiet: the failures have left the window, and one
	// new failure holds for a second again.
	now = now.Add(12 * time.Minute)
	if got := a.holdLeft(pathLAN); got != 0 {
		t.Fatalf("still held after the window: %v", got)
	}
	if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
		t.Fatal(err)
	}
	if got := a.holdLeft(pathLAN); got != holdFirst {
		t.Fatalf("after the window, one failure holds %v", got)
	}
	// Steady guessing gets about one try per holdMax.
	tries := 0
	for end := now.Add(failWindow); now.Before(end); now = now.Add(time.Second) {
		if _, err := signInAs(t, a, "wrong", fmt.Sprintf("192.168.9.%d", tries)); errors.Is(err, ErrBadLogin) {
			tries++
		}
	}
	if tries < 5 || tries > 16 {
		t.Fatalf("%d guesses in %v", tries, failWindow)
	}
	// The admin still gets in once the hold is over.
	now = now.Add(holdMax)
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); err != nil {
		t.Fatalf("the admin after the hold: %v", err)
	}
}

// Failures on the LAN never hold sign-in over the tailnet, which is where
// the page suggests signing in; the tailnet has its own hold.
func TestLANHoldDoesNotBlockTailnetSignIn(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for i := range holdSteps {
		now = now.Add(holdMax)
		if _, err := signInAs(t, a, "wrong", fmt.Sprintf("192.168.8.%d", 100+i)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if a.holdLeft(pathLAN) != holdMax {
		t.Fatalf("LAN hold %v", a.holdLeft(pathLAN))
	}
	// A LAN device talking to the router's tailnet listener is still on
	// the LAN path: the source address decides.
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); !errors.Is(err, ErrThrottled) {
		t.Fatalf("the LAN is not held: %v", err)
	}
	if _, err := signInAs(t, a, testHash, "100.64.0.9"); err != nil {
		t.Fatalf("a LAN hold blocked a tailnet sign-in: %v", err)
	}
	if _, err := signInAs(t, a, testHash, "fd7a:115c:a1e0::9"); err != nil {
		t.Fatalf("a LAN hold blocked a tailnet IPv6 sign-in: %v", err)
	}
	if _, err := signInAs(t, a, "wrong", "100.64.0.10"); !errors.Is(err, ErrBadLogin) {
		t.Fatal(err)
	}
	if got := a.holdLeft(pathTailnet); got != holdFirst {
		t.Fatalf("tailnet hold after its first failure: %v", got)
	}
	if pathOf("::ffff:100.64.0.9") != pathTailnet || pathOf("192.168.8.23") != pathLAN || pathOf("bogus") != pathLAN {
		t.Fatal("pathOf")
	}
}

// The tracked addresses are bounded; past the cap the quietest is
// forgotten. Forgetting an address does not shorten the path's hold.
func TestFailedAddressesAreBounded(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	a.mu.Lock()
	for i := range maxClients + 5 {
		now = now.Add(10 * time.Millisecond)
		a.fail(fmt.Sprintf("10.%d.%d.1", i/256, i%256), pathLAN)
	}
	a.mu.Unlock()
	if len(a.clients) > maxClients {
		t.Fatalf("%d addresses tracked, cap %d", len(a.clients), maxClients)
	}
	if _, ok := a.clients["10.0.0.1"]; ok {
		t.Fatal("the oldest address was kept over newer ones")
	}
	if got := a.holdLeft(pathLAN); got != holdMax {
		t.Fatalf("hold after many failures: %v", got)
	}
}

// When a path's pool of open challenges is full, a newcomer still gets
// one: the oldest challenge of the address holding the most makes room.
// The tailnet's pool is separate.
func TestChallengeCapEvictsTheBusiest(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	tick := func() { now = now.Add(time.Millisecond) }
	first := map[string]string{} // address -> its first nonce
	for i := range maxNoncesAll / maxNoncesPer {
		addr := fmt.Sprintf("192.168.8.%d", 100+i)
		for j := range maxNoncesPer {
			tick()
			_, n, err := a.Challenge(addr)
			if err != nil {
				t.Fatalf("challenge %d from %s: %v", j, addr, err)
			}
			if j == 0 {
				first[addr] = n
			}
		}
	}
	if len(a.nonces) != maxNoncesAll {
		t.Fatalf("%d open", len(a.nonces))
	}
	tick()
	_, mine, err := a.Challenge("192.168.8.23")
	if err != nil {
		t.Fatalf("a newcomer was refused for the global cap: %v", err)
	}
	if len(a.nonces) != maxNoncesAll {
		t.Fatalf("%d open after eviction", len(a.nonces))
	}
	if _, ok := a.nonces[first["192.168.8.100"]]; ok {
		t.Fatal("the oldest challenge of the busiest address was kept")
	}
	// The flood goes on from new addresses; the newcomer's one challenge
	// is never the busiest, so it survives.
	for i := range 64 {
		tick()
		if _, _, err := a.Challenge(fmt.Sprintf("192.168.7.%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	tick()
	if _, err := a.Login(mine, proofFor(testHash, mine), "192.168.8.23", false); err != nil {
		t.Fatalf("the newcomer's challenge was evicted: %v", err)
	}
	// The LAN's full pool takes nothing from the tailnet's.
	if _, err := signInAs(t, a, testHash, "100.64.0.9"); err != nil {
		t.Fatalf("tailnet sign-in with the LAN pool full: %v", err)
	}
}

// The shadow file is read once per TTL unless it changes.
func TestStoredHashIsCached(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	if h, err := a.storedHash(); err != nil || h != testHash {
		t.Fatalf("first read: %q %v", h, err)
	}
	st, _ := os.Stat(a.ShadowPath)
	// Same size and mtime: the cache cannot tell, and does not read.
	other := testHash[:len(testHash)-1] + "x"
	os.WriteFile(a.ShadowPath, []byte("root:"+other+":19000:0:99999:7:::\n"), 0o600)
	os.Chtimes(a.ShadowPath, st.ModTime(), st.ModTime())
	if h, _ := a.storedHash(); h != testHash {
		t.Fatal("an unchanged-looking file was read before the TTL")
	}
	now = now.Add(hashCacheTTL)
	if h, _ := a.storedHash(); h != other {
		t.Fatalf("after the TTL: %q", h)
	}
	// A new mtime (the password was changed) is read at once.
	third := testHash[:len(testHash)-1] + "y"
	os.WriteFile(a.ShadowPath, []byte("root:"+third+":19000:0:99999:7:::\n"), 0o600)
	later := st.ModTime().Add(time.Hour)
	os.Chtimes(a.ShadowPath, later, later)
	if h, _ := a.storedHash(); h != third {
		t.Fatalf("after the file changed: %q", h)
	}
	a.Now = nil
	if h, _ := a.storedHash(); h != third {
		t.Fatalf("real clock: %q", h)
	}
}

func TestOpenChallengesAreCappedPerAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	for i := range maxNoncesPer {
		if _, _, err := a.Challenge("192.168.8.66"); err != nil {
			t.Fatalf("challenge %d: %v", i, err)
		}
	}
	if _, _, err := a.Challenge("192.168.8.66"); !errors.Is(err, ErrLocked) {
		t.Fatalf("challenge %d from one address: %v", maxNoncesPer+1, err)
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); err != nil {
		t.Fatalf("another address cannot sign in: %v", err)
	}
}

func TestHashKind(t *testing.T) {
	cases := map[string]string{
		"$1$salt$hash":                  "$1$",
		"$5$rounds=5000$salt$hash":      "$5$",
		testHash:                        "$6$",
		"$y$j9T$salt$hash":              "$y$",
		"$2b$10$abcdefghijklmnopqrstuv": "$2b$",
		"abJnggxhB/yWI":                 "DES",
		"$":                             "DES",
		"":                              "DES",
	}
	for h, want := range cases {
		if got := hashKind(h); got != want {
			t.Errorf("hashKind(%q) = %q, want %q", h, got, want)
		}
	}
}

func TestUnsupportedHashNamesItsKind(t *testing.T) {
	a := newTestAuth(t, "$y$j9T$salt$hash")
	ok, why := a.Available()
	if ok || !strings.Contains(why, "$y$") {
		t.Fatalf("yescrypt: %v %q", ok, why)
	}
	if a.WeakHash() {
		t.Fatal("an unusable hash reported as weak")
	}
}

const md5Hash = "$1$saltsalt$abcdefghijklmnopqrstuv"

func TestWeakHashIsShownOnTheSettingsPage(t *testing.T) {
	for hash, weak := range map[string]bool{md5Hash: true, testHash: false} {
		e := newSettingsEnvHash(t, hash)
		res, err := e.client.Get(e.srv.URL + "/api/config")
		if err != nil {
			t.Fatal(err)
		}
		var view configView
		json.NewDecoder(res.Body).Decode(&view)
		res.Body.Close()
		if view.Edit.WeakHash != weak || !view.Edit.Available {
			t.Errorf("%s: edit %+v, want weak_hash %v", hash[:3], view.Edit, weak)
		}
	}
}

func TestLogoutEndpointEndsTheSession(t *testing.T) {
	e := newSettingsEnv(t)
	if code := e.signIn(t, testHash); code != http.StatusOK {
		t.Fatalf("sign in: %d", code)
	}
	code, out := e.post(t, "/api/auth/logout", "")
	if code != http.StatusOK || out["signed_in"] != false {
		t.Fatalf("logout: %d %v", code, out)
	}
	if code, _ := e.post(t, "/api/config", `{"expected_egress": "direct"}`); code != http.StatusUnauthorized {
		t.Fatalf("save after logout: %d", code)
	}
}

// ---- settings endpoints --------------------------------------------------

func TestTestConfigEndpoint(t *testing.T) {
	var (
		mu  sync.Mutex
		got *config.Config
	)
	e := newSettingsEnv(t, func(s *Site) {
		s.Config.Test = func(_ context.Context, c *config.Config) []checks.Result {
			mu.Lock()
			got = c
			mu.Unlock()
			return []checks.Result{{ID: "service-nas", Status: checks.Pass}}
		}
	})
	if code, _ := e.post(t, "/api/config/test", `{}`); code != http.StatusUnauthorized {
		t.Fatalf("test without session: %d", code)
	}
	e.signIn(t, testHash)
	if code, out := e.post(t, "/api/config/test", `{"expected_egress": "sideways"}`); code != http.StatusUnprocessableEntity {
		t.Fatalf("invalid draft: %d %v", code, out)
	}
	// Probe targets are vetted by config.Parse before anything is probed:
	// a public or upstream address never reaches Test.
	for _, host := range []string{"203.0.113.9", "10.20.0.1", "printer.local"} {
		draft := `{"services": [{"name": "x", "host": "` + host + `", "probe": "tcp", "port": 80}]}`
		if code, _ := e.post(t, "/api/config/test", draft); code != http.StatusUnprocessableEntity {
			t.Errorf("service host %s: %d, want 422", host, code)
		}
	}
	mu.Lock()
	if got != nil {
		t.Fatal("Test ran with a draft that does not validate")
	}
	mu.Unlock()
	code, out := e.post(t, "/api/config/test", `{"expected_egress": "direct"}`)
	if code != http.StatusOK || out["results"] == nil {
		t.Fatalf("test: %d %v", code, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if got == nil || got.Profile != config.ProfileDirect {
		t.Fatalf("Test got %+v", got)
	}
}

func TestTestConfigUnavailable(t *testing.T) {
	e := newSettingsEnv(t)
	e.signIn(t, testHash)
	if code, _ := e.post(t, "/api/config/test", `{}`); code != http.StatusNotImplemented {
		t.Fatalf("no tester: %d", code)
	}
}

func TestMaskStrings(t *testing.T) {
	in := map[string]any{
		"home_ip": "203.0.113.7",
		"nested":  map[string]any{"list": []any{"198.51.100.20", "192.168.8.1", "100.64.0.7", 3.0, true}},
		"name":    "exit node at 203.0.113.7:443",
	}
	out := maskStrings(in).(map[string]any)
	if out["home_ip"] != "203.0.x.x" || out["name"] != "exit node at 203.0.x.x:443" {
		t.Fatalf("top level: %v", out)
	}
	list := out["nested"].(map[string]any)["list"].([]any)
	if want := []any{"198.51.x.x", "192.168.8.1", "100.64.0.7", 3.0, true}; !reflect.DeepEqual(list, want) {
		t.Fatalf("nested: %v, want %v", list, want)
	}
}

func TestConfigIsMaskedUntilSignIn(t *testing.T) {
	e := newSettingsEnv(t)
	e.signIn(t, testHash)
	if code, out := e.post(t, "/api/config", `{"expected_egress": "home", "home_ip": "203.0.113.7", "page": {"mask_ips": true}}`); code != http.StatusOK {
		t.Fatalf("save: %d %v", code, out)
	}
	get := func(c *http.Client) string {
		res, err := c.Get(e.srv.URL + "/api/config")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	if body := get(e.client); !strings.Contains(body, "203.0.113.7") {
		t.Fatalf("the admin sees a masked config: %s", body)
	}
	if body := get(http.DefaultClient); strings.Contains(body, "203.0.113.7") || !strings.Contains(body, "203.0.x.x") {
		t.Fatalf("a visitor sees the home address: %s", body)
	}
}

func TestSuggestions(t *testing.T) {
	var none *Suggestions
	if none.Get() != nil {
		t.Fatal("nil Suggestions")
	}
	s := &Suggestions{}
	s.Set([]checks.Suggestion{{Fix: checks.Fix{Key: "home_ip", Value: "203.0.113.7"}, From: "egress"}})
	got := s.Get()
	got[0].Value = "changed"
	if s.Get()[0].Value != "203.0.113.7" {
		t.Fatal("Get returned the stored slice, not a copy")
	}

	e := newSettingsEnv(t, func(site *Site) { site.Suggestions = s })
	res, _ := e.client.Get(e.srv.URL + "/api/config/suggestions")
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("suggestions without session: %d (they hold unmasked addresses)", res.StatusCode)
	}
	e.signIn(t, testHash)
	res, _ = e.client.Get(e.srv.URL + "/api/config/suggestions")
	var out struct {
		Suggestions []checks.Suggestion `json:"suggestions"`
	}
	json.NewDecoder(res.Body).Decode(&out)
	res.Body.Close()
	if len(out.Suggestions) != 1 || out.Suggestions[0].Key != "home_ip" {
		t.Fatalf("suggestions: %+v", out)
	}

	e2 := newSettingsEnv(t)
	e2.signIn(t, testHash)
	res, _ = e2.client.Get(e2.srv.URL + "/api/config/suggestions")
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(b), `"suggestions":[]`) {
		t.Fatalf("no suggestions must be an empty list: %s", b)
	}
}

// ---- runs ------------------------------------------------------------------

func TestButtonRunCooldown(t *testing.T) {
	g := newGatedRun()
	close(g.release)
	r, _, _ := newTestRunner(t, g)
	now := t0
	r.now = func() time.Time { return now }

	if err := r.Request(false); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	now = now.Add(10 * time.Second)
	var cool CooldownError
	if err := r.Request(false); !errors.As(err, &cool) || cool.Speed || cool.Retry != 20*time.Second {
		t.Fatalf("button again after 10 s: %v", err)
	}
	if !strings.Contains(cool.Error(), "20s") {
		t.Fatalf("message: %q", cool.Error())
	}
	if err := r.Trigger("schedule", false); err != nil {
		t.Fatalf("scheduled runs have no cooldown: %v", err)
	}
	r.Wait()
	now = now.Add(r.RunCooldown)
	if err := r.Request(false); err != nil {
		t.Fatalf("after the cooldown: %v", err)
	}
	r.Wait()
}

func TestRunEndpointCooldownReply(t *testing.T) {
	srv, runner, g := newTestServer(t)
	close(g.release)
	post := func() (*http.Response, map[string]any) {
		req, _ := http.NewRequest("POST", srv.URL+"/api/run", strings.NewReader(`{"speed": false}`))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		json.NewDecoder(res.Body).Decode(&out)
		return res, out
	}
	if res, _ := post(); res.StatusCode != http.StatusAccepted {
		t.Fatalf("first: %d", res.StatusCode)
	}
	runner.Wait()
	res, out := post()
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" || out["retry_s"] == nil || out["error"] == "" {
		t.Fatalf("second: %d %v %v", res.StatusCode, res.Header, out)
	}
}

// ---- masking on the way out ------------------------------------------------

func TestStoredRunsAreMaskedWhenMaskingIsOn(t *testing.T) {
	g := newGatedRun()
	close(g.release)
	r, store, hub := newTestRunner(t, g)
	old := report(t0, checks.Pass)
	old.Results[0].Value = "203.0.113.7"
	old.Uplink = &checks.Uplink{Kind: "wifi", Interface: "apclix0", SSID: "Hotel Guest", Gateway: "198.51.100.1"}
	store.Add(old) // stored before page.mask_ips was turned on
	// A failing run: its verdict sentence goes into the run history, which
	// is served as stored, so it must not carry the check's value.
	bad := report(t0.Add(time.Minute), checks.Fail)
	bad.Results[0].Value = "203.0.113.7"
	store.Add(bad)
	journal := OpenJournal("", nil)
	journal.Add("uplink", "public address 203.0.113.7")
	cfg := config.Default()
	cfg.Page.MaskIPs = true
	h, err := NewHandler(testWeb, r, store, hub, Site{
		Version: "test", Scope: checks.ScopeRouter, Interval: 15 * time.Minute, Journal: journal,
		Config: ConfigSource{Current: func() *config.Config { return cfg }},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	for _, path := range []string{"/", "/api/runs/" + RunID(old), "/api/runs"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		for _, leak := range []string{"203.0.113.7", "198.51.100.1", "Hotel Guest"} {
			if strings.Contains(string(b), leak) {
				t.Errorf("%s shows %q with mask_ips on", path, leak)
			}
		}
		if path != "/api/runs" && !strings.Contains(string(b), "203.0.x.x") {
			t.Errorf("%s: masked value missing", path)
		}
		if path == "/api/runs" && !strings.Contains(string(b), "Failing: check-a.") {
			t.Errorf("%s: the failing run's sentence is missing: %s", path, b)
		}
	}
	if got, _ := store.Get(RunID(old)); got.Results[0].Value != "203.0.113.7" || got.Uplink.SSID != "Hotel Guest" {
		t.Fatal("masking on the way out changed the stored report")
	}
}

// X-Real-IP is believed only from the router's own proxy.
func TestPeerAddrTrustsRealIPOnlyFromSelf(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.168.8.66:5000"
	r.Header.Set("X-Real-IP", "192.168.8.23")
	if got := peerAddr(r); got != "192.168.8.66" {
		t.Fatalf("spoofed X-Real-IP from the LAN: %s", got)
	}
	r.RemoteAddr = "127.0.0.1:5000"
	if got := peerAddr(r); got != "192.168.8.23" {
		t.Fatalf("X-Real-IP from the local proxy: %s", got)
	}
	r.Header.Set("X-Real-IP", "not an address")
	if got := peerAddr(r); got != "127.0.0.1" {
		t.Fatalf("garbage X-Real-IP: %s", got)
	}
}

// bootOf fetches the page and decodes its inlined boot data.
func bootOf(t *testing.T, srv *httptest.Server) map[string]any {
	t.Helper()
	res, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	page := string(b)
	const open = `type="application/json">`
	i := strings.Index(page, open)
	j := strings.LastIndex(page, "</script>")
	if i < 0 || j < i {
		t.Fatalf("no boot data in %s", page)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(page[i+len(open):j]), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// The page reads config_errors and configured from the boot data, before
// the first run: the errors banner and the "nothing configured" hint.
func TestBootCarriesConfigState(t *testing.T) {
	g := newGatedRun()
	close(g.release)
	r, store, hub := newTestRunner(t, g)
	cfg := config.Default()
	errs := []string{"acl.blocked \"203.0.113.7:22\": only tailnet addresses, tailnet_routes or router_lan_ip may be probed"}
	newSrv := func() *httptest.Server {
		h, err := NewHandler(testWeb, r, store, hub, Site{
			Version: "test", Scope: checks.ScopeRouter,
			Config:       ConfigSource{Current: func() *config.Config { return cfg }},
			ConfigErrors: func() []string { return append([]string(nil), errs...) },
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv
	}

	b := bootOf(t, newSrv())
	if b["configured"] != false {
		t.Errorf("defaults: configured = %v", b["configured"])
	}
	if got, _ := b["config_errors"].([]any); len(got) != 1 || got[0] != errs[0] {
		t.Errorf("config_errors = %v", b["config_errors"])
	}

	// Masking applies to the errors too; any setting counts as configured.
	cfg = config.Default()
	cfg.Page.MaskIPs = true
	b = bootOf(t, newSrv())
	if b["configured"] != true {
		t.Errorf("mask_ips set: configured = %v", b["configured"])
	}
	if got, _ := b["config_errors"].([]any); len(got) != 1 || strings.Contains(got[0].(string), "203.0.113") {
		t.Errorf("config_errors not masked: %v", b["config_errors"])
	}

	errs = nil
	if b = bootOf(t, newSrv()); b["config_errors"] != nil {
		t.Errorf("no errors: %v", b["config_errors"])
	}
}

// events collects an Auth's OnEvent lines, which arrive asynchronously.
type events struct {
	mu   sync.Mutex
	list []string
}

func (e *events) add(s string) { e.mu.Lock(); e.list = append(e.list, s); e.mu.Unlock() }

// wait returns once a line containing want arrived, or fails.
func (e *events) wait(t *testing.T, want string) {
	t.Helper()
	for range 200 {
		e.mu.Lock()
		for _, s := range e.list {
			if strings.Contains(s, want) {
				e.mu.Unlock()
				return
			}
		}
		e.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no event with %q in %q", want, e.list)
}

// A successful sign-in from one address leaves the lock on another, and
// the admin's own typos from a phone and a laptop never lock anyone else.
func TestSignInClearsOnlyItsOwnAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for range maxFailures {
		now = now.Add(holdMax)
		if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("wrong password: %v", err)
		}
	}
	now = now.Add(holdMax)
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); err != nil {
		t.Fatal(err)
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.66"); !errors.Is(err, ErrLocked) {
		t.Fatalf("another address's sign-in unlocked the guesser: %v", err)
	}
}

// A held attempt answers 429 with Retry-After, so the page can wait and
// send the same nonce again.
func TestThrottledLoginRepliesRetryAfter(t *testing.T) {
	e := newSettingsEnv(t)
	if code := e.signIn(t, "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", code)
	}
	code, ch := e.post(t, "/api/auth/challenge", "")
	if code != http.StatusOK {
		t.Fatalf("challenge: %d", code)
	}
	body, _ := json.Marshal(map[string]string{"nonce": ch["nonce"].(string), "proof": proofFor(testHash, ch["nonce"].(string))})
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/api/auth/login", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Transmog", "1")
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") != "1" {
		t.Fatalf("right after a failure: %d %v", res.StatusCode, res.Header)
	}
}

// A recheck reads the interface table once for all served addresses, not
// once per address.
func TestBindCheckReadsStateOnce(t *testing.T) {
	reads := 0
	st := NetState{Locals: []platform.LocalAddr{
		{Interface: "br-lan", Addr: netip.MustParseAddr("192.168.8.1")},
		{Interface: "tailscale0", Addr: netip.MustParseAddr("100.64.0.7")},
		{Interface: "apclix0", Addr: netip.MustParseAddr("10.20.0.5")},
	}, Uplinks: []string{"apclix0"}}
	check := bindCheck(true, func() (NetState, error) { reads++; return st, nil })
	errs := check([]netip.AddrPort{
		netip.MustParseAddrPort("192.168.8.1:8088"),
		netip.MustParseAddrPort("100.64.0.7:8088"),
		netip.MustParseAddrPort("10.20.0.5:8088"),
		netip.MustParseAddrPort("127.0.0.1:8088"),
	})
	if reads != 1 {
		t.Fatalf("read the interface table %d times", reads)
	}
	if errs[0] != nil || errs[1] != nil || errs[2] == nil || errs[3] != nil {
		t.Fatalf("got %v", errs)
	}
	if check([]netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:8088")}); reads != 1 {
		t.Fatal("loopback alone needs no interface table")
	}
}
