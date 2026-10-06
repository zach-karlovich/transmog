package serve

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	return a.Login(n, proofFor(hash, n), addr)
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
	if _, err := a.Login(n, proofFor(testHash, n), "192.168.8.66"); !errors.Is(err, errBadNonce) {
		t.Fatalf("a nonce answered from another address: %v", err)
	}
}

func TestLockoutIsPerAddress(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for range maxFailures {
		if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("wrong password: %v", err)
		}
	}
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

func TestLockoutForEveryoneAfterManyAddresses(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for i := range maxFailuresAll {
		if _, err := signInAs(t, a, "wrong", fmt.Sprintf("192.168.8.%d", 10+i)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.200"); !errors.Is(err, ErrLocked) {
		t.Fatalf("guessing from %d addresses did not lock sign-in: %v", maxFailuresAll, err)
	}
	now = now.Add(lockFor + time.Second)
	if _, err := signInAs(t, a, testHash, "192.168.8.200"); err != nil {
		t.Fatalf("still locked after %v: %v", lockFor, err)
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

	for _, path := range []string{"/", "/api/runs/" + RunID(old)} {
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
		if !strings.Contains(string(b), "203.0.x.x") {
			t.Errorf("%s: masked value missing", path)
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

// A successful sign-in clears the global tally too: the admin's own typos
// from a phone and a laptop do not add up to a lockout for everyone.
func TestSignInResetsTheGlobalTally(t *testing.T) {
	a := newTestAuth(t, testHash)
	now := t0
	a.Now = func() time.Time { return now }
	for i := range maxFailuresAll - 1 {
		if _, err := signInAs(t, a, "wrong", fmt.Sprintf("192.168.8.%d", 10+i)); !errors.Is(err, ErrBadLogin) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); err != nil {
		t.Fatal(err)
	}
	if _, err := signInAs(t, a, "wrong", "192.168.8.200"); !errors.Is(err, ErrBadLogin) {
		t.Fatalf("one more typo: %v", err)
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.201"); err != nil {
		t.Fatalf("locked for everyone after a successful sign-in: %v", err)
	}
}

// Failures from too many addresses to track lock sign-in for everyone,
// and say so in the journal like every other lockout.
func TestLockoutWhenAddressesOverflow(t *testing.T) {
	a := newTestAuth(t, testHash)
	ev := &events{}
	a.OnEvent = ev.add
	now := t0
	a.Now = func() time.Time { return now }
	a.clients = map[string]*client{}
	for i := range maxClients {
		a.clients[fmt.Sprintf("10.20.%d.%d", i/250, i%250+1)] = &client{failures: []time.Time{now}}
	}
	if _, err := signInAs(t, a, "wrong", "192.168.8.66"); !errors.Is(err, ErrBadLogin) {
		t.Fatalf("wrong password: %v", err)
	}
	if _, err := signInAs(t, a, testHash, "192.168.8.23"); !errors.Is(err, ErrLocked) {
		t.Fatalf("not locked for everyone: %v", err)
	}
	ev.wait(t, "locked for everyone")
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
