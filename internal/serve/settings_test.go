package serve

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
)

// A real sha512-crypt hash; the test never needs the password, only the
// hash, since the browser's answer is an HMAC keyed with it.
const testHash = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"

type settingsEnv struct {
	srv     *httptest.Server
	client  *http.Client
	path    string
	mu      sync.Mutex
	applied []*config.Config
	events  []string
	skew    time.Duration // added to the clock Auth sees
}

// advance moves the sign-in clock forward, past a throttle or a lockout.
func (e *settingsEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.skew += d
	e.mu.Unlock()
}

// newSettingsEnv serves a router-scope handler with sign-in against a
// shadow file holding testHash. opts adjust the Site before it is used.
func newSettingsEnv(t *testing.T, opts ...func(*Site)) *settingsEnv {
	return newSettingsEnvHash(t, testHash, opts...)
}

func newSettingsEnvHash(t *testing.T, hash string, opts ...func(*Site)) *settingsEnv {
	t.Helper()
	dir := t.TempDir()
	shadow := filepath.Join(dir, "shadow")
	os.WriteFile(shadow, []byte("daemon:*:0:0:99999:7:::\nroot:"+hash+":19000:0:99999:7:::\n"), 0o600)
	path := filepath.Join(dir, "config.json")
	os.WriteFile(path, []byte(`{"expected_egress": "home"}`), 0o600)
	cur, _, _, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	e := &settingsEnv{path: path}
	g := newGatedRun()
	r, store, hub := newTestRunner(t, g)
	site := Site{
		Version: "test", Scope: checks.ScopeRouter, Interval: 15 * time.Minute,
		Config: ConfigSource{
			Current: func() *config.Config { return cur },
			Path:    path,
			Apply: func(c *config.Config) []string {
				e.mu.Lock()
				defer e.mu.Unlock()
				e.applied = append(e.applied, c)
				cur = c
				return nil
			},
		},
		Auth: &Auth{ShadowPath: shadow, User: "root",
			Now: func() time.Time {
				e.mu.Lock()
				defer e.mu.Unlock()
				return time.Now().Add(e.skew)
			},
			OnEvent: func(s string) {
				e.mu.Lock()
				e.events = append(e.events, s)
				e.mu.Unlock()
			}},
	}
	for _, o := range opts {
		o(&site)
	}
	h, err := NewHandler(testWeb, r, store, hub, site)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = httptest.NewServer(h)
	jar, _ := cookiejar.New(nil)
	e.client = &http.Client{Jar: jar}
	t.Cleanup(func() {
		close(g.release)
		r.Wait()
		e.srv.Close()
	})
	return e
}

func (e *settingsEnv) post(t *testing.T, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Transmog", "1")
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(res.Body)
	json.Unmarshal(b, &out)
	return res.StatusCode, out
}

// signIn answers a challenge as the browser does, keyed with hash.
func (e *settingsEnv) signIn(t *testing.T, hash string) int {
	t.Helper()
	code, ch := e.post(t, "/api/auth/challenge", "")
	if code != http.StatusOK {
		return code
	}
	if ch["salt"] != "$6$saltstring" {
		t.Fatalf("salt spec: %v", ch["salt"])
	}
	m := hmac.New(sha256.New, []byte(hash))
	m.Write([]byte(ch["nonce"].(string)))
	body, _ := json.Marshal(map[string]string{"nonce": ch["nonce"].(string), "proof": hex.EncodeToString(m.Sum(nil))})
	code, _ = e.post(t, "/api/auth/login", string(body))
	return code
}

// The speed test spends data on the uplink: on the router only the admin
// starts it. Plain runs stay open to the LAN.
func TestSpeedTestNeedsSignInOnTheRouter(t *testing.T) {
	e := newSettingsEnv(t)
	if code, out := e.post(t, "/api/run", `{"speed": true}`); code != http.StatusUnauthorized || out["error"] == nil {
		t.Fatalf("speed without session: %d %v", code, out)
	}
	if code, _ := e.post(t, "/api/run", `{"speed": false}`); code != http.StatusAccepted {
		t.Fatalf("plain run without session: %d", code)
	}
}

// On a router with no admin password nobody can sign in, so nobody may
// start the speed test: the answer says what to do. Off the router there
// is no admin (Auth is nil) and it stays open.
func TestSpeedTestNeedsAPasswordOnTheRouter(t *testing.T) {
	e := newSettingsEnvHash(t, "!")
	code, out := e.post(t, "/api/run", `{"speed": true}`)
	if code != http.StatusForbidden || out["error"] != "Set a router admin password to enable the speed test" {
		t.Fatalf("speed without a password: %d %v", code, out)
	}
	if code, _ := e.post(t, "/api/run", `{"speed": false}`); code != http.StatusAccepted {
		t.Fatalf("plain run without a password: %d", code)
	}
	// A password stored in a format sign-in cannot check is not "no
	// password": the reply must not tell the user to set one.
	yescrypt := newSettingsEnvHash(t, "$y$j9T$abcdefghijklmnop$0123456789abcdefghijklmnopqrstuvwxyzABCDE")
	if code, out := yescrypt.post(t, "/api/run", `{"speed": true}`); code != http.StatusForbidden ||
		strings.Contains(out["error"].(string), "Set a router admin password") {
		t.Fatalf("speed with an unsupported hash: %d %v", code, out)
	}
	laptop := newSettingsEnv(t, func(s *Site) { s.Auth = nil })
	if code, out := laptop.post(t, "/api/run", `{"speed": true}`); code != http.StatusAccepted {
		t.Fatalf("speed without Auth: %d %v", code, out)
	}
}

func TestSpeedTestNeedsSignInSignedIn(t *testing.T) {
	e := newSettingsEnv(t)
	e.signIn(t, testHash)
	if code, out := e.post(t, "/api/run", `{"speed": true}`); code != http.StatusAccepted {
		t.Fatalf("speed with session: %d %v", code, out)
	}
}

func TestSettingsNeedSignIn(t *testing.T) {
	e := newSettingsEnv(t)
	if code, _ := e.post(t, "/api/config", `{"expected_egress": "direct"}`); code != http.StatusUnauthorized {
		t.Fatalf("save without session: %d", code)
	}
	if code := e.signIn(t, testHash[:len(testHash)-1]+"x"); code != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", code)
	}
	if code := e.signIn(t, testHash); code != http.StatusTooManyRequests {
		t.Fatalf("right password straight after a failure must wait: %d", code)
	}
	e.advance(holdFirst)
	if code := e.signIn(t, testHash); code != http.StatusOK {
		t.Fatalf("right password: %d", code)
	}
	// The session cookie is HttpOnly and SameSite=Strict.
	res, _ := e.client.Get(e.srv.URL + "/api/config")
	res.Body.Close()
	var view configView
	res, _ = e.client.Get(e.srv.URL + "/api/config")
	json.NewDecoder(res.Body).Decode(&view)
	res.Body.Close()
	if !view.Edit.SignedIn || !view.Edit.Available {
		t.Fatalf("edit state: %+v", view.Edit)
	}
}

func TestSignInLocksAfterFailures(t *testing.T) {
	e := newSettingsEnv(t)
	for range maxFailures {
		e.advance(holdMax)
		if code := e.signIn(t, "nope"); code != http.StatusUnauthorized {
			t.Fatalf("wrong password: %d", code)
		}
	}
	e.advance(holdMax)
	if code := e.signIn(t, testHash); code != http.StatusTooManyRequests {
		t.Fatalf("after %d failures the right password must wait: %d", maxFailures, code)
	}
}

func TestNonceIsSingleUse(t *testing.T) {
	e := newSettingsEnv(t)
	_, ch := e.post(t, "/api/auth/challenge", "")
	m := hmac.New(sha256.New, []byte(testHash))
	m.Write([]byte(ch["nonce"].(string)))
	body, _ := json.Marshal(map[string]string{"nonce": ch["nonce"].(string), "proof": hex.EncodeToString(m.Sum(nil))})
	if code, _ := e.post(t, "/api/auth/login", string(body)); code != http.StatusOK {
		t.Fatalf("first use: %d", code)
	}
	if code, _ := e.post(t, "/api/auth/login", string(body)); code == http.StatusOK {
		t.Fatal("a replayed answer signed in")
	}
}

func TestSaveValidatesKeepsBackupAndReverts(t *testing.T) {
	e := newSettingsEnv(t)
	e.signIn(t, testHash)

	code, out := e.post(t, "/api/config", `{"expected_egress": "home", "home_ip": "192.168.50.5"}`)
	if code != http.StatusUnprocessableEntity || !strings.Contains(strings.Join(anyStrings(out["errors"]), " "), "home_ip") {
		t.Fatalf("invalid save: %d %v", code, out)
	}
	if b, _ := os.ReadFile(e.path); !bytes.Contains(b, []byte(`"home"`)) || len(e.applied) != 0 {
		t.Fatal("an invalid config was written or applied")
	}

	if code, out := e.post(t, "/api/config", `{"expected_egress": "direct"}`); code != http.StatusOK {
		t.Fatalf("valid save: %d %v", code, out)
	}
	cur, _ := os.ReadFile(e.path)
	bak, _ := os.ReadFile(e.path + ".bak")
	if !bytes.Contains(cur, []byte("direct")) || !bytes.Contains(bak, []byte("home")) {
		t.Fatalf("files after save: %s / %s", cur, bak)
	}
	if info, _ := os.Stat(e.path); info.Mode().Perm() != 0o600 {
		t.Errorf("config mode %v", info.Mode().Perm())
	}

	if code, _ := e.post(t, "/api/config/revert", ""); code != http.StatusOK {
		t.Fatalf("revert: %d", code)
	}
	cur, _ = os.ReadFile(e.path)
	if !bytes.Contains(cur, []byte("home")) || len(e.applied) != 2 || e.applied[1].Profile != config.ProfileHome {
		t.Fatalf("after revert: %s, applied %d", cur, len(e.applied))
	}
}

// Without the CSRF header, a cross-site form post cannot save.
func TestSaveNeedsCSRFHeader(t *testing.T) {
	e := newSettingsEnv(t)
	e.signIn(t, testHash)
	hosts := NewHostSet()
	guarded := httptest.NewServer(Guard(hosts, e.srv.Config.Handler))
	hosts.Add(strings.TrimPrefix(guarded.URL, "http://"))
	defer guarded.Close()
	req, _ := http.NewRequest(http.MethodPost, guarded.URL+"/api/config", strings.NewReader(`{}`))
	res, err := e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("without the CSRF header: %d, want 403", res.StatusCode)
	}
	// The same request with the header gets through the guard.
	req, _ = http.NewRequest(http.MethodPost, guarded.URL+"/api/config", strings.NewReader(`{"expected_egress": "home"}`))
	req.Header.Set("X-Transmog", "1")
	res, err = e.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("with the header: %d", res.StatusCode)
	}
}

func anyStrings(v any) []string {
	var out []string
	if a, ok := v.([]any); ok {
		for _, x := range a {
			out = append(out, x.(string))
		}
	}
	return out
}
