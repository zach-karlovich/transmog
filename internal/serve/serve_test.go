package serve

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
)

func report(at time.Time, statuses ...checks.Status) checks.Report {
	r := checks.Report{Tool: "transmog", Version: "test", StartedAt: at, Scope: checks.ScopeClient, ExpectedEgress: "home"}
	for i, s := range statuses {
		r.Results = append(r.Results, checks.Result{ID: "check-" + string(rune('a'+i)), Category: "dns", Status: s, Value: "v"})
	}
	r.Summary = checks.Summary(r.Results)
	return r
}

var t0 = time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)

// ---- store ----------------------------------------------------------------

func TestStoreKeepsNewestAndReloads(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir, 3)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if err := s.Add(report(t0.Add(time.Duration(i)*time.Minute), checks.Pass)); err != nil {
			t.Fatal(err)
		}
	}
	h := s.History()
	if len(h) != 3 || !h[0].StartedAt.Equal(t0.Add(2*time.Minute)) || !h[2].StartedAt.Equal(t0.Add(4*time.Minute)) {
		t.Fatalf("history: %+v", h)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "run-*.json"))
	if len(files) != 3 {
		t.Fatalf("pruned files: %v", files)
	}
	info, _ := os.Stat(files[0])
	if info.Mode().Perm() != 0o600 {
		t.Errorf("report mode %v, want 0600", info.Mode().Perm())
	}

	// A foreign file in the directory is ignored and left alone.
	foreign := filepath.Join(dir, "run-foreign.json")
	os.WriteFile(foreign, []byte(`{"hello": "world"}`), 0o600)

	again, err := OpenStore(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if h := again.History(); len(h) != 2 || !h[1].StartedAt.Equal(t0.Add(4*time.Minute)) {
		t.Fatalf("reloaded history: %+v", h)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Error("foreign file was deleted")
	}
	latest, ok := again.Latest()
	if !ok || !latest.StartedAt.Equal(t0.Add(4*time.Minute)) {
		t.Errorf("latest: %v %v", latest.StartedAt, ok)
	}
	if _, ok := again.Get(RunID(latest)); !ok {
		t.Error("Get by RunID failed")
	}

	// keep 0 keeps every run, on reload and on add; a negative keep is refused.
	all, err := OpenStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := all.Add(report(t0.Add(time.Hour), checks.Pass)); err != nil {
		t.Fatal(err)
	}
	if h := all.History(); len(h) != 3 {
		t.Fatalf("keep 0 pruned: %d runs", len(h))
	}
	if _, err := OpenStore(dir, -1); err == nil {
		t.Error("negative keep accepted")
	}
}

func TestSummarizeCarriesSpeedMetrics(t *testing.T) {
	r := report(t0, checks.Pass)
	r.Results = append(r.Results, checks.Result{ID: "egress-ipv4", Status: checks.Pass}, // Protected needs egress proven
		checks.Result{ID: "speed", Status: checks.Pass, Metrics: map[string]float64{"down_mbps": 300}})
	s := Summarize(r)
	if s.Speed["down_mbps"] != 300 || s.Checks["speed"] != checks.Pass || s.Verdict.Status != checks.Pass {
		t.Errorf("summary: %+v", s)
	}
}

// Speed tests outlive run pruning and a restart, and carry their uplink.
func TestStoreKeepsSpeedHistoryPastPrune(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenStore(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	wifi := &checks.Uplink{Kind: "wifi", Interface: "apclix0", SSID: "CoffeeShop", Band: "5 GHz", SignalDBm: -27}
	for i := range 5 {
		r := report(t0.Add(time.Duration(i)*time.Minute), checks.Pass)
		if i%2 == 0 {
			r.Uplink = wifi
			r.Results = append(r.Results, checks.Result{ID: "speed", Status: checks.Warn, Detail: "1080p ok",
				Metrics: map[string]float64{"down_mbps": float64(40 + i)}})
		}
		if err := s.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.History()) != 2 {
		t.Fatalf("runs kept: %d", len(s.History()))
	}
	check := func(label string, sp []SpeedPoint) {
		t.Helper()
		if len(sp) != 3 || sp[0].Metrics["down_mbps"] != 40 || sp[2].Metrics["down_mbps"] != 44 {
			t.Fatalf("%s: %+v", label, sp)
		}
		if sp[2].Uplink == nil || sp[2].Uplink.SSID != "CoffeeShop" || sp[2].Grade != "1080p ok" || sp[2].ExpectedEgress != "home" {
			t.Errorf("%s: point %+v", label, sp[2])
		}
	}
	check("live", s.SpeedHistory())
	again, err := OpenStore(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	check("reloaded", again.SpeedHistory()) // not doubled by the kept runs
}

// ---- runner ---------------------------------------------------------------

// gatedRun is a RunFunc that blocks until released, so tests control timing.
type gatedRun struct {
	mu      sync.Mutex
	calls   int
	release chan struct{}
}

func newGatedRun() *gatedRun { return &gatedRun{release: make(chan struct{})} }

func (g *gatedRun) run(ctx context.Context, speed bool, h Hooks) checks.Report {
	g.mu.Lock()
	g.calls++
	g.mu.Unlock()
	ids := []string{"check-a", "check-b"}
	if speed {
		ids = append(ids, "speed")
	}
	h.Started(ids)
	h.CheckDone(checks.Result{ID: "check-a", Status: checks.Pass})
	select {
	case <-g.release:
	case <-ctx.Done():
	}
	h.CheckDone(checks.Result{ID: "check-b", Status: checks.Warn})
	r := report(time.Now().UTC(), checks.Pass, checks.Warn)
	return r
}

func (g *gatedRun) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func newTestRunner(t *testing.T, g *gatedRun) (*Runner, *Store, *Hub) {
	t.Helper()
	store, err := OpenStore(t.TempDir(), 10)
	if err != nil {
		t.Fatal(err)
	}
	hub := NewHub()
	return NewRunner(context.Background(), g.run, store, hub), store, hub
}

func TestRunnerSingleFlight(t *testing.T) {
	g := newGatedRun()
	r, store, _ := newTestRunner(t, g)

	if err := r.Trigger("button", false); err != nil {
		t.Fatal(err)
	}
	if err := r.Trigger("schedule", false); err != nil {
		t.Fatalf("a plain request must join the run in flight: %v", err)
	}
	if err := r.Trigger("button", true); !errors.Is(err, ErrBusy) {
		t.Fatalf("speed during a plain run: %v", err)
	}
	waitFor(t, func() bool { return len(r.State().Done) == 1 })
	if st := r.State(); !st.Running || st.Trigger != "button" || len(st.IDs) != 2 {
		t.Fatalf("state: %+v", st)
	}

	close(g.release)
	r.Wait()
	if g.count() != 1 {
		t.Fatalf("runs: %d, want 1", g.count())
	}
	if len(store.History()) != 1 || r.State().Running {
		t.Fatalf("after run: history %d, state %+v", len(store.History()), r.State())
	}
}

// A cause that changes what a run would find does not join the run in
// flight: it gets a run of its own once that one ends, and several such
// causes share it.
func TestRunnerTriggerAfterWaitsForTheRunInFlight(t *testing.T) {
	g := newGatedRun()
	r, store, _ := newTestRunner(t, g)
	if err := r.Trigger("schedule", false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return g.count() == 1 })
	var wg sync.WaitGroup
	for _, cause := range []string{"settings saved", "tunnel change"} {
		wg.Add(1)
		go func() { defer wg.Done(); r.TriggerAfter(cause) }()
	}
	time.Sleep(20 * time.Millisecond)
	if g.count() != 1 {
		t.Fatalf("a second run started while the first was going: %d", g.count())
	}
	close(g.release) // every later run finishes at once
	wg.Wait()
	waitFor(t, func() bool { return !r.State().Running })
	if n := len(store.History()); n != 2 || g.count() != 2 {
		t.Fatalf("runs: %d stored, %d started, want 2 and 2", n, g.count())
	}
}

func TestRunnerSpeedCooldown(t *testing.T) {
	g := newGatedRun()
	close(g.release)
	r, _, _ := newTestRunner(t, g)
	now := t0
	r.now = func() time.Time { return now }

	if err := r.Trigger("button", true); err != nil {
		t.Fatal(err)
	}
	r.Wait()
	now = now.Add(30 * time.Second)
	var cool CooldownError
	if err := r.Trigger("button", true); !errors.As(err, &cool) || cool.Retry != 90*time.Second {
		t.Fatalf("second speed test: %v", err)
	}
	if err := r.Trigger("button", false); err != nil {
		t.Fatalf("plain run is not rate limited: %v", err)
	}
	r.Wait()
	now = now.Add(2 * time.Minute)
	if err := r.Trigger("button", true); err != nil {
		t.Fatalf("after cooldown: %v", err)
	}
	r.Wait()
}

// ---- hub ------------------------------------------------------------------

func TestHubDropsSlowSubscriber(t *testing.T) {
	h := NewHub()
	slow, _, ok := h.Subscribe()
	if !ok {
		t.Fatal("subscribe")
	}
	fast, cancel, _ := h.Subscribe()
	defer cancel()
	go func() {
		for range fast {
		}
	}()
	for i := range subscriberBuffer + 1 {
		h.Publish("tick", i)
	}
	n := 0
	for range slow {
		n++
	}
	if n != subscriberBuffer {
		t.Fatalf("slow subscriber got %d events before being dropped", n)
	}
	cancel()
	cancel() // idempotent
}

// ---- guard and listen -----------------------------------------------------

func TestGuard(t *testing.T) {
	hosts := NewHostSet()
	hosts.Add("192.168.8.1:8088")
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := Guard(hosts, ok)

	do := func(method, host string, headers map[string]string) int {
		req := httptest.NewRequest(method, "http://"+host+"/api/run", nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("%s %s: no CSP", method, host)
		}
		return rec.Code
	}
	cases := []struct {
		name    string
		method  string
		host    string
		headers map[string]string
		want    int
	}{
		{"get", "GET", "192.168.8.1:8088", nil, 204},
		{"rebinding host", "GET", "evil.example:8088", nil, 421},
		{"post without header", "POST", "192.168.8.1:8088", nil, 403},
		{"post with header", "POST", "192.168.8.1:8088", map[string]string{"X-Transmog": "1"}, 204},
		{"same origin", "POST", "192.168.8.1:8088", map[string]string{"X-Transmog": "1", "Origin": "http://192.168.8.1:8088"}, 204},
		{"cross origin", "POST", "192.168.8.1:8088", map[string]string{"X-Transmog": "1", "Origin": "http://evil.example"}, 403},
		{"preflight", "OPTIONS", "192.168.8.1:8088", nil, 405},
	}
	for _, c := range cases {
		if got := do(c.method, c.host, c.headers); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}

	// Over TLS the page's origin is https, and an http origin is another site.
	hosts.Add("beryl.tail1234.ts.net:8088")
	tlsPost := func(origin string) int {
		req := httptest.NewRequest(http.MethodPost, "https://beryl.tail1234.ts.net:8088/api/run", nil)
		req.TLS = &tls.ConnectionState{}
		req.Header.Set("X-Transmog", "1")
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if got := tlsPost("https://beryl.tail1234.ts.net:8088"); got != 204 {
		t.Errorf("https same origin: %d", got)
	}
	if got := tlsPost("http://beryl.tail1234.ts.net:8088"); got != 403 {
		t.Errorf("http origin over tls accepted: %d", got)
	}
}

func TestValidListenAddr(t *testing.T) {
	good := []string{"127.0.0.1:8088", "192.168.8.1:8088", "100.90.1.2:8088", "[::1]:8088"}
	bad := []string{"0.0.0.0:8088", "[::]:8088", "8.8.8.8:8088", "172.20.10.2:0"}
	for _, s := range good {
		if err := ValidListenAddr(netip.MustParseAddrPort(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := ValidListenAddr(netip.MustParseAddrPort(s)); err == nil {
			t.Errorf("%s: accepted", s)
		}
	}
}

func TestListenTCPIsPlainTCP(t *testing.T) {
	ln, err := listenTCP(context.Background(), netip.MustParseAddrPort("127.0.0.1:0"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
			c.Close()
		}
	}()
	c, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if mp, err := c.(*net.TCPConn).MultipathTCP(); err != nil || mp {
		t.Fatalf("accepted connection uses MPTCP (%v, %v); the Beryl's kernel cannot serve it", mp, err)
	}
}

// ---- handler --------------------------------------------------------------

var testWeb = fstest.MapFS{
	"index.html":   {Data: []byte(`<link href="{{CSS}}"><script src="{{JS}}"></script><script id="boot" type="application/json">{{BOOT}}</script>`)},
	"app.js":       {Data: []byte(`console.log("hi")`)},
	"app.css":      {Data: []byte(`body{}`)},
	"icon.svg":     {Data: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`)},
	"settings.js":  {Data: []byte(`"use strict";`)},
	"icon-180.png": {Data: []byte("png")},
	"icon-512.png": {Data: []byte("png")},
}

func newTestServer(t *testing.T) (*httptest.Server, *Runner, *gatedRun) {
	t.Helper()
	g := newGatedRun()
	r, store, hub := newTestRunner(t, g)
	evil := report(t0, checks.Fail)
	evil.Results[0].Value = "</script><script>alert(1)</script>"
	store.Add(evil)
	h, err := NewHandler(testWeb, r, store, hub, Site{Version: "test", Scope: checks.ScopeClient, Interval: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(func() {
		select {
		case <-g.release:
		default:
			close(g.release)
		}
		r.Wait()
		srv.Close()
	})
	return srv, r, g
}

func TestIndexInlinesEscapedBootData(t *testing.T) {
	srv, _, _ := newTestServer(t)
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		b.WriteString(sc.Text())
	}
	page := b.String()
	if strings.Contains(page, "</script><script>alert") {
		t.Fatal("report value broke out of the boot script element")
	}
	if !strings.Contains(page, `</script>`) || strings.Contains(page, "{{") {
		t.Fatalf("page not rendered as expected: %s", page)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("index must not be cached")
	}
}

func TestFaviconServesIcon(t *testing.T) {
	h, err := NewHandler(testWeb, nil, nil, nil, Site{})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/favicon.ico", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "svg") {
		t.Fatalf("favicon: %d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestAssetsAreContentAddressed(t *testing.T) {
	srv, _, _ := newTestServer(t)
	h, _ := NewHandler(testWeb, nil, nil, nil, Site{})
	url := h.byName["app.js"].url
	if !strings.HasPrefix(url, "/app.") || !strings.HasSuffix(url, ".js") {
		t.Fatalf("asset url %q", url)
	}
	resp, err := http.Get(srv.URL + url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Cache-Control"), "immutable") ||
		!strings.HasPrefix(resp.Header.Get("Content-Type"), "text/javascript") {
		t.Fatalf("asset: %d %v", resp.StatusCode, resp.Header)
	}
	if resp, _ := http.Get(srv.URL + "/app.js"); resp.StatusCode != 404 {
		t.Errorf("unhashed asset name served: %d", resp.StatusCode)
	}
}

func TestRunEndpointAndEvents(t *testing.T) {
	srv, runner, g := newTestServer(t)

	// Subscribe first, so every event of the run is seen.
	resp, err := http.Get(srv.URL + "/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	events := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			if name, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
				events <- name
			}
		}
		close(events)
	}()
	if got := <-events; got != "state" {
		t.Fatalf("first event %q, want state", got)
	}

	post := func(body string) *http.Response {
		req, _ := http.NewRequest("POST", srv.URL+"/api/run", strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if r := post(`{"speed": false}`); r.StatusCode != http.StatusAccepted {
		t.Fatalf("start: %d", r.StatusCode)
	}
	if r := post(`{"speed": true}`); r.StatusCode != http.StatusConflict {
		t.Fatalf("speed while busy: %d", r.StatusCode)
	}
	if r := post(`not json`); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad body: %d", r.StatusCode)
	}
	close(g.release)
	runner.Wait()

	var seen []string
	timeout := time.After(3 * time.Second)
	for len(seen) == 0 || seen[len(seen)-1] != "run-done" {
		select {
		case name, open := <-events:
			if !open {
				t.Fatalf("stream closed after %v", seen)
			}
			seen = append(seen, name)
		case <-timeout:
			t.Fatalf("events so far: %v", seen)
		}
	}
	want := "run-started progress check-done check-done run-done"
	if strings.Join(seen, " ") != want {
		t.Fatalf("events %v, want %s", seen, want)
	}

	var hist []Summary
	hr, _ := http.Get(srv.URL + "/api/runs")
	json.NewDecoder(hr.Body).Decode(&hist)
	hr.Body.Close()
	if len(hist) != 2 {
		t.Fatalf("history after run: %d", len(hist))
	}
	rr, _ := http.Get(srv.URL + "/api/runs/" + hist[1].ID)
	rr.Body.Close()
	if rr.StatusCode != 200 {
		t.Fatalf("get run: %d", rr.StatusCode)
	}
	if nr, _ := http.Get(srv.URL + "/api/runs/nope"); nr.StatusCode != 404 {
		t.Fatalf("missing run: %d", nr.StatusCode)
	}
}

func TestViewerOf(t *testing.T) {
	cases := map[string]string{
		"127.0.0.1:5000":    "this machine",
		"192.168.8.23:5000": "LAN",
		"100.90.1.9:5000":   "tailnet",
		"8.8.8.8:5000":      "other",
	}
	for addr, want := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = addr
		if got := viewerOf(r).Via; got != want {
			t.Errorf("%s: %s, want %s", addr, got, want)
		}
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met in time")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The page can be added to a phone's home screen with its icon.
func TestManifestNamesTheIcons(t *testing.T) {
	srv, _, _ := newTestServer(t)
	res, err := http.Get(srv.URL + "/manifest.webmanifest")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m struct {
		Display string `json:"display"`
		Icons   []struct {
			Src   string `json:"src"`
			Sizes string `json:"sizes"`
		} `json:"icons"`
	}
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if res.Header.Get("Content-Type") != "application/manifest+json" || m.Display != "standalone" || len(m.Icons) != 2 {
		t.Fatalf("manifest: %s %+v", res.Header.Get("Content-Type"), m)
	}
	for _, ic := range m.Icons {
		r, err := http.Get(srv.URL + ic.Src)
		if err != nil || r.StatusCode != http.StatusOK || r.Header.Get("Content-Type") != "image/png" {
			t.Fatalf("icon %s: %v %v", ic.Src, err, r)
		}
		r.Body.Close()
	}
}
