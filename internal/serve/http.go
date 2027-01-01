package serve

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
)

// Site describes what the page shows about this instance.
type Site struct {
	Version  string
	Scope    checks.Scope
	Interval time.Duration
	Journal  *Journal // nil: no journal on the page
	Model    string   // router model for the page header, e.g. "GL-MT3000"
	Speed    SpeedMarks
	Config   ConfigSource
	Auth     *Auth // admin sign-in for Settings; nil disables editing
	// Intent is the router's live exit node setting and switch; nil off the router.
	Intent *IntentBox
	// Suggestions are settings the latest run found out of date; nil: none.
	Suggestions *Suggestions
	// ConfigErrors are the current config's load problems, shown before
	// the first run finishes; nil: none known.
	ConfigErrors func() []string
}

// SpeedMarks are the lines the speed bars are drawn against.
type SpeedMarks struct {
	Min1080pMbps float64 `json:"min_1080p_mbps"`
	Min4KMbps    float64 `json:"min_4k_mbps"`
	StutterMS    float64 `json:"stutter_ms"` // added latency under load that stutters video
}

// asset is one embedded static file, prepared once at startup.
type asset struct {
	body, gz []byte
	ctype    string
	url      string // content-addressed, e.g. /app.3f2a9c1b.js
}

// Handler serves the page and the API.
type Handler struct {
	runner *Runner
	store  *Store
	hub    *Hub
	site   Site
	index  string
	assets map[string]*asset // by content-addressed URL
	byName map[string]*asset // by file name, for the index template
	mux    *http.ServeMux
	auth   *Auth // nil: nobody can sign in
}

// keepAlive is how often an idle event stream sends a comment, so proxies
// and phones do not decide the connection is dead.
const keepAlive = 25 * time.Second

// NewHandler prepares the embedded web files (index.html plus assets) and
// the routes. Assets get content-hashed URLs and are cached forever; the
// index is never cached, so a new binary shows up on the next reload.
func NewHandler(web fs.FS, runner *Runner, store *Store, hub *Hub, site Site) (*Handler, error) {
	h := &Handler{runner: runner, store: store, hub: hub, site: site, auth: site.Auth,
		assets: map[string]*asset{}, byName: map[string]*asset{}, mux: http.NewServeMux()}

	index, err := fs.ReadFile(web, "index.html")
	if err != nil {
		return nil, fmt.Errorf("web: %w", err)
	}
	h.index = string(index)
	for _, name := range []string{"app.js", "app.css", "icon.svg", "settings.js", "icon-180.png", "icon-512.png"} {
		body, err := fs.ReadFile(web, name)
		if err != nil {
			return nil, fmt.Errorf("web: %w", err)
		}
		sum := sha256.Sum256(body)
		ext := path.Ext(name)
		a := &asset{body: body, gz: gzipBytes(body), ctype: mime.TypeByExtension(ext),
			url: "/" + strings.TrimSuffix(name, ext) + "." + hex.EncodeToString(sum[:4]) + ext}
		h.assets[a.url] = a
		h.byName[name] = a
	}

	h.mux.HandleFunc("GET /{$}", h.serveIndex)
	// Browsers ask for /favicon.ico on their own; answer with the icon.
	h.mux.HandleFunc("GET /favicon.ico", h.serveFavicon)
	h.mux.HandleFunc("GET /manifest.webmanifest", h.serveManifest)
	h.mux.HandleFunc("GET /{asset}", h.serveAsset)
	h.mux.HandleFunc("GET /api/state", h.serveState)
	h.mux.HandleFunc("GET /api/config", h.serveConfig)
	h.mux.HandleFunc("POST /api/config", h.requireAdmin(h.saveConfig))
	h.mux.HandleFunc("POST /api/config/test", h.requireAdmin(h.testConfig))
	h.mux.HandleFunc("POST /api/config/revert", h.requireAdmin(h.revertConfig))
	h.mux.HandleFunc("GET /api/config/suggestions", h.requireAdmin(h.serveSuggestions))
	h.mux.HandleFunc("POST /api/auth/challenge", h.serveChallenge)
	h.mux.HandleFunc("POST /api/auth/login", h.serveLogin)
	h.mux.HandleFunc("POST /api/auth/logout", h.serveLogout)
	h.mux.HandleFunc("GET /api/runs", h.serveHistory)
	h.mux.HandleFunc("GET /api/runs/{id}", h.serveRun)
	h.mux.HandleFunc("POST /api/run", h.startRun)
	h.mux.HandleFunc("GET /api/events", h.serveEvents)
	return h, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.mux.ServeHTTP(w, r) }

// journalOnPage is how many recent changes the page lists.
const journalOnPage = 8

// boot is inlined into the page so the first paint already has data.
type boot struct {
	Version   string         `json:"version"`
	Scope     checks.Scope   `json:"scope"`
	IntervalS int            `json:"interval_s"`
	Latest    *checks.Report `json:"latest"`
	History   []Summary      `json:"history"`
	State     Progress       `json:"state"`
	Viewer    Viewer         `json:"viewer"`
	// Sections maps check categories to headings (checks.SectionTitles).
	Sections map[string]string `json:"sections"`
	// Journal is the most recent changes (tunnel, uplink, switch, verdict).
	Journal []Entry `json:"journal"`
	Model   string  `json:"model,omitempty"`
	// About is one plain sentence per check (checks.About).
	About map[string]string `json:"about"`
	// Names is each check's plain name (checks.Names); rows show it first.
	Names map[string]string `json:"names"`
	// RouterAddr is the router's LAN address, configured or detected, for
	// the help text.
	RouterAddr string `json:"router_addr,omitempty"`
	// SpeedHistory is the kept speed tests, oldest first.
	SpeedHistory []SpeedPoint `json:"speed_history"`
	SpeedMarks   SpeedMarks   `json:"speed_marks"`
	// Intent is what the router is set to do now (router only).
	Intent *Intent `json:"intent,omitempty"`
	// Assets are scripts loaded on demand, by name.
	Assets map[string]string `json:"assets"`
	// ConfigErrors are why the config file did not load (the service runs
	// on defaults), known before any run finishes.
	ConfigErrors []string `json:"config_errors,omitempty"`
	// Configured: the running config differs from the defaults, so the
	// page skips its "nothing configured yet" hint.
	Configured bool `json:"configured"`
}

// Viewer is the browser's address as this server sees it, so the page can
// say whether it is being read from the Beryl's LAN or over the tailnet.
type Viewer struct {
	Addr string `json:"addr"`
	Via  string `json:"via"` // "this machine", "LAN", "tailnet" or "other"
}

// LocalNames are the short names the router's DNS gives the page
// (http://transmog/, proxied by the router's own web server on port 80).
var LocalNames = []string{"transmog", "transmog.lan"}

// peerAddr is the browser's address. A request proxied by the router's web
// server (for http://transmog/) comes from the router itself and carries
// the browser's address in X-Real-IP; only the router can make such a
// connection, so the header is ignored from anywhere else.
func peerAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if real := r.Header.Get("X-Real-IP"); real != "" && fromSelf(r, host) {
		if a, err := netip.ParseAddr(real); err == nil {
			return a.Unmap().String()
		}
	}
	return host
}

// fromSelf reports whether peer is this machine: loopback, or the address
// the connection arrived on.
func fromSelf(r *http.Request, peer string) bool {
	p, err := netip.ParseAddr(peer)
	if err != nil {
		return false
	}
	p = p.Unmap()
	if p.IsLoopback() {
		return true
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	ap, err := netip.ParseAddrPort(local.String())
	return err == nil && ap.Addr().Unmap() == p
}

func viewerOf(r *http.Request) Viewer {
	host := peerAddr(r)
	v := Viewer{Addr: host, Via: "other"}
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		switch {
		case a.IsLoopback():
			v.Via = "this machine"
		case config.IsTailnet(a):
			v.Via = "tailnet"
		case a.IsPrivate():
			v.Via = "LAN"
		}
	}
	return v
}

func (h *Handler) serveIndex(w http.ResponseWriter, r *http.Request) {
	b := boot{
		Version: h.site.Version, Scope: h.site.Scope, IntervalS: int(h.site.Interval.Seconds()),
		History: h.store.RecentHistory(bootHistory), State: h.runner.State(), Viewer: viewerOf(r),
		Sections: checks.SectionTitles, About: checks.About, Names: checks.Names, Model: h.site.Model,
		SpeedHistory: h.store.SpeedHistory(), SpeedMarks: h.site.Speed,
		Assets: map[string]string{"settings": h.byName["settings.js"].url},
		Intent: h.site.Intent.Get(),
	}
	if h.site.Config.Current != nil {
		c := h.site.Config.Current()
		b.SpeedMarks.Min1080pMbps, b.SpeedMarks.Min4KMbps = c.Speed.Min1080pMbps, c.Speed.Min4KMbps
		if c.RouterAddr.IsValid() {
			b.RouterAddr = c.RouterAddr.String()
		}
		b.Configured = differsFromDefaults(c)
	}
	if h.site.ConfigErrors != nil {
		b.ConfigErrors = h.site.ConfigErrors()
	}
	if h.site.Journal != nil {
		b.Journal = h.site.Journal.Recent(journalOnPage)
	}
	if latest, ok := h.store.Latest(); ok {
		b.Latest = &latest
	}
	if h.masking() {
		if b.Latest != nil {
			m := maskReport(*b.Latest)
			b.Latest = &m
		}
		for i := range b.Journal {
			b.Journal[i].Text = checks.MaskPublicIPs(b.Journal[i].Text)
		}
		for i := range b.SpeedHistory {
			b.SpeedHistory[i].Uplink = maskUplink(b.SpeedHistory[i].Uplink)
		}
		for i := range b.ConfigErrors {
			b.ConfigErrors[i] = checks.MaskPublicIPs(b.ConfigErrors[i])
		}
	}
	// json.Marshal escapes <, > and &, so the data cannot close the script
	// element it is placed in.
	data, err := json.Marshal(b)
	if err != nil {
		http.Error(w, "encode page data", http.StatusInternalServerError)
		return
	}
	page := strings.NewReplacer(
		"{{CSS}}", h.byName["app.css"].url,
		"{{JS}}", h.byName["app.js"].url,
		"{{ICON}}", h.byName["icon.svg"].url,
		"{{TOUCH}}", h.byName["icon-180.png"].url,
		"{{BOOT}}", string(data),
	).Replace(h.index)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	writeMaybeGzip(w, r, []byte(page), nil)
}

func (h *Handler) serveAsset(w http.ResponseWriter, r *http.Request) {
	a, ok := h.assets["/"+r.PathValue("asset")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", a.ctype)
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	writeMaybeGzip(w, r, a.body, a.gz)
}

func (h *Handler) serveFavicon(w http.ResponseWriter, r *http.Request) {
	a := h.byName["icon.svg"]
	w.Header().Set("Content-Type", a.ctype)
	w.Header().Set("Cache-Control", "public, max-age=86400")
	writeMaybeGzip(w, r, a.body, a.gz)
}

// serveManifest lets a phone add the page to its home screen: the icon, the
// name, and a full-screen window. Icon URLs are content-addressed, so the
// manifest is built per request (it is tiny) and never cached for long.
func (h *Handler) serveManifest(w http.ResponseWriter, _ *http.Request) {
	m := map[string]any{
		"name": "transmog", "short_name": "transmog", "start_url": "/", "scope": "/",
		"display": "standalone", "background_color": "#f6f3ee", "theme_color": "#f6f3ee",
		"icons": []map[string]string{
			{"src": h.byName["icon-180.png"].url, "sizes": "180x180", "type": "image/png"},
			{"src": h.byName["icon-512.png"].url, "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
		},
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(m)
}

func (h *Handler) serveState(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.runner.State())
}

func (h *Handler) serveHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, h.store.History())
}

func (h *Handler) serveRun(w http.ResponseWriter, r *http.Request) {
	report, ok := h.store.Get(r.PathValue("id"))
	if !ok {
		writeJSON(w, http.StatusNotFound, apiError{"no such run"})
		return
	}
	if h.masking() {
		report = maskReport(report)
	}
	writeJSON(w, http.StatusOK, report)
}

// masking reports whether page.mask_ips is on now. Runs are masked when
// they are made; masking again on the way out also covers runs kept from
// before it was turned on (masking is idempotent).
// differsFromDefaults reports whether c sets anything: its user-written
// fields (the JSON form) differ from a fresh default config. A config file
// that does not exist or does not load leaves the defaults in place.
func differsFromDefaults(c *config.Config) bool {
	cur, err := json.Marshal(c)
	if err != nil {
		return true
	}
	def, err := json.Marshal(config.Default())
	return err != nil || !bytes.Equal(cur, def)
}

func (h *Handler) masking() bool {
	return h.site.Config.Current != nil && h.site.Config.Current().Page.MaskIPs
}

// maskReport returns a masked copy of r; the stored report is unchanged.
func maskReport(r checks.Report) checks.Report {
	r.Results = append([]checks.Result(nil), r.Results...)
	r.ConfigErrors = append([]string(nil), r.ConfigErrors...)
	if r.Uplink != nil {
		u := *r.Uplink
		r.Uplink = &u
	}
	checks.MaskReport(&r)
	return r
}

// maskUplink returns a masked copy of u: the network name, and the
// gateway in case it is a public address.
func maskUplink(u *checks.Uplink) *checks.Uplink {
	if u == nil {
		return nil
	}
	c := *u
	checks.MaskUplink(&c)
	return &c
}

type apiError struct {
	Error string `json:"error"`
}

// cooldownReply answers a run asked for too soon: the page shows Error and
// may count down RetryS.
type cooldownReply struct {
	Error  string `json:"error"`
	RetryS int    `json:"retry_s"`
}

func (h *Handler) startRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Speed bool `json:"speed"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{"read body"})
		return
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{"body must be JSON like {\"speed\": false}"})
			return
		}
	}

	// The speed test moves 50 to 150 MB through the uplink (and the home
	// connection, with the exit node on): on the router only the admin may
	// start it, and without an admin password nobody can until one is set.
	// Elsewhere (a laptop, the demo) there is no admin and it stays open.
	// Plain runs stay open to the LAN.
	if req.Speed && h.auth != nil && !h.auth.Session(r) {
		if ok, why := h.auth.Available(); !ok {
			msg := "Set a router admin password to enable the speed test"
			if !strings.Contains(why, "has no password set") {
				// A password exists but cannot be checked here (an
				// unsupported hash format, an unreadable file).
				msg = "The speed test needs an admin sign-in, which is not available on this router: " + why
			}
			writeJSON(w, http.StatusForbidden, apiError{msg})
			return
		}
		writeJSON(w, http.StatusUnauthorized, apiError{"sign in to run the speed test: it moves 50 to 150 MB through this connection"})
		return
	}

	err = h.runner.Request(req.Speed)
	var cool CooldownError
	switch {
	case errors.As(err, &cool):
		retry := max(1, int(math.Ceil(cool.Retry.Seconds())))
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, cooldownReply{Error: err.Error(), RetryS: retry})
	case errors.Is(err, ErrBusy):
		writeJSON(w, http.StatusConflict, apiError{"checks are running; start the speed test when they finish"})
	case err != nil:
		writeJSON(w, http.StatusInternalServerError, apiError{err.Error()})
	default:
		writeJSON(w, http.StatusAccepted, h.runner.State())
	}
}

// serveEvents streams run progress. Each connection starts with a "state"
// event so a page that connects mid-run (or reconnects after a drop) is
// immediately correct.
func (h *Handler) serveEvents(w http.ResponseWriter, r *http.Request) {
	events, cancel, ok := h.hub.Subscribe()
	if !ok {
		http.Error(w, "too many open pages", http.StatusServiceUnavailable)
		return
	}
	defer cancel()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{}) // the server's WriteTimeout would cut the stream

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	send := func(ev Event) bool {
		if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Name, ev.Data); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	state, _ := json.Marshal(h.runner.State())
	if !send(Event{Name: "state", Data: state}) {
		return
	}
	if in := h.site.Intent.Get(); in != nil {
		data, _ := json.Marshal(in)
		if !send(Event{Name: "intent", Data: data}) {
			return
		}
	}

	tick := time.NewTicker(keepAlive)
	defer tick.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, open := <-events:
			if !open {
				return // dropped for falling behind; EventSource reconnects
			}
			if !send(ev) {
				return
			}
		case <-tick.C:
			if _, err := io.WriteString(w, ": keep-alive\n\n"); err != nil || rc.Flush() != nil {
				return
			}
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeMaybeGzip sends gz (or compresses body) when the client accepts it.
// Everything here is small text, so compression is cheap and helps most
// over a slow tailnet path.
func writeMaybeGzip(w http.ResponseWriter, r *http.Request, body, gz []byte) {
	w.Header().Add("Vary", "Accept-Encoding")
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		_, _ = w.Write(body)
		return
	}
	if gz == nil {
		gz = gzipBytes(body)
	}
	w.Header().Set("Content-Encoding", "gzip")
	_, _ = w.Write(gz)
}

func gzipBytes(b []byte) []byte {
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}
