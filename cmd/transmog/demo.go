package main

// `transmog demo`: the status page with a made-up router behind it, for
// trying transmog before installing it, taking screenshots with nothing
// personal in them, and working on the page without a router. It serves
// the real page and API; runs are simulated, so nothing is probed.
//
// The history tells a small story over the last day: a night on a hotel
// network with one tunnel drop, the router off in transit, then a coffee
// shop with a captive portal on arrival. Every address is a documentation
// or tailnet example value.
//
// --scenario picks the router behind the page: "home" (the default, a
// Tailscale exit node at home and everything configured), "direct" (the
// same router with the side switch toward the dot for the last two hours),
// or "unconfigured" (fresh out of the box: no config, no Tailscale, a
// couple of router settings worth a look).
//
// The side switch is simulated too: `kill -USR1 <pid>` flips it, and the
// page moves through what a real flip looks like (switching, then a run
// under the new setting).

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/paths"
	"github.com/zach-karlovich/transmog/internal/serve"
	"github.com/zach-karlovich/transmog/internal/web"
)

const (
	demoHome   = "203.0.113.7"   // home's public IP
	demoHotel  = "198.51.100.23" // the hotel's public IP, seen when the tunnel drops
	demoExit   = "100.64.0.20"   // the exit node
	demoNAS    = "100.64.0.10"
	demoHass   = "100.64.0.30"
	demoSource = "router: exit node " + demoExit + ", switch on"
	// demoDirectSource is the expectation with the switch toward the dot.
	demoDirectSource = "router: no exit node set, switch off"
	// demoBareSource is the expectation of a router with no tunnel at all.
	demoBareSource = "auto: no tunnel found"
)

// Scenarios for --scenario.
const (
	scenarioHome         = "home"
	scenarioDirect       = "direct"
	scenarioUnconfigured = "unconfigured"
)

// demoDirectFrom is the run from which the direct scenario has the switch
// toward the dot: the last two hours.
const demoDirectFrom = 88

// demoConfig is what Settings shows.
const demoConfig = `{
  "expected_egress": "home",
  "home_ip": "` + demoHome + `",
  "router_mac": "aa:bb:cc:dd:ee:ff",
  "nas": {"host": "` + demoNAS + `", "plex_machine_id": "0123456789abcdef0123456789abcdef01234567"},
  "exit_node": {"host": "` + demoExit + `"},
  "services": [
    {"name": "hass", "host": "` + demoHass + `", "probe": "http", "port": 8123, "path": "/manifest.json", "contains": "Home Assistant"},
    {"name": "hass-ssh", "host": "` + demoHass + `", "probe": "blocked", "port": 22}
  ]
}`

var (
	demoHotelWiFi  = checks.Uplink{Kind: "wifi", Interface: "apcli0", Gateway: "10.20.0.1", SSID: "Hotel Guest", Band: "2.4 GHz", SignalDBm: -67}
	demoCafeWiFi   = checks.Uplink{Kind: "wifi", Interface: "apclix0", Gateway: "10.20.0.1", SSID: "CoffeeShop", Band: "5 GHz", SignalDBm: -52}
	demoHomeCable  = checks.Uplink{Kind: "ethernet", Interface: "eth0", Gateway: "192.168.50.1"}
	demoBerylLANIP = "192.168.8.1"
)

func demoMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8088", "address to serve on")
	scenario := fs.String("scenario", scenarioHome, "the router to show: home, direct or unconfigured")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	switch *scenario {
	case scenarioHome, scenarioDirect, scenarioUnconfigured:
	default:
		fmt.Fprintf(stderr, "--scenario: want home, direct or unconfigured, not %q\n", *scenario)
		return exitUsage
	}
	sc := *scenario
	addr, err := net.ResolveTCPAddr("tcp", *listen)
	if err != nil || addr.IP == nil {
		fmt.Fprintln(stderr, "--listen: want host:port, like 127.0.0.1:8088")
		return exitUsage
	}

	dir, err := os.MkdirTemp("", "transmog-demo-")
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	defer os.RemoveAll(dir)

	now := time.Now().UTC()
	store, err := serve.OpenStore(dir, 96)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	for _, r := range demoHistory(now, sc) {
		if err := store.Add(r); err != nil {
			fmt.Fprintln(stderr, err)
			return exitUsage
		}
	}
	journalPath := filepath.Join(dir, "journal.log")
	if err := writeDemoJournal(journalPath, now, sc); err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	cfgText := demoConfig
	if sc == scenarioUnconfigured {
		cfgText = "{}" // nothing configured: every check runs on defaults
	}
	cfg, err := config.Parse([]byte(cfgText))
	if err != nil {
		fmt.Fprintln(stderr, "demo config:", err)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	hub := serve.NewHub()
	journal := serve.OpenJournal(journalPath, hub)
	lastVerdict := ""
	if latest, ok := store.Latest(); ok {
		lastVerdict = latest.Verdict().Title
	}
	var direct atomic.Bool // the simulated switch is toward the dot
	direct.Store(sc == scenarioDirect)
	runner := serve.NewRunner(ctx, func(ctx context.Context, speed bool, h serve.Hooks) checks.Report {
		r := demoLiveRun(ctx, speed, direct.Load(), sc == scenarioUnconfigured, h)
		if v := r.Verdict(); v.Title != lastVerdict {
			journal.Add("verdict", v.Title)
			lastVerdict = v.Title
		}
		return r
	}, store, hub)
	runner.SpeedCooldown = 5 * time.Second
	runner.RunCooldown = 5 * time.Second
	// A router with no tunnel has no exit node setting to read, and no
	// switch that means anything.
	var intent *serve.IntentBox
	if sc != scenarioUnconfigured {
		intent = serve.NewIntentBox(hub)
		mode := "home"
		if direct.Load() {
			mode = "direct"
		}
		intent.Set(serve.Intent{Profile: mode, Switch: mode})
		go demoSwitch(ctx, kickSignal(ctx), &direct, intent, journal, runner)
	}

	handler, err := serve.NewHandler(web.FS, runner, store, hub, serve.Site{
		Version: "demo", Scope: checks.ScopeRouter, Interval: 15 * time.Minute, Journal: journal, Model: "GL-MT3000", Intent: intent,
		Speed: serve.SpeedMarks{Min1080pMbps: cfg.Speed.Min1080pMbps, Min4KMbps: cfg.Speed.Min4KMbps,
			StutterMS: float64(checks.BufferbloatLimit.Milliseconds())},
		Config: serve.ConfigSource{
			Current:  func() *config.Config { return cfg },
			Path:     paths.RouterConfig,
			ViewOnly: "this is a demo; on a router, sign in with its admin password to edit",
		},
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	hosts := serve.NewHostSet()
	hosts.Add(*listen)
	hosts.Add(fmt.Sprintf("localhost:%d", addr.Port))
	srv := &http.Server{Handler: serve.Guard(hosts, handler), ReadHeaderTimeout: 5 * time.Second}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	fmt.Fprintf(stdout, "transmog demo: open http://%s/  (made-up data; nothing is probed; Ctrl-C to stop)\n", *listen)
	if intent != nil {
		fmt.Fprintf(stdout, "flip the side switch with: kill -USR1 %d\n", os.Getpid())
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Println(err)
		return exitUsage
	}
	runner.Wait()
	return exitOK
}

// ---- the made-up router ------------------------------------------------------

// demoState is what the router is going through at one moment.
type demoState struct {
	uplink        checks.Uplink
	tunnelDown    bool
	portal        bool
	direct        bool // switch toward the dot: no exit node, by choice
	dnsHiccup     bool
	hassDown      bool      // Home Assistant off: health, not protection
	bare          bool      // unconfigured: no tunnel, no home server, defaults only
	speed         []float64 // down, up, idle ms, loaded ms; nil: no speed test
	flows, pingMS int
}

// demoResults builds one run's results for a state.
func demoResults(st demoState) []checks.Result {
	egress, egressDetail := demoHome, "traffic exits through home (the exit node); observers: www.cloudflare.com: "+demoHome+
		", api.ipify.org: "+demoHome+", ifconfig.me: "+demoHome
	if st.tunnelDown {
		egress, egressDetail = demoHotel, "traffic is NOT exiting through home: expected "+demoHome+"; observers: www.cloudflare.com: "+
			demoHotel+", api.ipify.org: "+demoHotel+", ifconfig.me: "+demoHotel
	}
	skipScope := "valid on client only; running as router"
	var r []checks.Result
	if st.bare {
		r = demoBareResults(st, skipScope)
	} else {
		r = demoHomeResults(st, skipScope, egress, egressDetail)
	}
	set := func(id string, s checks.Status, value, detail string) {
		for i := range r {
			if r[i].ID == id {
				r[i].Status, r[i].Value, r[i].Detail = s, value, detail
			}
		}
	}
	if st.tunnelDown && !st.bare {
		set("egress-ipv4", checks.Fail, demoHotel, egressDetail)
		set("egress-udp", checks.Fail, demoHotel, "UDP is NOT exiting through home")
		set("fail-closed", checks.Warn, "tunnel down", "Tailscale is restarting; LAN traffic uses the local network until it is back (the kill switch is off)")
		set("lan-leak", checks.Fail, fmt.Sprintf("4 of %d flows via WAN", st.flows), "4 LAN flows left through the WAN (apcli0) while the tunnel was down")
		set("leak-watch", checks.Fail, "6 flows via WAN between runs", "LAN traffic left outside the tunnel since the last run (88 samples)")
	}
	if st.direct && !st.bare {
		direct := "direct egress: traffic is not tunneled; the local network and its ISP see destinations"
		set("egress-ipv4", checks.Warn, demoHotel, direct)
		set("egress-udp", checks.Warn, demoHotel, direct)
		set("fail-closed", checks.Skip, "", "direct profile: LAN traffic is meant to leave via the WAN")
		set("lan-leak", checks.Skip, "", "direct profile: LAN traffic is meant to leave via the WAN")
		set("leak-watch", checks.Skip, "", "direct profile: LAN traffic is meant to leave via the WAN")
	}
	if st.dnsHiccup {
		set("dns-sinkhole", checks.Warn, "inconclusive", "router "+demoBerylLANIP+": control domain example.com did not resolve in time")
		set("dns-reliability", checks.Warn, "burst 40/40, upstream 11/12, p90 112ms",
			"1 of 12 uncached queries got SERVFAIL x1: the upstream failed and the app gets an immediate error (a second upstream or fallback in AdGuard avoids this)")
	}
	if st.hassDown && !st.bare {
		set("svc-hass", checks.Fail, "timed out", "http://"+demoHass+":8123/manifest.json: no answer within 5s; sent from "+demoBerylLANIP+", as devices on the router's LAN are")
	}
	// Health checks, as their Info declares (the demo builds results by hand).
	for i := range r {
		switch r[i].ID {
		case "clock", "dns-sinkhole", "private-relay", "dns-reliability", "dns-adguard", "plex-direct", "nas-ping", "plex-identity", "firmware", "svc-hass":
			r[i].Impact = checks.Health
		}
	}
	if st.portal {
		set("captive-portal", checks.Warn, "portal: log in", "a login page answered instead of apple and google")
		for i := range r {
			if r[i].Scope != checks.ScopeClient && r[i].ID != "captive-portal" && r[i].Category != "router" {
				r[i].Status, r[i].Value, r[i].Detail = checks.Skip, "", "paused: the network wants a login first"
			}
		}
	}
	if st.speed != nil {
		r = append(r, demoSpeed(st.speed))
	}
	return r
}

// demoNoTunnel is the skip reason of tunnel checks on a router without one.
const demoNoTunnel = "no tunnel configured"

// demoBareResults is a router fresh out of the box: no config, no
// Tailscale. The tunnel checks skip; the router's own settings are still
// checked, and two of them need a look. The public IP is still reported.
func demoBareResults(st demoState, skipScope string) []checks.Result {
	noHome := "no home server configured"
	return []checks.Result{
		res("captive-portal", "connection", checks.ScopeRouter, checks.Pass, "no portal", "untouched answers from apple and google", 27),
		res("clock", "connection", checks.ScopeBoth, checks.Pass, "in sync", "median offset 0.3s across 3 operators", 233),
		res("on-router", "network", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("client-tunnel", "tunnel", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("egress-ipv4", "egress", checks.ScopeBoth, checks.Pass, demoHotel, "public IP "+demoHotel+"; observers: www.cloudflare.com: "+
			demoHotel+", api.ipify.org: "+demoHotel+", ifconfig.me: "+demoHotel+"; no tunnel configured, so this is the address of the network you are on", 229),
		res("egress-udp", "egress", checks.ScopeBoth, checks.Pass, demoHotel, "UDP exits at the same address; STUN: 3 servers agree", 85),
		res("egress-ipv6", "egress", checks.ScopeBoth, checks.Pass, "no IPv6 route", "the routing table has no IPv6 route to the internet, so nothing can leak over IPv6", 0),
		res("fail-closed", "egress", checks.ScopeRouter, checks.Skip, "", demoNoTunnel, 0),
		res("lan-leak", "egress", checks.ScopeRouter, checks.Skip, "", demoNoTunnel, 0),
		res("leak-watch", "egress", checks.ScopeRouter, checks.Skip, "", demoNoTunnel, 0),
		res("dns-path", "dns", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("dns-resolver", "dns", checks.ScopeBoth, checks.Pass, "74.63.16.21 (resolver.pch.net)", "upstream resolver matches 74.63.16.0/20", 61),
		res("dns-sinkhole", "dns", checks.ScopeBoth, checks.Warn, "not blocked", "router "+demoBerylLANIP+": control ok; ad domains resolve normally (AdGuard Home is off in the router's admin page)", 48),
		res("private-relay", "dns", checks.ScopeBoth, checks.Pass, "blocked", "network opts out of iCloud Private Relay, so Apple devices use its DNS", 56),
		res("dns-reliability", "dns", checks.ScopeBoth, checks.Pass, "burst 40/40, upstream 12/12, p90 88ms",
			"all 40 queries sent at once answered; 12 uncached names answered by the upstream, p50 37ms p90 88ms", 4380),
		res("dns-adguard", "dns", checks.ScopeRouter, checks.Skip, "", "AdGuard Home is not running", 2),
		res("plex-direct", "dns", checks.ScopeBoth, checks.Skip, "", noHome, 0),
		res("nas-ping", "tailnet", checks.ScopeBoth, checks.Skip, "", noHome, 0),
		res("plex-identity", "tailnet", checks.ScopeBoth, checks.Skip, "", noHome, 0),
		res("acl-blocked", "tailnet", checks.ScopeBoth, checks.Skip, "", demoNoTunnel, 0),
		res("tailnet-routes", "tailnet", checks.ScopeRouter, checks.Skip, "", demoNoTunnel, 0),
		res("tailscale-key", "tailnet", checks.ScopeRouter, checks.Skip, "", demoNoTunnel, 0),
		res("wan-exposure", "router", checks.ScopeRouter, checks.Pass, "nothing open", "WAN input policy DROP and no rule opens a service", 9),
		res("wan-identity", "router", checks.ScopeRouter, checks.Warn, "factory MAC",
			"the WAN uses the router's factory MAC, so networks can recognize this router on every visit; turn on MAC randomization in the GL admin page (Network, MAC Clone, Random)", 1),
		res("remote-access", "router", checks.ScopeRouter, checks.Skip, "", "GL cloud settings not found on this firmware", 79),
		res("wifi-security", "router", checks.ScopeRouter, checks.Warn, "WPS on (wifi5g)",
			"wifi2g, wifi5g use WPA2 with a strong key; WPS is on for wifi5g, which lets a nearby device join with a button press or PIN; turn WPS off in the GL admin page", 1),
		res("firmware", "router", checks.ScopeRouter, checks.Pass, "GL-MT3000, fw 4.8.1", "the switch, Tailscale and routing behavior were verified on this model and firmware", 0),
	}
}

// demoHomeResults is the configured router: a tunnel home, a NAS with Plex,
// Home Assistant and its SSH port that must stay blocked.
func demoHomeResults(st demoState, skipScope, egress, egressDetail string) []checks.Result {
	return []checks.Result{
		res("captive-portal", "connection", checks.ScopeRouter, checks.Pass, "no portal", "untouched answers from apple and google", 27),
		res("clock", "connection", checks.ScopeBoth, checks.Pass, "in sync", "median offset 0.4s across 3 operators", 233),
		res("on-router", "network", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("client-tunnel", "tunnel", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("egress-ipv4", "egress", checks.ScopeBoth, checks.Pass, egress, egressDetail, 229),
		res("egress-udp", "egress", checks.ScopeBoth, checks.Pass, egress, "UDP exits through home too; STUN: 3 servers agree", 85),
		res("egress-ipv6", "egress", checks.ScopeBoth, checks.Pass, "no IPv6 route", "the routing table has no IPv6 route to the internet, so nothing can leak over IPv6", 0),
		res("fail-closed", "egress", checks.ScopeRouter, checks.Pass, "in tunnel", "LAN traffic is in the tunnel now; the kill switch is off by choice", 17),
		res("lan-leak", "egress", checks.ScopeRouter, checks.Pass, fmt.Sprintf("0 of %d flows via WAN", st.flows),
			fmt.Sprintf("%d active LAN flows in the 3s window, none masqueraded to the WAN (%s)", st.flows, st.uplink.Interface), 3067),
		res("leak-watch", "egress", checks.ScopeRouter, checks.Pass, "0 leaks in 412 new connections and 89 samples", "412 new connections and 89 samples since the last run, no LAN flow masqueraded to the WAN opened or moved", 0),
		res("dns-path", "dns", checks.ScopeClient, checks.Skip, "", skipScope, 0),
		res("dns-resolver", "dns", checks.ScopeBoth, checks.Pass, "74.63.16.21 (resolver.pch.net)", "upstream resolver matches 74.63.16.0/20", 61),
		res("dns-sinkhole", "dns", checks.ScopeBoth, checks.Pass, "blocked", "router "+demoBerylLANIP+": control ok, all ad domains blocked", 48),
		res("private-relay", "dns", checks.ScopeBoth, checks.Pass, "blocked", "network opts out of iCloud Private Relay, so Apple devices use its DNS", 56),
		res("dns-reliability", "dns", checks.ScopeBoth, checks.Pass, "burst 40/40, upstream 12/12, p90 96ms",
			"all 40 queries sent at once answered; 12 uncached names answered by the upstream, p50 41ms p90 96ms", 4380),
		res("dns-adguard", "dns", checks.ScopeRouter, checks.Pass, "ratelimit off, 2 upstream, 0 fallback",
			"upstreams tls://dns.quad9.net, https://cloudflare-dns.com/dns-query; fallback none; mode load_balance; optimistic cache true", 2),
		res("plex-direct", "dns", checks.ScopeBoth, checks.Pass, demoNAS, "router "+demoBerylLANIP+": resolves to the NAS", 40),
		res("nas-ping", "tailnet", checks.ScopeBoth, checks.Pass, fmt.Sprintf("%dms (icmp-privileged)", st.pingMS), "NAS answered", 130),
		res("plex-identity", "tailnet", checks.ScopeBoth, checks.Pass, "200, v1.43.3.10896", "Plex answered with the expected machine identifier", 94),
		res("acl-blocked", "tailnet", checks.ScopeBoth, checks.Pass, "9/9 blocked", "every target was dropped by the tailnet ACL", 3157),
		res("tailnet-routes", "tailnet", checks.ScopeRouter, checks.Pass, "WAN not shared", "10.20.0.0/24 (the WAN) is advertised by GL but not approved; approved: 192.168.8.0/24", 63),
		res("wan-exposure", "router", checks.ScopeRouter, checks.Pass, "nothing open", "WAN input policy DROP and no rule opens a service", 9),
		res("wan-identity", "router", checks.ScopeRouter, checks.Pass, "not the factory MAC, no hostname sent", "", 1),
		res("remote-access", "router", checks.ScopeRouter, checks.Pass, "none", "GoodCloud off, no remote terminal", 79),
		res("wifi-security", "router", checks.ScopeRouter, checks.Pass, "2 access points secured", "checked wifi2g, wifi5g", 1),
		res("tailscale-key", "tailnet", checks.ScopeRouter, checks.Pass, "does not expire", "the router's node key has no expiry (a tagged node, or expiry disabled in the admin console)", 2),
		res("firmware", "router", checks.ScopeRouter, checks.Pass, "GL-MT3000, fw 4.8.1", "the switch, Tailscale and routing behavior were verified on this model and firmware", 0),
		res("svc-hass", "tailnet", checks.ScopeBoth, checks.Pass, "200", "http://"+demoHass+":8123/manifest.json answered as expected; sent from "+demoBerylLANIP+", as devices on the router's LAN are", 177),
		res("svc-hass-ssh", "tailnet", checks.ScopeBoth, checks.Pass, "blocked", demoHass+":22 was dropped while "+demoHass+":8123 connected", 3175),
	}
}

// demoSpeed is a speed test result for down, up, idle and loaded latency.
func demoSpeed(sp []float64) checks.Result {
	d, u, idle, loaded := sp[0], sp[1], sp[2], sp[3]
	o := checks.Outcome{}
	switch {
	case d >= 50:
		o.Status, o.Detail = checks.Pass, "4K ok"
	case d >= 12:
		o.Status, o.Detail = checks.Warn, "1080p ok, 4K marginal"
	default:
		o.Status, o.Detail = checks.Warn, "below 1080p: expect buffering"
	}
	if loaded-idle > 100 {
		o.Status = checks.Warn
		o.Detail += fmt.Sprintf("; latency rises %.0fms under load (bufferbloat)", loaded-idle)
	}
	return checks.Result{ID: "speed", Category: "performance", Scope: checks.ScopeBoth, Status: o.Status,
		Value:    fmt.Sprintf("%.0f down / %.0f up Mbps, %.0fms idle, +%.0fms loaded", d, u, idle, loaded-idle),
		Expected: ">= 50 Mbps down for 4K, >= 12 for 1080p", Detail: o.Detail, DurationMS: 11000,
		Metrics: map[string]float64{"down_mbps": d, "up_mbps": u, "idle_ms": idle, "loaded_ms": loaded}}
}

func res(id, cat string, scope checks.Scope, s checks.Status, value, detail string, ms int64) checks.Result {
	return checks.Result{ID: id, Category: cat, Scope: scope, Status: s, Value: value, Detail: detail, DurationMS: ms}
}

// demoBoot is when the made-up router booted: before any history.
var demoBoot = time.Now().Add(-3 * 24 * time.Hour)

func demoReport(at time.Time, st demoState) checks.Report {
	up := st.uplink
	r := checks.Report{Tool: "transmog", Version: "demo", StartedAt: at, Scope: checks.ScopeRouter,
		ExpectedEgress: "home", ExpectedSource: demoSource, Uplink: &up, Results: demoResults(st),
		UptimeS: int64(at.Sub(demoBoot).Seconds()), KillSwitch: "off"}
	switch {
	case st.bare:
		r.ExpectedEgress, r.ExpectedSource = "none", demoBareSource
	case st.direct:
		r.ExpectedEgress, r.ExpectedSource = "direct", demoDirectSource
	}
	r.Summary = checks.Summary(r.Results)
	var ms int64
	for _, x := range r.Results {
		ms = max(ms, x.DurationMS)
	}
	r.DurationMS = ms + 150
	return r
}

// demoHistory is a few older speed tests (they outlive run pruning), then
// the last day of runs every 15 minutes, as the scenario has them.
func demoHistory(now time.Time, scenario string) []checks.Report {
	rng := rand.New(rand.NewPCG(7, 11)) // the same history every time
	bare := scenario == scenarioUnconfigured
	var out []checks.Report
	home := demoState{uplink: demoHomeCable, flows: 22, pingMS: 3, bare: bare}
	for i, sp := range [][]float64{{342, 96, 9, 21}, {355, 97, 9, 19}, {318, 94, 10, 24}} {
		st := home
		st.speed = sp
		out = append(out, demoReport(now.Add(-time.Duration(96-i*20)*time.Hour), st))
	}

	start := demoStart(now)
	for i := 0; i < 96; i++ {
		at := start.Add(time.Duration(i)*15*time.Minute + time.Duration(rng.IntN(20))*time.Second)
		if !at.Before(now.Add(-2 * time.Minute)) {
			break
		}
		st := demoState{uplink: demoHotelWiFi, flows: 20 + rng.IntN(30), pingMS: 28 + rng.IntN(14), bare: bare}
		switch {
		case i >= 58 && i < 63: // router off, in transit
			continue
		case i >= 63:
			st.uplink = demoCafeWiFi
			st.pingMS = 22 + rng.IntN(10)
		}
		st.tunnelDown = i == 31
		st.portal = i == 63
		st.dnsHiccup = i == 49 || i == 80
		st.hassDown = i >= 92 // Home Assistant went down in the last hour
		st.direct = scenario == scenarioDirect && i >= demoDirectFrom
		switch i {
		case 4:
			st.speed = []float64{18, 6, 41, 262}
		case 40:
			st.speed = []float64{22, 8, 38, 190}
		case 66:
			st.speed = []float64{47, 37, 27, 70}
		case 88:
			st.speed = []float64{43, 36, 26, 64}
		}
		out = append(out, demoReport(at, st))
		if st.portal { // the recheck 30 s after logging in
			st.portal = false
			out = append(out, demoReport(at.Add(90*time.Second), st))
		}
	}
	return out
}

// demoStart places the first run so the last one lands three minutes ago.
func demoStart(now time.Time) time.Time {
	return now.Add(-95*15*time.Minute - 3*time.Minute).Truncate(time.Minute)
}

// writeDemoJournal backdates the changes the history implies.
func writeDemoJournal(path string, now time.Time, scenario string) error {
	start := demoStart(now)
	at := func(run int, sec int) time.Time {
		return start.Add(time.Duration(run)*15*time.Minute + time.Duration(sec)*time.Second)
	}
	entries := []serve.Entry{
		{At: at(0, -40), Kind: "service", Text: "router started: tunnel up via " + demoExit + ", uplink Wi-Fi Hotel Guest via 10.20.0.1"},
		{At: at(31, -20), Kind: "tunnel", Text: "tunnel down: tailscale starting"},
		{At: at(31, 10), Kind: "verdict", Text: "Leak: traffic is leaving outside the tunnel. (egress-ipv4, egress-udp, lan-leak)"},
		{At: at(31, 70), Kind: "tunnel", Text: "tunnel up via " + demoExit},
		{At: at(32, 5), Kind: "verdict", Text: "Protected."},
		{At: at(63, -50), Kind: "service", Text: "router started: tunnel down: tailscale starting, uplink none"},
		{At: at(63, -20), Kind: "uplink", Text: "uplink Wi-Fi CoffeeShop via 10.20.0.1 (was none)"},
		{At: at(63, 5), Kind: "verdict", Text: "Not protected yet: captive portal. (captive-portal)"},
		{At: at(63, 95), Kind: "verdict", Text: "Protected."},
	}
	switch scenario {
	case scenarioDirect:
		entries = append(entries,
			serve.Entry{At: at(demoDirectFrom, -60), Kind: "switch", Text: "exit node cleared: direct (switch toward the dot)"},
			serve.Entry{At: at(demoDirectFrom, 5), Kind: "verdict", Text: "Not protected: direct mode."})
	case scenarioUnconfigured:
		// No tunnel: nothing to drop or switch, so only the router and its uplink.
		entries = []serve.Entry{
			{At: at(0, -40), Kind: "service", Text: "router started: no tunnel, uplink Wi-Fi Hotel Guest via 10.20.0.1"},
			{At: at(63, -50), Kind: "service", Text: "router started: no tunnel, uplink none"},
			{At: at(63, -20), Kind: "uplink", Text: "uplink Wi-Fi CoffeeShop via 10.20.0.1 (was none)"},
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].At.Before(entries[j].At) })
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}

// demoLiveRun plays a run in about three seconds, each check finishing in
// proportion to how long it takes on a real router, and a speed test in
// about eight.
func demoLiveRun(ctx context.Context, speed, direct, bare bool, h serve.Hooks) checks.Report {
	now := time.Now().UTC()
	st := demoState{uplink: demoCafeWiFi, flows: 24 + rand.IntN(20), pingMS: 22 + rand.IntN(10), direct: direct, hassDown: true, bare: bare}
	if speed {
		st.speed = []float64{44 + rand.Float64()*4, 36 + rand.Float64()*2, 26, 62 + rand.Float64()*12}
	}
	report := demoReport(now, st)
	var ids []string
	for _, r := range report.Results {
		ids = append(ids, r.ID)
	}
	if h.Started != nil {
		h.Started(ids)
	}
	order := append([]checks.Result(nil), report.Results...)
	sort.SliceStable(order, func(i, j int) bool { return order[i].DurationMS < order[j].DurationMS })
	start := time.Now()
	for _, r := range order {
		if r.ID == "speed" {
			continue
		}
		due := start.Add(time.Duration(float64(r.DurationMS)*0.85)*time.Millisecond + time.Duration(rand.IntN(120))*time.Millisecond)
		if !sleepUntil(ctx, due) {
			break
		}
		if h.CheckDone != nil {
			h.CheckDone(r)
		}
	}
	if speed {
		d, u := st.speed[0], st.speed[1]
		steps := []string{"measuring latency"}
		for i := 1; i <= 8; i++ {
			steps = append(steps, fmt.Sprintf("download %.1fs · %.0f Mbps", float64(i)*0.6, d*(0.6+0.4*float64(i)/8)))
		}
		for i := 1; i <= 6; i++ {
			steps = append(steps, fmt.Sprintf("upload %.1fs · %.0f Mbps", float64(i)*0.8, u*(0.7+0.3*float64(i)/6)))
		}
		for _, s := range steps {
			if h.Speed != nil {
				h.Speed("speed · " + s)
			}
			if !sleepUntil(ctx, time.Now().Add(450*time.Millisecond)) {
				break
			}
		}
		for _, r := range report.Results {
			if r.ID == "speed" && h.CheckDone != nil {
				h.CheckDone(r)
			}
		}
	}
	report.DurationMS = time.Since(start).Milliseconds()
	return report
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	timer := time.NewTimer(time.Until(t))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// demoSwitch flips the simulated side switch on each kick, as a real flip
// plays out: the switch moves, GL applies the setting a few seconds later,
// then a run checks the new state.
func demoSwitch(ctx context.Context, kick <-chan struct{}, direct *atomic.Bool, intent *serve.IntentBox, j *serve.Journal, runner *serve.Runner) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-kick:
		}
		from, to, text := "home", "direct", "exit node cleared: direct (switch toward the dot)"
		if direct.Load() {
			from, to, text = "direct", "home", "exit node set to "+demoExit+": home (switch away from the dot)"
		}
		intent.Set(serve.Intent{Profile: from, Switch: to, Moving: to})
		if !sleepUntil(ctx, time.Now().Add(3*time.Second)) {
			return
		}
		direct.Store(to == "direct")
		intent.Set(serve.Intent{Profile: to, Switch: to})
		j.Add("switch", text)
		if !sleepUntil(ctx, time.Now().Add(4*time.Second)) {
			return
		}
		_ = runner.Trigger("exit node change", false)
	}
}
