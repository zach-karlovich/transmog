package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/paths"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
	"github.com/zach-karlovich/transmog/internal/web"
)

// servePort is where the page lives, on every bound address.
const servePort = 8088

// portalRecheck is how soon serve runs again while a portal blocks, or
// while nothing answers through the uplink.
const portalRecheck = 30 * time.Second

// recheck is the service's one pending run after a blocked one. Every
// blocked run moves the same timer, so there is one recheck however many
// runs ended blocked; a timer per run made each scheduled run, kick and
// button press start a chain of its own that never ended while the uplink
// stayed blocked. Runs never overlap, so it needs no lock.
type recheck struct {
	after time.Duration
	run   func()
	timer *time.Timer
}

// set arms the recheck after a blocked run and drops it after any other.
func (c *recheck) set(blocked bool) {
	switch {
	case !blocked && c.timer != nil:
		c.timer.Stop()
	case blocked && c.timer == nil:
		c.timer = time.AfterFunc(c.after, c.run)
	case blocked:
		c.timer.Reset(c.after)
	}
}

// listenFlags collects repeated --listen values.
type listenFlags []netip.AddrPort

func (l *listenFlags) String() string { return fmt.Sprint(*l) }

func (l *listenFlags) Set(s string) error {
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return fmt.Errorf("want ip:port, got %q", s)
	}
	*l = append(*l, ap)
	return nil
}

// serveFlags are the parsed flags of `transmog serve`.
type serveFlags struct {
	configPath, expect, scope, out, journal string
	interval                                time.Duration
	keep                                    int
	listen                                  listenFlags
}

// parseServeFlags parses and checks the flags. When ok is false serve
// returns code: 0 after --help, 2 after a flag that is wrong.
func parseServeFlags(args []string, stdout, stderr io.Writer) (o serveFlags, code int, ok bool) {
	fs := newFlags("serve")
	fs.DurationVar(&o.interval, "interval", 15*time.Minute, "`time` Time between scheduled runs, at least 1m (default 15m)")
	fs.Var(&o.listen, "listen", "`addr` Where to serve the page, as address:port. Repeatable (default: the router's LAN and tailnet addresses on the router, 127.0.0.1 elsewhere)")
	fs.IntVar(&o.keep, "keep", -1, "`n` How many runs to keep; 0 keeps every run (default 96 on the router, 0 elsewhere)")
	fs.StringVar(&o.out, "out", "", "`dir` Where runs are kept (default: runs, or /tmp/transmog on the router)")
	fs.StringVar(&o.journal, "journal", "", "`file` The change journal (default: /etc/transmog/journal.log on the router, memory elsewhere)")
	configFlag(fs)
	fs.StringVar(&o.expect, "expect", "", "`mode` What should be true: home, direct, none or auto")
	fs.StringVar(&o.scope, "scope", "", "`mode` Judge as client or router (default: worked out)")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return o, code, false
	}
	o.configPath, _ = configFile(fs)
	for _, ap := range o.listen {
		if err := serve.ValidListenAddr(ap); err != nil {
			fmt.Fprintln(stderr, "--listen:", err)
			return o, exitUsage, false
		}
	}
	if o.interval < time.Minute {
		fmt.Fprintln(stderr, "--interval: at least 1m")
		return o, exitUsage, false
	}
	if fs.given("keep") && o.keep < 0 {
		fmt.Fprintln(stderr, "--keep: 0 (keep every run) or more")
		return o, exitUsage, false
	}
	if _, err := config.ParseProfile(o.expect); err != nil {
		fmt.Fprintln(stderr, "--expect:", err)
		return o, exitUsage, false
	}
	return o, exitOK, true
}

// serveConfig loads the config for serve, which never exits over it: a
// config that does not load is logged, the defaults run instead, and the
// report carries the problems so the page can point to Settings.
func serveConfig(path string, logger *log.Logger) (cfg *config.Config, problems []string, found bool) {
	cfg, found, warnings, err := config.Load(path)
	for _, w := range warnings {
		logger.Println("warning:", w)
	}
	if err != nil {
		logger.Printf("config error, running with defaults until it is fixed:\n%s", shownIn(err.Error(), path))
		return config.Default(), shownProblems(err, path), found
	}
	return cfg, nil, found
}

func serveMain(args []string, stdout, stderr io.Writer) int {
	o, code, ok := parseServeFlags(args, stdout, stderr)
	if !ok {
		return code
	}
	configPath, expectFlag, outFlag, journalFlag := o.configPath, o.expect, o.out, o.journal
	interval, keep, listen := o.interval, o.keep, o.listen
	override, err := parseScope(o.scope)
	if err != nil {
		return mistake(stderr, "serve", err.Error())
	}
	setRouterDetector(startScope(override))

	logger := log.New(stderr, "", log.LstdFlags)
	log.SetOutput(stderr)
	cfg, configErrs, found := serveConfig(configPath, logger)
	scope, _ := scopeFor(override, cfg)
	if scope == checks.ScopeComputer && len(configErrs) > 0 {
		// Settings that do not load cannot say whether there is a router,
		// and they never stop serve: it runs as it always did, and the
		// page shows the problems.
		scope = checks.ScopeClient
	}
	if scope == checks.ScopeComputer {
		fmt.Fprint(stderr, "transmog serve: on a computer of its own, the status page arrives in v0.5.0. Until then, \"transmog run\" checks when you ask.\n"+
			"Behind a travel router? Name it in the settings (router_lan_ip) or pass --scope client, and serve checks that network.\n")
		return exitUsage
	}
	if !found {
		logger.Printf("note: %s not found; using defaults, site-specific checks will skip", shown(configPath))
	}
	if keep < 0 {
		keep = defaultKeep(scope)
	}
	ag := agent.New(scope, version)
	ag.SetConfigErrors(configErrs)

	store, err := serve.OpenStore(outDir(outFlag, scope), keep)
	if err != nil {
		fmt.Fprintln(stderr, "reports:", err)
		return exitUsage
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	hub := serve.NewHub()
	if journalFlag == "" && scope == checks.ScopeRouter {
		journalFlag = paths.RouterJournal
	}
	journal := serve.OpenJournal(journalFlag, hub)
	var intent *serve.IntentBox // nil off the router: the page goes by each report
	if scope == checks.ScopeRouter {
		intent = serve.NewIntentBox(hub)
	}

	suggestions := &serve.Suggestions{} // from each run, before masking

	// The running config: Settings can replace it between runs.
	var live atomic.Pointer[config.Config]
	live.Store(cfg)
	lastVerdict := ""
	if latest, ok := store.Latest(); ok {
		lastVerdict = latest.Verdict().Title
	}
	var runner *serve.Runner // referenced by the run function for portal rechecks
	again := recheck{after: portalRecheck, run: func() { _ = runner.Trigger("portal recheck", false) }}
	runner = serve.NewRunner(ctx, func(ctx context.Context, speed bool, h serve.Hooks) checks.Report {
		cfg := live.Load()
		report := runOnce(ctx, ag, cfg, expectFlag, speed, h, suggestions)
		// Runs never overlap, so lastVerdict needs no lock.
		if v := report.Verdict(); v.Title != lastVerdict {
			text := v.Title
			if len(v.IDs) > 0 {
				text += " (" + strings.Join(v.IDs, ", ") + ")"
			}
			journal.Add("verdict", text)
			lastVerdict = v.Title
		}
		// Behind a portal, look again soon: the run resumes as soon as the
		// login goes through, not at the next 15-minute mark.
		blocked := false
		for _, r := range report.Results {
			if _, b := checks.PortalBlocks(r); b {
				blocked = true
				break
			}
		}
		again.set(blocked)
		return report
	}, store, hub)

	handler, err := serve.NewHandler(web.FS, runner, store, hub, serve.Site{
		Version: version, Scope: scope, Interval: interval, Journal: journal, Model: platform.RouterModel(),
		Speed: serve.SpeedMarks{
			Min1080pMbps: cfg.Speed.Min1080pMbps, Min4KMbps: cfg.Speed.Min4KMbps,
			StutterMS: float64(checks.BufferbloatLimit.Milliseconds()),
		},
		Config: serve.ConfigSource{
			Current: live.Load,
			Path:    configPath,
			Apply: func(next *config.Config) []string {
				prev := live.Swap(next)
				ag.SetConfigErrors(nil) // a saved config always loads
				time.AfterFunc(time.Second, func() { runner.TriggerAfter("settings saved") })
				return applyNotes(prev, next)
			},
			Test: ag.TestServices,
		},
		Auth:         adminAuth(scope, journal),
		Intent:       intent,
		Suggestions:  suggestions,
		ConfigErrors: ag.ConfigErrors,
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	hosts := serve.NewHostSet()
	if scope == checks.ScopeRouter {
		// http://transmog/ (the router's DNS and web server, set up by
		// install.sh) and http://transmog:8088/.
		for _, name := range serve.LocalNames {
			hosts.Add(name)
			hosts.Add(fmt.Sprintf("%s:%d", name, servePort))
		}
	}
	srv := &http.Server{
		Handler:           serve.Guard(hosts, handler),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // the event stream lifts it for itself
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    16 << 10,
		// Scanners on the tailnet port would fill the log with TLS
		// handshake errors; those reach it at most once every 10 minutes.
		ErrorLog: log.New(serve.QuietHandshakes(stderr), "", log.LstdFlags),
	}
	// Never the WAN: see serve.NewListeners and internal/serve/bind.go.
	listeners := serve.NewListeners(srv, hosts, servePort, scope == checks.ScopeRouter, cfg.RouterAddr, listen)
	if scope == checks.ScopeRouter {
		// HTTPS on the tailnet address with tailscaled's certificate, when
		// the tailnet issues one; plain HTTP otherwise and on the LAN.
		listeners.TLS = &serve.TailnetTLS{Fetch: serve.TailnetCertFetcher(platform.TailscaleSocket)}
	}

	kept := fmt.Sprintf("keeping %d runs", keep)
	if keep == 0 {
		kept = "keeping all runs"
	}
	logger.Printf("transmog %s serving (%s scope, every %s, %s)", version, scope, interval, kept)
	if scope == checks.ScopeRouter {
		// At boot and on WAN up, Tailscale is still coming up: runs wait
		// for the links to settle (bounded), so they do not report the
		// restart as a failure.
		go func() {
			waitSettled(ctx)
			runner.Loop(ctx, interval, settledKicks(ctx, kickSignal(ctx)))
		}()
		startWatchers(ctx, ag, live.Load, expectFlag, intent, journal, logger, runner)
	} else {
		go runner.Loop(ctx, interval, kickSignal(ctx))
	}
	listeners.Run(ctx)
	runner.Wait()
	return exitOK
}

// applyNotes tells the page what a saved config cannot change until the
// service restarts.
func applyNotes(prev, next *config.Config) []string {
	var notes []string
	if prev.RouterLANIP != next.RouterLANIP {
		notes = append(notes, "router_lan_ip takes effect after a restart (/etc/init.d/transmog restart)")
	}
	if prev.KillSwitch != next.KillSwitch {
		state := "off: the router reports a dropped tunnel but keeps the internet up"
		if next.KillSwitch {
			state = "on: all internet stops whenever the tunnel drops"
		}
		notes = append(notes, "kill switch "+state)
	}
	return notes
}

// runOnce is one scheduled or requested run: the profile from the running
// config, live results masked when page.mask_ips is on, and the report
// masked the same way once the suggestions were taken from it.
func runOnce(ctx context.Context, ag *agent.Agent, cfg *config.Config, expectFlag string, speed bool, h serve.Hooks, suggestions *serve.Suggestions) checks.Report {
	expect, err := agent.ExpectedProfile(cfg, expectFlag)
	if err != nil { // the flag was checked at start; only config is left
		expect = checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
	}
	done := h.CheckDone
	if cfg.Page.MaskIPs && done != nil {
		done = func(r checks.Result) { checks.MaskResult(&r); h.CheckDone(r) }
	}
	report := ag.Run(ctx, cfg, expect, speed, agent.Hooks{Started: h.Started, CheckDone: done, Speed: h.Speed})
	suggestions.Set(checks.Suggestions(report))
	if cfg.Page.MaskIPs {
		checks.MaskReport(&report)
	}
	return report
}

// startWatchers starts the router's background watchers: the exit node
// intent and switch, the leak watcher, the kill switch and the links.
func startWatchers(ctx context.Context, ag *agent.Agent, cfg func() *config.Config, expectFlag string, intent *serve.IntentBox, journal *serve.Journal, logger *log.Logger, runner *serve.Runner) {
	expect := func() (checks.ExpectedProfile, bool) {
		c := cfg()
		base, err := agent.ExpectedProfile(c, expectFlag)
		if err != nil { // as runOnce: the flag was checked at start
			base = checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
		}
		return base, agent.TunnelConfigured(c)
	}
	go watchIntent(ctx, intent, expect, ag.NotePathChange, func() { ag.RecordCarriedFlows(cfg) })
	// Flows masqueraded to the WAN before this service started (none at
	// boot; after a restart, ones the previous instance already judged)
	// are carried over, so a deploy right after a switch flip or an
	// outage does not report them again.
	ag.RecordOutageFlows(cfg)
	go watchLeaks(ctx, ag, ag.WatchLeaks(), cfg, intent, journal, logger)
	go watchKillSwitch(ctx, logger, func() bool { return cfg().KillSwitch }, func() {
		journal.Add("switch", describeIntent())
		// Let Tailscale settle before checking the new state.
		time.AfterFunc(15*time.Second, func() { runner.TriggerAfter("exit node change") })
	})
	go watchLinks(ctx, journal, func() bool { return cfg().Page.MaskIPs }, func(up bool) {
		if up {
			ag.RecordOutageFlows(cfg)
			ag.NotePathChange("the tunnel came back")
		} else {
			ag.NotePathChange("the tunnel went down")
		}
		time.AfterFunc(5*time.Second, func() { runner.TriggerAfter("tunnel change") })
	})
}

// adminAuth enables Settings sign-in on the router, against root's
// password (the GL admin password). Elsewhere the page is view-only.
func adminAuth(scope checks.Scope, journal *serve.Journal) *serve.Auth {
	if scope != checks.ScopeRouter {
		return nil
	}
	return &serve.Auth{
		ShadowPath: "/etc/shadow",
		User:       "root",
		OnEvent:    func(text string) { journal.Add("settings", text) },
	}
}
