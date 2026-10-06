package main

import (
	"context"
	"flag"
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
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
	"github.com/zach-karlovich/transmog/internal/web"
)

// servePort is where the page lives, on every bound address.
const servePort = 8088

// portalRecheck is how soon serve runs again while a portal blocks.
const portalRecheck = 30 * time.Second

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

func parseServeFlags(args []string, stderr io.Writer) (serveFlags, bool) {
	var o serveFlags
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.configPath, "config", defaultConfigPath(), "path to the config file")
	fs.StringVar(&o.expect, "expect", "", "expected egress, overrides config and tailscale: home, direct, none or auto")
	fs.StringVar(&o.scope, "scope", "", "override scope detection: client or router")
	fs.StringVar(&o.out, "out", "", "directory for reports (default: runs/, or /tmp/transmog on the router)")
	fs.DurationVar(&o.interval, "interval", 15*time.Minute, "time between scheduled runs")
	fs.IntVar(&o.keep, "keep", 96, "number of runs to keep")
	fs.StringVar(&o.journal, "journal", "", "file for the change journal (default: /etc/transmog/journal.log on the router, memory elsewhere)")
	fs.Var(&o.listen, "listen", "address to serve on, repeatable (default: the router's LAN and tailnet IPs on the router, 127.0.0.1 elsewhere)")
	if err := fs.Parse(args); err != nil {
		return o, false
	}
	for _, ap := range o.listen {
		if err := serve.ValidListenAddr(ap); err != nil {
			fmt.Fprintln(stderr, "--listen:", err)
			return o, false
		}
	}
	if o.interval < time.Minute {
		fmt.Fprintln(stderr, "--interval: at least 1m")
		return o, false
	}
	if _, err := config.ParseProfile(o.expect); err != nil {
		fmt.Fprintln(stderr, "--expect:", err)
		return o, false
	}
	return o, true
}

// serveConfig loads the config for serve, which never exits over it: a
// config that does not load is logged, the defaults run instead, and the
// report carries the problems so the page can point to Settings.
func serveConfig(path string, logger *log.Logger) (*config.Config, []string) {
	cfg, found, warnings, err := config.Load(path)
	for _, w := range warnings {
		logger.Println("warning:", w)
	}
	switch {
	case err != nil:
		logger.Printf("config error, running with defaults until it is fixed:\n%v", err)
		return config.Default(), config.Errors(err)
	case !found:
		logger.Printf("note: %s not found; using defaults, site-specific checks will skip", path)
	}
	return cfg, nil
}

func serveMain(args []string, stderr io.Writer) int {
	o, ok := parseServeFlags(args, stderr)
	if !ok {
		return exitUsage
	}
	configPath, expectFlag, outFlag, journalFlag := o.configPath, o.expect, o.out, o.journal
	interval, keep, listen := o.interval, o.keep, o.listen
	scope, err := detectScope(o.scope)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	setRouterDetector(scope)

	logger := log.New(stderr, "", log.LstdFlags)
	log.SetOutput(stderr)
	cfg, configErrs := serveConfig(configPath, logger)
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
		journalFlag = "/etc/transmog/journal.log"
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
		for _, r := range report.Results {
			if _, blocked := checks.PortalBlocks(r); blocked {
				time.AfterFunc(portalRecheck, func() { _ = runner.Trigger("portal recheck", false) })
				break
			}
		}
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
				time.AfterFunc(time.Second, func() { _ = runner.Trigger("settings saved", false) })
				return applyNotes(prev, next)
			},
			Test: ag.TestServices,
		},
		Auth:        adminAuth(scope, journal),
		Intent:      intent,
		Suggestions: suggestions,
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
		ErrorLog:          logger,
	}
	listeners := &serve.Listeners{Server: srv, Hosts: hosts, Port: servePort}

	fixed := []netip.AddrPort(listen)
	if len(fixed) == 0 {
		if scope == checks.ScopeRouter {
			fixed = []netip.AddrPort{netip.AddrPortFrom(cfg.RouterAddr, servePort)}
			listeners.Discover = discoverTailnet
		} else {
			fixed = []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), servePort)}
		}
	}

	logger.Printf("transmog %s serving (%s scope, every %s, keeping %d runs)", version, scope, interval, keep)
	if scope == checks.ScopeRouter {
		// At boot and on WAN up, Tailscale is still coming up: runs wait
		// for the links to settle (bounded), so they do not report the
		// restart as a failure.
		go func() {
			waitSettled(ctx)
			runner.Loop(ctx, interval, settledKicks(ctx, kickSignal(ctx)))
		}()
		startWatchers(ctx, ag, live.Load, intent, journal, logger, runner)
	} else {
		go runner.Loop(ctx, interval, kickSignal(ctx))
	}
	listeners.Run(ctx, fixed)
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
func startWatchers(ctx context.Context, ag *agent.Agent, cfg func() *config.Config, intent *serve.IntentBox, journal *serve.Journal, logger *log.Logger, runner *serve.Runner) {
	go watchIntent(ctx, intent, ag.NotePathChange, func() { ag.RecordCarriedFlows(cfg) })
	// Flows masqueraded to the WAN before this service started (none at
	// boot; after a restart, ones the previous instance already judged)
	// are carried over, so a deploy right after a switch flip or an
	// outage does not report them again.
	ag.RecordOutageFlows(cfg)
	go watchLeaks(ctx, ag, ag.WatchLeaks(), cfg, intent, journal)
	go watchKillSwitch(ctx, logger, func() bool { return cfg().KillSwitch }, func() {
		journal.Add("switch", describeIntent())
		// Let Tailscale settle before checking the new state.
		time.AfterFunc(15*time.Second, func() { _ = runner.Trigger("exit node change", false) })
	})
	go watchLinks(ctx, journal, func() bool { return cfg().Page.MaskIPs }, func(up bool) {
		if up {
			ag.RecordOutageFlows(cfg)
			ag.NotePathChange("the tunnel came back")
		} else {
			ag.NotePathChange("the tunnel went down")
		}
		time.AfterFunc(5*time.Second, func() { _ = runner.Trigger("tunnel change", false) })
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

// discoverTailnet finds the router's own tailnet addresses and names, from
// tailscaled when it answers, else from interface addresses. It only ever
// returns tailnet addresses, so the server can never bind the WAN.
func discoverTailnet() ([]netip.Addr, []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var addrs []netip.Addr
	var names []string
	if st, err := platform.ReadTailscaleStatus(ctx, platform.TailscaleSocket); err == nil && st.Running() {
		addrs = st.Addrs
		if st.DNSName != "" {
			names = append(names, st.DNSName, strings.SplitN(st.DNSName, ".", 2)[0])
		}
	} else if locals, err := platform.LocalAddrs(); err == nil {
		for _, l := range locals {
			addrs = append(addrs, l.Addr)
		}
	}
	var out []netip.Addr
	for _, a := range addrs {
		if config.IsTailnet(a) && a.Is4() {
			out = append(out, a)
		}
	}
	return out, names
}
