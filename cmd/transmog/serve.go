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

func serveMain(args []string, stderr io.Writer) int {
	var (
		configPath, expectFlag, scopeFlag, outFlag, journalFlag string
		interval                                                time.Duration
		keep                                                    int
		listen                                                  listenFlags
	)
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&configPath, "config", defaultConfigPath(), "path to the config file")
	fs.StringVar(&expectFlag, "expect", "", "expected egress, overrides config and tailscale: home or direct")
	fs.StringVar(&scopeFlag, "scope", "", "override scope detection: client or router")
	fs.StringVar(&outFlag, "out", "", "directory for reports (default: runs/, or /tmp/transmog on the router)")
	fs.DurationVar(&interval, "interval", 15*time.Minute, "time between scheduled runs")
	fs.IntVar(&keep, "keep", 96, "number of runs to keep")
	fs.StringVar(&journalFlag, "journal", "", "file for the change journal (default: /etc/transmog/journal.log on the router, memory elsewhere)")
	fs.Var(&listen, "listen", "address to serve on, repeatable (default: the router's LAN and tailnet IPs on the router, 127.0.0.1 elsewhere)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	for _, ap := range listen {
		if err := serve.ValidListenAddr(ap); err != nil {
			fmt.Fprintln(stderr, "--listen:", err)
			return exitUsage
		}
	}
	if interval < time.Minute {
		fmt.Fprintln(stderr, "--interval: at least 1m")
		return exitUsage
	}

	cfg, found, warnings, err := config.Load(configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error:\n%v\n", err)
		return exitUsage
	}
	logger := log.New(stderr, "", log.LstdFlags)
	log.SetOutput(stderr)
	for _, w := range warnings {
		logger.Println("warning:", w)
	}
	if !found {
		logger.Printf("note: %s not found; using defaults, site-specific checks will skip", configPath)
	}
	expect, err := expectedProfile(cfg, expectFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	scope, err := detectScope(scopeFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}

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
		p := pipeline{cfg: cfg, scope: scope}
		expect := expect
		if e, err := expectedProfile(cfg, expectFlag); err == nil {
			expect = e
		}
		done := h.CheckDone
		if cfg.Page.MaskIPs && done != nil {
			done = func(r checks.Result) { checks.MaskResult(&r); h.CheckDone(r) }
		}
		report := p.run(ctx, expect, speed, runHooks{started: h.Started, checkDone: done, speed: h.Speed})
		suggestions.Set(checks.Suggestions(report))
		if cfg.Page.MaskIPs {
			for i := range report.Results {
				checks.MaskResult(&report.Results[i])
			}
			checks.MaskUplink(report.Uplink)
		}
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
				time.AfterFunc(time.Second, func() { _ = runner.Trigger("settings saved", false) })
				return applyNotes(prev, next)
			},
			Test: func(ctx context.Context, draft *config.Config) []checks.Result {
				return testServices(ctx, draft, scope)
			},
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
	} else {
		go runner.Loop(ctx, interval, kickSignal(ctx))
	}
	if scope == checks.ScopeRouter {
		go watchIntent(ctx, intent, func() { recordCarriedFlows(live.Load, scope) })
		// Flows masqueraded to the WAN before this service started (none at
		// boot; after a restart, ones the previous instance already judged)
		// are carried over, so a deploy right after a switch flip or an
		// outage does not report them again.
		recordOutageFlows(live.Load, scope)
		leakWatch = &checks.LeakWatch{}
		go watchLeaks(ctx, leakWatch, live.Load, intent, journal)
		go watchKillSwitch(ctx, logger, func() bool { return live.Load().KillSwitch }, func() {
			journal.Add("switch", describeIntent())
			// Let Tailscale settle before checking the new state.
			time.AfterFunc(15*time.Second, func() { _ = runner.Trigger("exit node change", false) })
		})
		go watchLinks(ctx, journal, func() bool { return live.Load().Page.MaskIPs }, func(up bool) {
			if up {
				recordOutageFlows(live.Load, scope)
				notePathChange("the tunnel came back")
			} else {
				notePathChange("the tunnel went down")
			}
			time.AfterFunc(5*time.Second, func() { _ = runner.Trigger("tunnel change", false) })
		})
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

// testServices runs a draft config's service probes (and the Plex identity
// they may depend on) once, as a run would, without saving anything.
func testServices(ctx context.Context, draft *config.Config, scope checks.Scope) []checks.Result {
	network := snapshotNetwork(draft, scope)
	var control netip.AddrPort
	if draft.NAS.Addr.IsValid() {
		control = netip.AddrPortFrom(draft.NAS.Addr, uint16(draft.NAS.PlexPort))
	}
	proof := &checks.NASProof{Client: checks.NewHTTPClient("tcp", plexTimeout), NAS: control, MachineID: draft.NAS.PlexMachineID}
	var list []checks.Check
	if control.IsValid() {
		list = append(list, checks.PlexIdentity{Net: network, Proof: proof})
	}
	list = append(list, serviceChecks(draft, network, proof)...)
	return checks.RunAll(ctx, scope, list, nil)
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
