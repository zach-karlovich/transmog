// Command transmog checks the privacy and security of a travel router setup:
// the router's own settings, where traffic exits, and, when a tunnel home is
// configured, that it holds.
//
//	transmog run [flags]    run checks once, print a table, write JSON
//	transmog serve [flags]  run on a schedule and serve a status page
//	transmog killswitch     match the LAN kill switch to GL's exit node (router)
//	transmog setup          create or update the router's config (router)
//	transmog failtest       stop Tailscale briefly and watch for leaks (router)
//	transmog version        print the version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/ui"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK    = 0 // no check failed
	exitFail  = 1 // at least one check failed
	exitUsage = 2 // bad flags or config
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	// An empty router_lan_ip is detected for where this runs; run and serve
	// set it again if --scope overrides the detection.
	setRouterDetector(platformScope())
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "run":
		return run(args[1:], stdout, stderr)
	case "serve":
		return serveMain(args[1:], stderr)
	case "killswitch":
		return killSwitchMain(args[1:], stdout, stderr)
	case "setup":
		return setupMain(args[1:], os.Stdin, stdout, stderr)
	case "failtest":
		return failtestMain(args[1:], os.Stdin, stdout, stderr)
	case "demo":
		return demoMain(args[1:], stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version)
		return exitOK
	default:
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: transmog run [--config file] [--expect home|direct|none|auto] [--scope client|router] [--speed] [-v] [--json] [--out dir]")
	fmt.Fprintln(w, "       transmog serve [--config file] [--expect home|direct|none|auto] [--scope client|router] [--listen addr:port]... [--interval 15m] [--keep 96] [--out dir] [--journal file]")
	fmt.Fprintln(w, "       transmog killswitch   (router: match the LAN kill switch to GL's exit node)")
	fmt.Fprintln(w, "       transmog setup [--yes]   (router: create or update the config)")
	fmt.Fprintln(w, "       transmog failtest [--seconds 20] [--yes]   (router: stop Tailscale, watch for leaks)")
	fmt.Fprintln(w, "       transmog demo [--listen 127.0.0.1:8088] [--scenario home|direct|unconfigured]   (the status page with made-up data)")
	fmt.Fprintln(w, "       transmog version")
}

// options are the parsed flags of `transmog run`.
type options struct {
	configPath string
	expect     string
	scope      string
	speed      bool
	verbose    bool
	json       bool
	outDir     string
}

// Config locations: the repo checkout on a laptop, the installed file on
// the router.
const (
	localConfig     = "config.local.json"
	installedConfig = "/etc/transmog/config.json"
)

// defaultConfigPath is config.local.json in the current directory when there
// is one, else the installed router config when that exists. Without the
// fallback, `transmog run` over ssh on the router (as the help panel
// suggests) found no config in /root and silently ran on defaults, so the
// egress checks warned that home_ip was unset.
func defaultConfigPath() string {
	return pickConfigPath(fileExists)
}

func pickConfigPath(exists func(string) bool) string {
	if !exists(localConfig) && exists(installedConfig) {
		return installedConfig
	}
	return localConfig
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func run(args []string, stdout, stderr io.Writer) int {
	var opt options
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opt.configPath, "config", defaultConfigPath(), "path to the config file")
	fs.StringVar(&opt.expect, "expect", "", "expected egress, overrides config: home, direct, none or auto")
	fs.StringVar(&opt.scope, "scope", "", "override scope detection: client or router")
	fs.BoolVar(&opt.speed, "speed", false, "also run the throughput test (~15s, uses ~50-150 MB of data)")
	fs.BoolVar(&opt.verbose, "v", false, "show every detail line, including for passing checks")
	fs.BoolVar(&opt.json, "json", false, "print the JSON report instead of the table (saved to a file only with --out)")
	fs.StringVar(&opt.outDir, "out", "", "directory for the JSON report (default: runs/, or /tmp/transmog on the router)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	explicitConfig := false
	fs.Visit(func(f *flag.Flag) { explicitConfig = explicitConfig || f.Name == "config" })

	scope, err := detectScope(opt.scope)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	setRouterDetector(scope)

	cfg, configErrs, ok := loadConfig(opt.configPath, explicitConfig, func(s string) { fmt.Fprintln(stderr, s) })
	if !ok {
		return exitUsage
	}
	expect, err := agent.ExpectedProfile(cfg, opt.expect)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}

	a := agent.New(scope, version)
	a.SetConfigErrors(configErrs)
	hooks := agent.Hooks{}
	var spinner *ui.Spinner
	if !opt.json {
		spinner = ui.NewSpinner(stderr, ui.Detect(stderr))
		progress := &progress{spinner: spinner}
		hooks = agent.Hooks{Started: progress.start, CheckDone: progress.done, Speed: spinner.Set}
	}
	report := a.Run(context.Background(), cfg, expect, opt.speed, hooks)
	if spinner != nil {
		spinner.Stop()
	}

	if opt.json {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "write JSON:", err)
		}
	} else if err := ui.Render(stdout, ui.Detect(stdout), report, ui.Options{Verbose: opt.verbose}); err != nil {
		fmt.Fprintln(stderr, "write report:", err)
	}
	if !opt.json || opt.outDir != "" {
		path := filepath.Join(outDir(opt.outDir, scope), "run-"+report.StartedAt.Format("20060102T150405Z")+".json")
		if err := checks.WriteJSON(path, report); err != nil {
			fmt.Fprintln(stderr, "write JSON:", err)
		} else if !opt.json {
			fmt.Fprintf(stdout, "  report %s\n", path)
		}
	}

	if report.Summary[checks.Fail] > 0 {
		return exitFail
	}
	return exitOK
}

// loadConfig reads the config. A missing file means defaults. A file that
// does not load is fatal only when it was named with --config; otherwise
// the defaults are used and the problems are returned for the report, so a
// broken default file never stops a run. say prints a line for the user.
func loadConfig(path string, explicit bool, say func(string)) (cfg *config.Config, problems []string, ok bool) {
	cfg, found, warnings, err := config.Load(path)
	for _, w := range warnings {
		say("warning: " + w)
	}
	switch {
	case err != nil && explicit:
		say("config error:\n" + err.Error())
		return nil, nil, false
	case err != nil:
		say("warning: " + path + " does not load, so the defaults are used:\n" + err.Error())
		return config.Default(), config.Errors(err), true
	case !found:
		say("note: " + path + " not found; using defaults, site-specific checks will skip")
	}
	return cfg, nil, true
}

// setRouterDetector installs the router address detection for scope.
func setRouterDetector(scope checks.Scope) {
	config.SetRouterDetector(agent.RouterDetector(scope))
}

// platformScope is where this runs, without a --scope override.
func platformScope() checks.Scope {
	if platform.IsRouter() {
		return checks.ScopeRouter
	}
	return checks.ScopeClient
}

func detectScope(override string) (checks.Scope, error) {
	switch override {
	case "":
		return platformScope(), nil
	case string(checks.ScopeClient), string(checks.ScopeRouter):
		return checks.Scope(override), nil
	}
	return "", errors.New("--scope: want client or router")
}

func outDir(flagValue string, scope checks.Scope) string {
	switch {
	case flagValue != "":
		return flagValue
	case scope == checks.ScopeRouter:
		return "/tmp/transmog" // RAM on OpenWrt; flash is precious
	}
	return "runs"
}

// defaultKeep is how many runs serve keeps when --keep is not given: a day
// at 15 minutes on the router, where history lives in RAM; every run on a
// laptop, where runs/ is the user's own record and nothing is deleted.
func defaultKeep(scope checks.Scope) int {
	if scope == checks.ScopeRouter {
		return 96
	}
	return 0
}

// progress turns check completions into a spinner message such as
// "running checks · 8/11 done · waiting on acl-blocked, speed".
type progress struct {
	spinner *ui.Spinner
	total   int
	pending []string // in report order
}

// start is the pipeline's started hook: it learns the check list and shows
// the spinner.
func (p *progress) start(ids []string) {
	p.total = len(ids)
	p.pending = append([]string(nil), ids...)
	p.spinner.Start(p.message())
}

// done is the RunAll callback; RunAll calls it from a single goroutine.
func (p *progress) done(r checks.Result) {
	for i, id := range p.pending {
		if id == r.ID {
			p.pending = append(p.pending[:i], p.pending[i+1:]...)
			break
		}
	}
	p.spinner.Set(p.message())
}

func (p *progress) message() string {
	msg := fmt.Sprintf("running checks · %d/%d done", p.total-len(p.pending), p.total)
	if len(p.pending) > 0 && len(p.pending) <= 3 {
		msg += " · waiting on " + strings.Join(p.pending, ", ")
	}
	return msg
}
