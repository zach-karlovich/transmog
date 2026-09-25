// Command transmog validates the privacy and security posture of the travel
// router setup. See CLAUDE.md for the full picture.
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
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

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

// Run deadlines. Normal checks share one short deadline so a hung network
// call can never stall the tool; the opt-in speed test gets its own.
const (
	runDeadline   = 10 * time.Second
	speedDeadline = 25 * time.Second
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(args []string, stdout, stderr io.Writer) int {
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
	fmt.Fprintln(w, "usage: transmog run [--config file] [--expect home|direct] [--scope client|router] [--speed] [-v] [--out dir]")
	fmt.Fprintln(w, "       transmog serve [--config file] [--listen addr:port]... [--interval 15m] [--keep 96] [--out dir]")
	fmt.Fprintln(w, "       transmog killswitch   (router: match the LAN kill switch to GL's exit node)")
	fmt.Fprintln(w, "       transmog setup [--yes]   (router: create or update the config)")
	fmt.Fprintln(w, "       transmog failtest [--seconds 20] [--yes]   (router: stop Tailscale, watch for leaks)")
	fmt.Fprintln(w, "       transmog demo [--listen 127.0.0.1:8088]   (the status page with made-up data)")
	fmt.Fprintln(w, "       transmog version")
}

// options are the parsed flags of `transmog run`.
type options struct {
	configPath string
	expect     string
	scope      string
	speed      bool
	verbose    bool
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
	fs.StringVar(&opt.expect, "expect", "", "expected egress, overrides config: home or direct")
	fs.StringVar(&opt.scope, "scope", "", "override scope detection: client or router")
	fs.BoolVar(&opt.speed, "speed", false, "also run the throughput test (~15s, uses ~50-150 MB of data)")
	fs.BoolVar(&opt.verbose, "v", false, "show every detail line, including for passing checks")
	fs.StringVar(&opt.outDir, "out", "", "directory for the JSON report (default: runs/, or /tmp/transmog on the router)")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}

	cfg, found, warnings, err := config.Load(opt.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "config error:\n%v\n", err)
		return exitUsage
	}
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	if !found {
		fmt.Fprintf(stderr, "note: %s not found; using defaults, site-specific checks will skip\n", opt.configPath)
	}

	expect, err := expectedProfile(cfg, opt.expect)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	scope, err := detectScope(opt.scope)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}

	term := ui.Detect(stdout)
	spinner := ui.NewSpinner(stderr, ui.Detect(stderr))
	progress := &progress{spinner: spinner}
	report := pipeline{cfg: cfg, scope: scope}.run(context.Background(), expect, opt.speed, runHooks{
		started:   progress.start,
		checkDone: progress.done,
		speed:     spinner.Set,
	})
	spinner.Stop()

	if err := ui.Render(stdout, term, report, ui.Options{Verbose: opt.verbose}); err != nil {
		fmt.Fprintln(stderr, "write report:", err)
	}
	path := filepath.Join(outDir(opt.outDir, scope), "run-"+report.StartedAt.Format("20060102T150405Z")+".json")
	if err := checks.WriteJSON(path, report); err != nil {
		fmt.Fprintln(stderr, "write JSON:", err)
	} else {
		fmt.Fprintf(stdout, "  report %s\n", path)
	}

	if report.Summary[checks.Fail] > 0 {
		return exitFail
	}
	return exitOK
}

// expectedProfile resolves the egress expectation: the --expect flag wins
// over config, and the source is recorded either way.
func expectedProfile(cfg *config.Config, flagValue string) (checks.ExpectedProfile, error) {
	if flagValue != "" {
		p, err := config.ParseProfile(flagValue)
		if err != nil {
			return checks.ExpectedProfile{}, fmt.Errorf("--expect: %w", err)
		}
		return checks.ExpectedProfile{Profile: p, Source: "flag"}, nil
	}
	if cfg.Profile != config.ProfileUnset {
		return checks.ExpectedProfile{Profile: cfg.Profile, Source: "config"}, nil
	}
	return checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "unset"}, nil
}

func detectScope(override string) (checks.Scope, error) {
	switch override {
	case "":
		if platform.IsRouter() {
			return checks.ScopeRouter, nil
		}
		return checks.ScopeClient, nil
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
