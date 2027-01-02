// Command transmog checks the privacy and security of a travel router setup:
// the router's own settings, where traffic exits, and, when a tunnel home is
// configured, that it holds.
//
//	transmog run [flags]    run checks once, print a table, write JSON
//	transmog serve [flags]  run on a schedule and serve a status page
//	transmog killswitch     match the LAN kill switch to GL's exit node (router)
//	transmog setup          create or update the router's config (router)
//	transmog failtest       stop Tailscale briefly and watch for leaks (router)
//	transmog demo           serve the status page with made-up data
//	transmog version        print the version
//	transmog help [command] print the usage, or one command's flags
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
	"github.com/zach-karlovich/transmog/internal/paths"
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
	name := args[0]
	switch {
	case isHelpFlag(name):
		name = "help"
	case name == "-version" || name == "--version":
		name = "version"
	}
	c, ok := lookup(name)
	if !ok {
		return unknownCommand(name, stderr)
	}
	return c.run(args[1:], stdout, stderr)
}

// command is one thing transmog does: its name, its usage line as `transmog
// help` prints it, and what runs it.
type command struct {
	name  string
	usage string
	run   func(args []string, stdout, stderr io.Writer) int
}

// commands lists every command, in the order the usage prints them.
// dispatch and the help read this one list, so a command cannot exist
// without its usage line. It is a function, not a variable, because the
// help command reads the list it is in.
func commands() []command {
	return []command{
		{"run", "transmog run [--config file] [--expect home|direct|none|auto] [--scope client|router] [--speed] [-v] [--json] [--out dir]", run},
		{"serve", "transmog serve [--config file] [--expect home|direct|none|auto] [--scope client|router] [--listen addr:port]... [--interval 15m] [--keep 96] [--out dir] [--journal file]", serveMain},
		{"killswitch", "transmog killswitch   (router: match the LAN kill switch to GL's exit node)", killSwitchMain},
		{"setup", "transmog setup [--yes]   (router: create or update the config)", func(args []string, stdout, stderr io.Writer) int {
			return setupMain(args, os.Stdin, stdout, stderr)
		}},
		{"failtest", "transmog failtest [--seconds 20] [--yes]   (router: stop Tailscale, watch for leaks)", func(args []string, stdout, stderr io.Writer) int {
			return failtestMain(args, os.Stdin, stdout, stderr)
		}},
		{"demo", "transmog demo [--listen 127.0.0.1:8088] [--scenario home|direct|unconfigured]   (the status page with made-up data)", demoMain},
		{"version", "transmog version", versionMain},
		{"help", "transmog help [command]   (this text, or one command's flags)", helpMain},
	}
}

func lookup(name string) (command, bool) {
	for _, c := range commands() {
		if c.name == name {
			return c, true
		}
	}
	return command{}, false
}

func isHelpFlag(arg string) bool {
	return arg == "-h" || arg == "-help" || arg == "--help"
}

func usage(w io.Writer) {
	for i, c := range commands() {
		lead := "       "
		if i == 0 {
			lead = "usage: "
		}
		fmt.Fprintln(w, lead+c.usage)
	}
}

func unknownCommand(name string, stderr io.Writer) int {
	fmt.Fprintf(stderr, "transmog: there is no %q command\n", name)
	usage(stderr)
	return exitUsage
}

// helpMain is `transmog help [command]`. Help that was asked for is the
// answer, not an error: it goes to standard output and exits 0, so it can
// be piped to a pager. With a command it prints what `<command> --help`
// does.
func helpMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpFlag(args[0]) || args[0] == "help" {
		usage(stdout)
		return exitOK
	}
	c, ok := lookup(args[0])
	if !ok {
		return unknownCommand(args[0], stderr)
	}
	return c.run([]string{"--help"}, stdout, stderr)
}

func versionMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	fmt.Fprintln(stdout, version)
	return exitOK
}

// parseFlags parses the flags of one command. stop is true when the command
// should return code without doing anything: 0 after --help, with the flags
// on standard output, and 2 after a flag that does not parse, with the
// reason and the flags on standard error.
func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) (code int, stop bool) {
	fs.SetOutput(stderr) // where the flag package writes the reason
	fs.Usage = func() {} // the flags are printed below, on the stream that fits
	err := fs.Parse(args)
	switch {
	case err == nil:
		return exitOK, false
	case errors.Is(err, flag.ErrHelp):
		commandHelp(stdout, fs)
		return exitOK, true
	}
	commandHelp(stderr, fs)
	return exitUsage, true
}

// commandHelp prints the usage line and the flags of fs's command.
func commandHelp(w io.Writer, fs *flag.FlagSet) {
	c, _ := lookup(fs.Name())
	fmt.Fprintln(w, "usage: "+c.usage)
	fs.SetOutput(w)
	fs.PrintDefaults()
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

// defaultConfigPath is the config used when --config names none: see
// paths.Env.Config for the order. On the router it is config.local.json in
// the current directory when there is one, else the installed config.
// Without that fallback, `transmog run` over ssh on the router (as the help
// panel suggests) found no config in /root and silently ran on defaults, so
// the egress checks warned that home_ip was unset.
func defaultConfigPath() string {
	return paths.System().Config(platform.IsRouter(), fileExists)
}

// shown is a path as printed for a person: under the home directory it
// starts with ~. On the router it is the path as given, as it always was.
func shown(path string) string {
	if platform.IsRouter() {
		return path
	}
	return paths.System().Display(path)
}

// shownIn is text with path written the way shown writes it. A config
// error names the file it is about.
func shownIn(text, path string) string {
	if path == "" {
		return text
	}
	return strings.ReplaceAll(text, path, shown(path))
}

// configFlag registers --config on fs. Its value is read with configFile,
// once fs is parsed. The flag package is not given the default, which it
// would print in full: --help shows it as a person would type it
// (~/.config/...), without the account name.
func configFlag(fs *flag.FlagSet) {
	fs.String("config", "", "path to the config file (default "+shown(defaultConfigPath())+")")
}

// configFile is the config to load, once fs is parsed: the file --config
// named, or the default. explicit says which.
func configFile(fs *flag.FlagSet) (path string, explicit bool) {
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			path, explicit = f.Value.String(), true
		}
	})
	if !explicit {
		path = defaultConfigPath()
	}
	return path, explicit
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func run(args []string, stdout, stderr io.Writer) int {
	var opt options
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	configFlag(fs)
	fs.StringVar(&opt.expect, "expect", "", "expected egress, overrides config: home, direct, none or auto")
	fs.StringVar(&opt.scope, "scope", "", "override scope detection: client or router")
	fs.BoolVar(&opt.speed, "speed", false, "also run the throughput test (~15s, uses ~50-150 MB of data)")
	fs.BoolVar(&opt.verbose, "v", false, "show every detail line, including for passing checks")
	fs.BoolVar(&opt.json, "json", false, "print the JSON report instead of the table (saved to a file only with --out)")
	fs.StringVar(&opt.outDir, "out", "", "directory for the JSON report (default: runs/, or /tmp/transmog on the router)")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	var explicitConfig bool
	opt.configPath, explicitConfig = configFile(fs)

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
		say("config error:\n" + shownIn(err.Error(), path))
		return nil, nil, false
	case err != nil:
		say("warning: " + shown(path) + " does not load, so the defaults are used:\n" + shownIn(err.Error(), path))
		return config.Default(), shownProblems(err, path), true
	case !found:
		say("note: " + shown(path) + " not found; using defaults, site-specific checks will skip")
	}
	return cfg, nil, true
}

// shownProblems lists the problems of a config that did not load, for the
// report, with the file written the way shown writes it.
func shownProblems(err error, path string) []string {
	problems := config.Errors(err)
	for i, p := range problems {
		problems[i] = shownIn(p, path)
	}
	return problems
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
		return paths.RouterRuns
	}
	return paths.LocalRuns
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
