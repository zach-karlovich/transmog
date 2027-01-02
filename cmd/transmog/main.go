// Command transmog checks whether traffic really leaves the way it should:
// on a travel router, on the laptop behind one, or on a computer judged on
// its own (a VPN or an exit node).
//
//	transmog run       check now and show the result
//	transmog setup     set transmog up, or change an answer
//	transmog config    show the settings and where they are kept
//	transmog serve     keep checking on a schedule, with a status page
//	transmog demo      the status page with made-up data
//	transmog version   print the version
//	transmog help      explain a command, a topic or a headline
//
// and on the router also killswitch and failtest. helptext.go has the list.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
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

// Exit codes. After a run they follow the color of the headline, so a
// script does not have to read the text.
const (
	exitOK    = 0 // green
	exitFail  = 1 // red
	exitUsage = 2 // could not run: a wrong option, or settings that do not load
	exitWarn  = 3 // amber: not proven, or off on purpose
)

func main() {
	os.Exit(dispatch(os.Args[1:], os.Stdout, os.Stderr))
}

func dispatch(args []string, stdout, stderr io.Writer) int {
	// An empty router_lan_ip is detected on the router; run and serve set
	// the detector again if --scope overrides where this runs.
	setRouterDetector(startScope(""))
	if len(args) == 0 {
		// Nothing is checked before a person asks for it.
		mainHelp(stderr, hereNow())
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

func versionMain(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("version")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	fmt.Fprintln(stdout, version)
	return exitOK
}

// options are the parsed flags of `transmog run`.
type options struct {
	configPath     string
	explicitConfig bool
	expect         string
	scope          checks.Scope // "" means work it out
	speed          bool
	verbose        bool
	quiet          bool
	json           bool
	outDir         string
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

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// atKeyboard reports whether a person is there to answer a question: the
// input and the output are both a terminal. A variable, so tests can say.
var atKeyboard = func(stdin io.Reader, stdout io.Writer) bool {
	in, ok := stdin.(*os.File)
	out, ok2 := stdout.(*os.File)
	return ok && ok2 && ui.IsTerminal(in) && ui.IsTerminal(out)
}

func run(args []string, stdout, stderr io.Writer) int {
	return runMain(args, os.Stdin, stdout, stderr)
}

func runMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var opt options
	var scope string
	fs := newFlags("run")
	fs.BoolVar(&opt.verbose, "verbose", false, "Show every detail, and each row's internal name")
	fs.Short("v", "verbose")
	fs.BoolVar(&opt.quiet, "quiet", false, "Print only the headline")
	fs.Short("q", "quiet")
	fs.BoolVar(&opt.json, "json", false, "Print the whole result as JSON, for scripts")
	fs.BoolVar(&opt.speed, "speed", false, "Also measure the speed (15 s, 50 to 150 MB)")
	fs.StringVar(&opt.outDir, "out", "", "`dir` Also save the result as JSON in this folder")
	configFlag(fs)
	fs.StringVar(&opt.expect, "expect", "", "`mode` What should be true: home, direct, none or auto")
	scopes := "computer, client or router"
	if !platform.ComputerMode {
		scopes = "client or router"
	}
	fs.StringVar(&scope, "scope", "", "`mode` Judge as "+scopes+" (default: worked out)")
	if code, stop := parseFlags(fs, args, stdout, stderr); stop {
		return code
	}
	opt.configPath, opt.explicitConfig = configFile(fs)
	var err error
	if opt.scope, err = parseScope(scope); err != nil {
		return mistake(stderr, "run", err.Error())
	}
	if _, err := config.ParseProfile(opt.expect); err != nil {
		return mistake(stderr, "run", "--expect takes home, direct, none or auto.")
	}

	if platform.ComputerMode && firstRun(opt, stdin, stdout) {
		in := bufio.NewReader(stdin)
		setUp, answered := welcome(in, stdout)
		if !answered {
			// No answer is not "check anyway": nothing is sent, nothing
			// is written, and the question comes back next time.
			fmt.Fprintf(stdout, "%sNo answer, so nothing was checked and nothing was saved.\n", helpPad)
			return exitUsage
		}
		if setUp {
			saved, code := computerSetup(opt.configPath, in, stdout, stderr)
			if code != exitOK {
				return code
			}
			if saved {
				fmt.Fprintf(stdout, "\n%s%s\n", helpPad, styleFor(stdout).Faint("Checking with these settings ..."))
			}
		}
		// Whatever the answer, the question is asked once: a settings file
		// with nothing approved in it records that it was.
		if !fileExists(opt.configPath) {
			if err := writeSettings(opt.configPath, map[string]any{}); err != nil {
				fmt.Fprintf(stderr, "transmog: could not create %s (%v), so this question comes back next time.\n", shown(opt.configPath), err)
			}
		}
	}
	return checkNow(opt, stdout, stderr)
}

// checkNow is check. A variable, so tests of what comes before a run (the
// first-run offer, setup) need no network.
var checkNow = check

// firstRun reports whether this run should open with the offer to set
// transmog up: a computer judged on its own, no settings file yet, and a
// person at the keyboard who asked for the ordinary screen. A script, a
// pipe, --json and -q never get a question.
func firstRun(opt options, stdin io.Reader, stdout io.Writer) bool {
	computer := opt.scope == checks.ScopeComputer || (opt.scope == "" && !platform.IsRouter())
	return computer && !opt.explicitConfig && !opt.json && !opt.quiet &&
		!fileExists(opt.configPath) && atKeyboard(stdin, stdout)
}

// welcome is the first screen a person sees. Nothing has been sent over
// the network when it asks. setUp: set up now. answered is false when the
// input ended without an answer (Ctrl-D).
func welcome(in *bufio.Reader, stdout io.Writer) (setUp, answered bool) {
	h := newHelp(stdout)
	h.blank()
	h.line(h.s.Title("Welcome to transmog."))
	h.blank()
	h.para(`It checks that this computer's traffic really leaves through your VPN or exit node. Setup is two questions, and you do not need to know any addresses: it shows what it sees, and you say yes or no.`)
	h.blank()
	h.faint(`To look, it asks a few public services where your traffic comes from. "transmog help privacy" lists them.`)
	h.blank()
	h.line(h.s.Title("Set up now?"))
	h.line("  " + h.s.Key("y") + "  yes")
	h.line("  " + h.s.Key("n") + "  not now: check anyway, and do not ask again")
	for {
		answer, ok := prompt(in, stdout, helpPad)
		switch {
		case !ok:
			return false, false
		case answer == "n", answer == "no":
			return false, true
		case answer == "y", answer == "yes":
			return true, true
		}
		h.line("Type y or n, then Enter.")
	}
}

// prompt prints "> " and reads one answer, lower-cased. ok is false when
// the input has ended.
func prompt(in *bufio.Reader, stdout io.Writer, pad string) (answer string, ok bool) {
	fmt.Fprintf(stdout, "%s> ", pad)
	line, err := in.ReadString('\n')
	if err != nil && line == "" {
		fmt.Fprintln(stdout)
		return "", false
	}
	return strings.ToLower(strings.TrimSpace(line)), true
}

// check is one run: load the settings, decide the mode, run the checks,
// show the result.
func check(opt options, stdout, stderr io.Writer) int {
	setRouterDetector(startScope(opt.scope))
	var said []string
	cfg, configErrs, found, ok := loadConfig(opt.configPath, opt.explicitConfig, func(s string) { said = append(said, s) })
	if !ok {
		for _, s := range said {
			fmt.Fprintln(stderr, s)
		}
		return exitUsage
	}
	scope, why := scopeFor(opt.scope, cfg)
	computer := platform.ComputerMode && scope == checks.ScopeComputer
	if computer && (len(configErrs) > 0 || (opt.explicitConfig && !found)) {
		// The settings say which mode this is and what was approved. With
		// a file that does not load, or a named one that is not there, a
		// computer would be judged as if nothing had been set up: "no
		// tunnel expected" where the file says one must be up. So there
		// is no result. On the router, and with --scope client or router,
		// the run goes on with the defaults, as it always has.
		if !found {
			fmt.Fprintf(stderr, "transmog run: %s does not exist. Check the path given to --config.\n", shown(opt.configPath))
			return exitUsage
		}
		fmt.Fprintf(stderr, "transmog run: %s does not load, so there is nothing to judge with:\n", shown(opt.configPath))
		for _, p := range configErrs {
			fmt.Fprintln(stderr, "  "+p)
		}
		fmt.Fprintln(stderr, `Fix the file. "transmog help settings" lists every setting.`)
		return exitUsage
	}
	for _, s := range said {
		// A computer's screen shows the settings notes itself. What is
		// left for standard error is what it does not show, such as a
		// settings file that other users can read.
		if computer && !opt.json && !opt.quiet && slices.Contains(cfg.Notes(), strings.TrimPrefix(s, "warning: ")) {
			continue
		}
		fmt.Fprintln(stderr, s)
	}
	if !computer && !found {
		fmt.Fprintln(stderr, "note: "+shown(opt.configPath)+" not found; using defaults, site-specific checks will skip")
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
		progress := &progress{spinner: spinner, rowNames: computer}
		hooks = agent.Hooks{Started: progress.start, CheckDone: progress.done, Speed: spinner.Set}
	}
	report := a.Run(context.Background(), cfg, expect, opt.speed, hooks)
	if spinner != nil {
		spinner.Stop()
	}

	term := ui.Detect(stdout)
	switch {
	case opt.json:
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(report)
	case computer:
		err = ui.RenderComputer(stdout, term, report, ui.Options{
			Verbose: opt.verbose, Quiet: opt.quiet, ModeWhy: why, SettingsNote: settingsNote(opt.configPath, found),
		})
	case opt.quiet:
		_, err = fmt.Fprintln(stdout, report.Verdict().Title)
	default:
		err = ui.Render(stdout, term, report, ui.Options{Verbose: opt.verbose})
	}
	if err != nil {
		fmt.Fprintln(stderr, "write the result:", err)
	}

	// A computer keeps no record unless asked: what a run finds (where you
	// are, which VPN) is nobody's business but the screen's.
	if opt.outDir != "" || (!computer && !opt.json) {
		path := filepath.Join(outDir(opt.outDir, scope), "run-"+report.StartedAt.Format("20060102T150405Z")+".json")
		if err := checks.WriteJSON(path, report); err != nil {
			fmt.Fprintln(stderr, "write JSON:", err)
		} else if !opt.json && !opt.quiet {
			fmt.Fprintf(stdout, "  report %s\n", path)
		}
	}
	return exitFor(report.Verdict().Status)
}

// exitFor is the exit code for a headline of this color.
func exitFor(s checks.Status) int {
	switch s {
	case checks.Pass:
		return exitOK
	case checks.Fail:
		return exitFail
	}
	return exitWarn
}

// settingsNote names the settings file a run read when it is not the
// person's own one, for example a config.local.json in the current folder.
// There are three places a file can come from, and a run should never
// leave anyone guessing which it read.
func settingsNote(path string, found bool) string {
	own, err := paths.System().UserConfig()
	if !found || (err == nil && path == own) {
		return ""
	}
	return "settings: " + shown(path)
}

// loadConfig reads the config. A missing file means defaults. A file that
// does not load is fatal only when it was named with --config; otherwise
// the defaults are used and the problems are returned for the report, so a
// broken default file never stops a run. say gets each line for the user.
func loadConfig(path string, explicit bool, say func(string)) (cfg *config.Config, problems []string, found, ok bool) {
	cfg, found, warnings, err := config.Load(path)
	for _, w := range warnings {
		say("warning: " + shownIn(w, path))
	}
	switch {
	case err != nil && explicit:
		say("config error:\n" + shownIn(err.Error(), path))
		return nil, nil, found, false
	case err != nil:
		say("warning: " + shown(path) + " does not load, so the defaults are used:\n" + shownIn(err.Error(), path))
		return config.Default(), shownProblems(err, path), found, true
	}
	return cfg, nil, found, true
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

// parseScope reads a --scope value. "" means work it out.
func parseScope(s string) (checks.Scope, error) {
	switch checks.Scope(s) {
	case checks.ScopeComputer:
		if !platform.ComputerMode {
			return "", errors.New("this build is for routers, and has no computer mode. --scope takes client or router.")
		}
		return checks.ScopeComputer, nil
	case "", checks.ScopeClient, checks.ScopeRouter:
		return checks.Scope(s), nil
	}
	return "", errors.New("--scope takes computer, client or router.")
}

// startScope is what is known of the mode before the settings are read:
// the router, or not. It is enough to decide how an empty router_lan_ip is
// filled in.
func startScope(override checks.Scope) checks.Scope {
	switch {
	case override != "":
		return override
	case platform.IsRouter():
		return checks.ScopeRouter
	case !platform.ComputerMode:
		return checks.ScopeClient
	}
	return checks.ScopeComputer
}

// scopeFor decides the mode, and says why: --scope when given; the router
// on OpenWrt; elsewhere the laptop behind a travel router when the
// settings name one, and otherwise a computer judged on its own.
func scopeFor(override checks.Scope, cfg *config.Config) (scope checks.Scope, why string) {
	switch {
	case override != "":
		return override, "--scope " + string(override)
	case platform.IsRouter():
		return checks.ScopeRouter, "this is an OpenWrt router"
	case cfg.NamesRouter():
		return checks.ScopeClient, "the settings name a travel router"
	case !platform.ComputerMode:
		return checks.ScopeClient, "this build is for routers"
	}
	return checks.ScopeComputer, "the settings name no travel router"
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

// progress turns check completions into the one line shown while checks
// run, such as "running checks · 8/11 done · waiting on acl-blocked, speed".
type progress struct {
	spinner  *ui.Spinner
	rowNames bool // name a check as its row is named (a computer's screen)
	total    int
	pending  []string // in report order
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
	done := p.total - len(p.pending)
	if p.rowNames {
		msg := fmt.Sprintf("Checking · %d of %d done", done, p.total)
		if len(p.pending) > 0 && len(p.pending) <= 2 {
			names := make([]string, len(p.pending))
			for i, id := range p.pending {
				names[i] = checks.Names[id]
			}
			msg += " · waiting on " + strings.Join(names, ", ")
		}
		return msg
	}
	msg := fmt.Sprintf("running checks · %d/%d done", done, p.total)
	if len(p.pending) > 0 && len(p.pending) <= 3 {
		msg += " · waiting on " + strings.Join(p.pending, ", ")
	}
	return msg
}
