package main

import (
	"bytes"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
)

// The three places transmog runs in. Help is written for each.
var places = []checks.Scope{checks.ScopeComputer, checks.ScopeClient, checks.ScopeRouter}

// helpFor runs a command line as if transmog ran in here, with a home
// folder of its own so that no settings file of this machine is read.
func helpFor(t *testing.T, here checks.Scope, args ...string) (out, errOut string, code int) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Chdir(home)
	old := hereNow
	hereNow = func() checks.Scope { return here }
	defer func() { hereNow = old }()
	var o, e bytes.Buffer
	code = dispatch(args, &o, &e)
	return o.String(), e.String(), code
}

// fits checks that text is within 80 columns, and within one screen of 24
// lines when oneScreen is set.
func fits(t *testing.T, what, text string, oneScreen bool) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if oneScreen && len(lines) > 24 {
		t.Errorf("%s: %d lines, more than one screen of 24", what, len(lines))
	}
	for _, l := range lines {
		if utf8.RuneCountInString(l) > 80 {
			t.Errorf("%s: a line passes 80 columns: %q", what, l)
		}
	}
}

// Help that was asked for is the answer, not an error: standard output and
// exit 0, so it can be piped to a pager. It fits one screen, and lists the
// commands that work where transmog runs and no others.
func TestMainHelp(t *testing.T) {
	for _, here := range places {
		var first string
		for _, args := range [][]string{{"help"}, {"-h"}, {"--help"}, {"-help"}, {"help", "-h"}, {"help", "help"}} {
			out, errOut, code := helpFor(t, here, args...)
			if code != exitOK || errOut != "" {
				t.Errorf("%s %v: exit %d, stderr %q", here, args, code, errOut)
			}
			if first == "" {
				first = out
			} else if out != first {
				t.Errorf("%s %v: differs from plain help:\n%s", here, args, out)
			}
		}
		fits(t, "help on "+string(here), first, true)
		for _, c := range commands() {
			p, works := c.on[here]
			listed := strings.Contains(first, "\n    "+c.name+" ")
			switch {
			case c.name == "help":
				// The page is its own entry.
			case works && !listed:
				t.Errorf("%s: %s works here and is not listed:\n%s", here, c.name, first)
			case works && !strings.Contains(first, p.line):
				t.Errorf("%s: %s is listed without its line %q", here, c.name, p.line)
			case !works && listed:
				t.Errorf("%s: %s does not work here and is listed", here, c.name)
			}
		}
		for _, topic := range topics {
			if !strings.Contains(first, "\n    "+topic.name+" ") {
				t.Errorf("%s: topic %s is not listed", here, topic.name)
			}
		}
	}
	// Nothing after "transmog" checks nothing: the same page, as a mistake.
	out, errOut, code := helpFor(t, checks.ScopeComputer)
	if code != exitUsage || out != "" || !strings.Contains(errOut, "Commands") {
		t.Errorf("no arguments: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
}

// Every command answers --help, -h, "help <command>" and "<command> help"
// the same way, in every place, and says what it is. Which way round the
// two words go is not something a person should have to remember. dispatch and help read one list, so a
// command cannot be reachable without a page.
func TestHelpForEachCommand(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands() {
		if seen[c.name] {
			t.Errorf("%s is listed twice", c.name)
		}
		seen[c.name] = true
		if len(c.on) == 0 {
			t.Errorf("%s works nowhere", c.name)
		}
		for here, p := range c.on {
			if p.line == "" || (p.about == "" && c.name != "version") {
				t.Errorf("%s on %s: a command needs a line and a paragraph", c.name, here)
			}
		}
		if c.name == "help" {
			continue // "help help" is the main page: TestMainHelp
		}
		for _, here := range places {
			var first string
			for _, args := range [][]string{{c.name, "--help"}, {c.name, "-h"}, {"help", c.name}, {"--help", c.name}, {c.name, "help"}, {c.name, "-v", "help"}} {
				if args[1] == "-v" && c.name != "run" {
					continue // only run has -v
				}
				out, errOut, code := helpFor(t, here, args...)
				if code != exitOK || errOut != "" {
					t.Errorf("%s %v: exit %d, stderr %q", here, args, code, errOut)
				}
				if first == "" {
					first = out
				} else if out != first {
					t.Errorf("%s %v differs from %s --help:\n%s", here, args, c.name, out)
				}
			}
			p, works := c.pageOf(here)
			if !strings.HasPrefix(first, "\n  transmog "+c.name+"    "+p.line+"\n") {
				t.Errorf("%s: help for %s does not open with its name and line:\n%s", here, c.name, first)
			}
			if !works && !strings.Contains(first, "on the travel router") {
				t.Errorf("%s: %s does not work here, and its help does not say where it does:\n%s", here, c.name, first)
			}
			fits(t, "help "+c.name+" on "+string(here), first, false)
		}
	}
}

// The options of a command are listed from the flags it parses, so these
// cannot drift. What is pinned here is how they read.
func TestRunHelp(t *testing.T) {
	out, _, _ := helpFor(t, checks.ScopeComputer, "help", "run")
	for _, want := range []string{
		"    -v, --verbose      Show every detail, and each row's internal name\n",
		"    -q, --quiet        Print only the headline\n",
		"        --json         Print the whole result as JSON, for scripts\n",
		"        --out DIR      ",
		"        --config FILE  Settings file (default ~/.config/transmog/config.json)\n",
		"        --expect MODE  What should be true: home, direct, none or auto\n",
		"        --scope MODE   ",
		"\n  Examples\n", "\n  Exit codes", "transmog help scripts",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("help run lacks %q:\n%s", want, out)
		}
	}
	fits(t, "help run", out, false)
	// The one-letter forms work, and mean the same as the long ones.
	fs := newFlags("run")
	var verbose bool
	fs.BoolVar(&verbose, "verbose", false, "")
	fs.Short("v", "verbose")
	if err := fs.Parse([]string{"-v"}); err != nil || !verbose || !fs.given("verbose") {
		t.Errorf("-v: %v, verbose %v, given %v", err, verbose, fs.given("verbose"))
	}
}

// A mistake gets two lines on standard error: what was wrong, with a
// suggestion when there is a near match, and where the help is. It exits 2
// and prints nothing on standard output, so a script cannot take it for a
// result.
func TestMistakes(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"rnu"}, "transmog: there is no \"rnu\" command. Did you mean \"run\"?\nRun \"transmog help\" for the list.\n"},
		{[]string{"xyzzy"}, "transmog: there is no \"xyzzy\" command.\nRun \"transmog help\" for the list.\n"},
		{[]string{"help", "rnu"}, "transmog: there is no help for \"rnu\". Did you mean \"run\"?\nRun \"transmog help\" for the list.\n"},
		{[]string{"help", "untuneled"}, "transmog: there is no help for \"untuneled\". Did you mean \"untunneled\"?\nRun \"transmog help\" for the list.\n"},
		{[]string{"help", "run", "now"}, "transmog help: \"now\" is not expected here.\nRun \"transmog help help\" for its options.\n"},
		{[]string{"run", "--jsn"}, "transmog run: there is no --jsn option. Did you mean --json?\nRun \"transmog help run\" for its options.\n"},
		{[]string{"run", "-x"}, "transmog run: there is no -x option.\nRun \"transmog help run\" for its options.\n"},
		// Before, a stray word was ignored, so "transmog run now" started a run.
		{[]string{"run", "now"}, "transmog run: \"now\" is not expected here.\nRun \"transmog help run\" for its options.\n"},
		{[]string{"run", "--scope", "laptop"}, "transmog run: --scope takes computer, client or router.\nRun \"transmog help run\" for its options.\n"},
		{[]string{"run", "--expect", "sometimes"}, "transmog run: --expect takes home, direct, none or auto.\nRun \"transmog help run\" for its options.\n"},
		{[]string{"run", "--out"}, "transmog run: --out needs a value.\nRun \"transmog help run\" for its options.\n"},
		{[]string{"serve", "--interval", "soon"}, "transmog serve: --interval does not take \"soon\".\nRun \"transmog help serve\" for its options.\n"},
		{[]string{"version", "--nope"}, "transmog version: there is no --nope option.\nRun \"transmog help version\" for its options.\n"},
		{[]string{"setup", "--yes"}, "transmog setup: --yes works on the router only. On a computer, setup asks before it approves anything.\nRun \"transmog help setup\" for its options.\n"},
	}
	for _, c := range cases {
		out, errOut, code := helpFor(t, checks.ScopeComputer, c.args...)
		if code != exitUsage || out != "" || errOut != c.want {
			t.Errorf("%v: exit %d, stdout %q\ngot:  %q\nwant: %q", c.args, code, out, errOut, c.want)
		}
	}
}

// A suggestion is offered for a typing slip, and for nothing further off:
// a wrong guess is worse than none.
func TestNearest(t *testing.T) {
	names := []string{"run", "setup", "config", "serve", "demo", "version", "help", "json", "verbose", "quiet"}
	for word, want := range map[string]string{
		"rnu": "run", "ru": "run", "runn": "run", "setpu": "setup", "sevre": "serve", "jsn": "json", "verbos": "verbose",
		"confg": "config", "xyzzy": "", "x": "", "status": "", "install": "",
	} {
		if got := nearest(word, names); got != want {
			t.Errorf("nearest(%q) = %q, want %q", word, got, want)
		}
	}
}

// Every topic prints in every place, within 80 columns.
func TestTopics(t *testing.T) {
	for _, here := range places {
		for _, topic := range topics {
			out, errOut, code := helpFor(t, here, "help", topic.name)
			if code != exitOK || errOut != "" || len(out) < 200 {
				t.Errorf("%s: help %s: exit %d, stderr %q, %d bytes", here, topic.name, code, errOut, len(out))
			}
			fits(t, "help "+topic.name+" on "+string(here), out, false)
			if topic.line(here) == "" {
				t.Errorf("%s: topic %s has no line", here, topic.name)
			}
		}
	}
	// The list of headlines fits one screen, wherever it is read.
	for _, here := range places {
		out, _, _ := helpFor(t, here, "help", "headlines")
		fits(t, "help headlines on "+string(here), out, true)
	}
}

// Every headline a run can print has a page, and every non-green result
// names it ("More about this result: transmog help <code>"). A headline
// that is new in verdict.go fails here until it is explained.
func TestEveryHeadlineHasHelp(t *testing.T) {
	for _, hl := range checks.Headlines() {
		_, onComputer := computerHeadlines()[hl.Code]
		_, onRouter := routerHeadlines[hl.Code]
		if !onComputer && !onRouter {
			t.Errorf("headline %q (%s) has no help page", hl.Title, hl.Code)
			continue
		}
		for _, here := range places {
			out, errOut, code := helpFor(t, here, "help", hl.Code)
			if code != exitOK || errOut != "" || !strings.Contains(out, hl.Title) {
				t.Errorf("%s: help %s: exit %d, stderr %q:\n%s", here, hl.Code, code, errOut, out)
			}
			for _, block := range []string{"\n  What it means\n", "\n  What to do\n", "\n  What decides it\n"} {
				if !strings.Contains(out, block) {
					t.Errorf("%s: help %s lacks %q", here, hl.Code, strings.TrimSpace(block))
				}
			}
			fits(t, "help "+hl.Code+" on "+string(here), out, true)
		}
	}
	known := map[string]bool{}
	for _, hl := range checks.Headlines() {
		known[hl.Code] = true
	}
	for name, book := range map[string]map[string]headlineEntry{"computer": computerHeadlines(), "router": routerHeadlines} {
		for code, e := range book {
			if !known[code] {
				t.Errorf("%s: help explains %q, which is no headline", name, code)
			}
			if e.means == "" || e.todo == "" || e.decides == "" || statusMark[e.status] == "" {
				t.Errorf("%s: the page for %q is incomplete", name, code)
			}
		}
	}
	// The headlines of a computer, as section 3.3 of the plan lists them.
	want := []string{"exit-unapproved", "exit-unpinned", "failing", "ipv6-unapproved", "no-tunnel-here", "offline", "other-vpn",
		"portal", "protected", "route-unknown", "tunnel-no-internet", "unproven", "untunneled", "warnings"}
	var got []string
	for code := range computerHeadlines() {
		got = append(got, code)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("the computer's headlines with help:\ngot  %v\nwant %v", got, want)
	}
}

// settingNames lists every setting of the config file, from its Go type:
// "home_ip", "dns.resolver_cidrs", "services".
func settingNames(t reflect.Type, prefix string) []string {
	var names []string
	for i := range t.NumField() {
		f := t.Field(i)
		tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if tag == "" || tag == "-" {
			continue
		}
		if f.Type.Kind() == reflect.Struct {
			names = append(names, settingNames(f.Type, prefix+tag+".")...)
			continue
		}
		names = append(names, prefix+tag)
	}
	return names
}

// Every setting has a line in "transmog help settings", and help explains
// no setting that does not exist. A new setting fails here until it is
// explained.
func TestEverySettingHasHelp(t *testing.T) {
	want := settingNames(reflect.TypeOf(config.Config{}), "")
	slices.Sort(want)
	for _, here := range []checks.Scope{checks.ScopeRouter, checks.ScopeClient} {
		var got []string
		for _, g := range settingsGroups(here) {
			for _, r := range g.rows {
				got = append(got, r[0])
				if r[1] == "" {
					t.Errorf("%s has no explanation", r[0])
				}
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: settings with help:\ngot  %v\nwant %v", here, got, want)
		}
	}
	// A computer of its own is shown the settings that apply to it, and
	// told where the router's are.
	out, _, _ := helpFor(t, checks.ScopeComputer, "help", "settings")
	for _, want := range []string{"exit_ips", "dns.resolver_cidrs", "dns.expect_filtered", "expected_egress", "router_lan_ip", "docs/configuration.md", "~/.config/transmog/config.json"} {
		if !strings.Contains(out, want) {
			t.Errorf("help settings on a computer lacks %q", want)
		}
	}
	if strings.Contains(out, "kill_switch  ") || strings.Contains(out, "nas.host") {
		t.Errorf("help settings on a computer lists the router's own settings:\n%s", out)
	}
	// The examples are settings that load.
	for _, example := range settingsExample {
		if _, err := config.Parse([]byte(example)); err != nil {
			t.Errorf("the example in help settings does not load: %v\n%s", err, example)
		}
	}
}

// Every check has a line in "transmog help checks": the router's from the
// one-line descriptions the status page uses, and a computer's rows with
// what a pass does not prove.
func TestEveryCheckHasHelp(t *testing.T) {
	inRouterHelp := map[string]bool{}
	for _, id := range routerCheckOrder {
		if inRouterHelp[id] {
			t.Errorf("%s is listed twice", id)
		}
		inRouterHelp[id] = true
		if checks.Names[id] == "" || checks.About[id] == "" {
			t.Errorf("%s has no name or description", id)
		}
	}
	for id := range checks.Names {
		if !inRouterHelp[id] && id != checks.TunnelRouteID {
			t.Errorf("%s is missing from help checks", id)
		}
	}
	// A computer's rows: the ones agent.computerChecks builds, the login
	// page that runs first and the speed test.
	want := []string{"captive-portal", "tunnel-route", "egress-ipv4", "egress-udp", "egress-ipv6", "dns-resolver", "dns-sinkhole", "private-relay", "clock", "speed"}
	var got []string
	for _, c := range computerChecks() {
		got = append(got, c.id)
		if c.what == "" || checks.Names[c.id] == "" {
			t.Errorf("%s has no explanation or no row name", c.id)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("a computer's rows with help:\ngot  %v\nwant %v", got, want)
	}
	out, _, _ := helpFor(t, checks.ScopeComputer, "help", "checks")
	for _, word := range []string{"AdGuard", "side switch", "uplink", "Beryl"} {
		if strings.Contains(out, word) {
			t.Errorf("help checks on a computer mentions %q, which is the router's", word)
		}
	}
}

// "transmog help privacy" names every service a default run contacts. It
// is written from the values the checks use, so this guards the wording
// around them.
func TestPrivacyHelpNamesEveryService(t *testing.T) {
	out, _, _ := helpFor(t, checks.ScopeComputer, "help", "privacy")
	flat := strings.Join(strings.Fields(out), " ")
	def := config.Default()
	var hosts []string
	for _, o := range append(append([]config.Observer{}, def.Egress.ObserversV4...), def.Egress.ObserversV6...) {
		host, _, _ := strings.Cut(strings.TrimPrefix(o.URL, "https://"), "/")
		hosts = append(hosts, host)
	}
	for _, s := range checks.DefaultSTUNServers {
		host, _, _ := strings.Cut(s.Addr, ":")
		hosts = append(hosts, host)
	}
	for _, p := range checks.DefaultPortalProbes {
		host, _, _ := strings.Cut(strings.TrimPrefix(p.URL, "http://"), "/")
		hosts = append(hosts, host)
	}
	hosts = append(hosts, checks.WhoamiName, "speed.cloudflare.com")
	for _, h := range hosts {
		if !strings.Contains(flat, h) {
			t.Errorf("help privacy does not name %s:\n%s", h, out)
		}
	}
	for _, want := range []string{"no telemetry", "no crash reports", "no update check"} {
		if !strings.Contains(flat, want) {
			t.Errorf("help privacy lacks %q", want)
		}
	}
}

// docs/reference.md says what help says: every command, every option and
// every headline name that help knows is in it.
func TestReferenceMatchesHelp(t *testing.T) {
	raw, err := os.ReadFile("../../docs/reference.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	option := regexp.MustCompile(`(?m)^\s+(?:-[a-z], )?(--[a-z0-9-]+)`)
	for _, c := range commands() {
		if !strings.Contains(doc, "transmog "+c.name) {
			t.Errorf("docs/reference.md does not mention transmog %s", c.name)
		}
		out, _, _ := helpFor(t, checks.ScopeRouter, "help", c.name)
		_, options, _ := strings.Cut(out, "\n  Options\n")
		options, _, _ = strings.Cut(options, "\n\n")
		for _, m := range option.FindAllStringSubmatch(options, -1) {
			if !strings.Contains(doc, "`"+m[1]) {
				t.Errorf("docs/reference.md does not list %s of transmog %s", m[1], c.name)
			}
		}
	}
	for _, hl := range checks.Headlines() {
		if !strings.Contains(doc, "`"+hl.Code+"`") {
			t.Errorf("docs/reference.md does not list the headline name %s", hl.Code)
		}
	}
	for _, topic := range topics {
		if !strings.Contains(doc, "transmog help "+topic.name) {
			t.Errorf("docs/reference.md does not mention transmog help %s", topic.name)
		}
	}
}

// --config is read after parsing (configFile), because its default is kept
// from the flag package. Without it the default file is used; with it, the
// file it names, even when that is the empty string, which fails to load
// as it always did instead of quietly meaning "the default".
func TestConfigFile(t *testing.T) {
	cases := []struct {
		args     []string
		want     string
		explicit bool
	}{
		{nil, defaultConfigPath(), false},
		{[]string{"--config", "x.json"}, "x.json", true},
		{[]string{"--config", ""}, "", true},
	}
	for _, c := range cases {
		fs := newFlags("run")
		configFlag(fs)
		if err := fs.Parse(c.args); err != nil {
			t.Fatalf("%v: %v", c.args, err)
		}
		if got, explicit := configFile(fs); got != c.want || explicit != c.explicit {
			t.Errorf("%v: got %q %v, want %q %v", c.args, got, explicit, c.want, c.explicit)
		}
	}
	if defaultConfigPath() == "" {
		t.Error("there is always a default config path, so that the note about a missing config names it")
	}

	// serve resolves it while parsing, so nothing after can forget to.
	var out, errOut bytes.Buffer
	if o, _, ok := parseServeFlags(nil, &out, &errOut); !ok || o.configPath != defaultConfigPath() {
		t.Errorf("serve without --config: %q %v, want the default %q", o.configPath, ok, defaultConfigPath())
	}
	if o, _, ok := parseServeFlags([]string{"--config", "x.json"}, &out, &errOut); !ok || o.configPath != "x.json" {
		t.Errorf("serve --config x.json: %q %v", o.configPath, ok)
	}
}

// A config error names its file the way the note does, so the account name
// does not come back in the line after it.
func TestShownIn(t *testing.T) {
	if got := shownIn("parse x.json: unexpected EOF", ""); got != "parse x.json: unexpected EOF" {
		t.Errorf("an empty path must change nothing, got %q", got)
	}
	path := "/nowhere/transmog/config.json"
	if got, want := shownIn("parse "+path+": unexpected EOF", path), "parse "+shown(path)+": unexpected EOF"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
