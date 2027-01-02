package main

// Help. It is part of the program: it needs no network, and it has four
// levels, each one screen.
//
//	transmog help              what transmog is, its commands and topics
//	transmog help run          one command: what it does, its options
//	transmog help headlines    one topic
//	transmog help untunneled   one headline: what it means, what to do
//
// Help is written for where transmog runs: a computer of its own, the
// travel router, or a laptop behind the router. A command that does not
// work there is left out of the list.
//
// The tests hold help to this: every command, option, setting and headline
// has an entry; the main page fits one screen; no line passes 80 columns.

import (
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/ui"
)

// Help pages: text starts at column 3 and stays within column 78.
const (
	helpPad   = "  "
	helpWidth = 76
	docsURL   = "https://github.com/zach-karlovich/transmog"
)

// page is how a command reads in one place: its line in the list of
// commands, and the paragraph, examples and closing block of its own page.
type page struct {
	line     string
	about    string
	examples [][2]string
	more     func(w io.Writer)
}

// command is one thing transmog does.
type command struct {
	name string
	// on says where the command works, and how it reads there. dispatch
	// runs a command anywhere: where it does not work, the command itself
	// says why.
	on  map[checks.Scope]page
	run func(args []string, stdout, stderr io.Writer) int
}

// everywhere is a command that reads the same in every place.
func everywhere(p page) map[checks.Scope]page {
	return map[checks.Scope]page{checks.ScopeComputer: p, checks.ScopeClient: p, checks.ScopeRouter: p}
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

// hereNow is where transmog runs, for help: the router, a laptop whose
// settings name a router, or a computer of its own. It reads only the
// settings file. A variable, so tests can say where they are.
var hereNow = func() checks.Scope {
	if platform.IsRouter() {
		return checks.ScopeRouter
	}
	if cfg, found, _, err := config.Load(defaultConfigPath()); !platform.ComputerMode || (err == nil && found && cfg.NamesRouter()) {
		return checks.ScopeClient
	}
	return checks.ScopeComputer
}

// pageOf is the command's page for here, or the page of the first place it
// works in when it does not work here.
func (c command) pageOf(here checks.Scope) (p page, worksHere bool) {
	if p, ok := c.on[here]; ok {
		return p, true
	}
	for _, s := range []checks.Scope{checks.ScopeRouter, checks.ScopeComputer, checks.ScopeClient} {
		if p, ok := c.on[s]; ok {
			return p, false
		}
	}
	return page{}, false
}

// helpMain is `transmog help [command, topic or headline]`. Help that was
// asked for is the answer, not an error: it goes to standard output and
// exits 0, so it can be piped to a pager.
func helpMain(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || isHelpFlag(args[0]) || args[0] == "help" {
		mainHelp(stdout, hereNow())
		return exitOK
	}
	if len(args) > 1 {
		return mistake(stderr, "help", fmt.Sprintf("%q is not expected here.", args[1]))
	}
	name := strings.ToLower(args[0])
	if c, ok := lookup(name); ok {
		return c.run([]string{"--help"}, stdout, stderr)
	}
	for _, t := range topics {
		if t.name == name {
			t.write(stdout, hereNow())
			return exitOK
		}
	}
	if headlineHelpPage(stdout, name, hereNow()) {
		return exitOK
	}
	what := fmt.Sprintf("there is no help for %q.", args[0])
	if near := nearest(name, helpNames()); near != "" {
		what += fmt.Sprintf(" Did you mean %q?", near)
	}
	return mistake(stderr, "", what)
}

// helpNames is everything `transmog help <name>` knows.
func helpNames() []string {
	var names []string
	for _, c := range commands() {
		names = append(names, c.name)
	}
	for _, t := range topics {
		names = append(names, t.name)
	}
	for _, h := range checks.Headlines() {
		names = append(names, h.Code)
	}
	return names
}

func unknownCommand(name string, stderr io.Writer) int {
	what := fmt.Sprintf("there is no %q command.", name)
	var names []string
	for _, c := range commands() {
		names = append(names, c.name)
	}
	if near := nearest(name, names); near != "" {
		what += fmt.Sprintf(" Did you mean %q?", near)
	}
	return mistake(stderr, "", what)
}

// mainHelp is `transmog help`.
func mainHelp(w io.Writer, here checks.Scope) {
	h := newHelp(w)
	h.blank()
	h.para(intro[here])
	h.head("Commands")
	var rows [][2]string
	for _, c := range commands() {
		if p, ok := c.on[here]; ok && p.line != "" && c.name != "help" {
			rows = append(rows, [2]string{c.name, p.line})
		}
	}
	h.rows(rows)
	h.head("Topics")
	rows = nil
	for _, t := range topics {
		rows = append(rows, [2]string{t.name, t.line(here)})
	}
	h.rows(rows)
	h.blank()
	h.line(h.s.Key("transmog help <command or topic>") + "    for example: transmog help run")
	h.line(h.s.Faint("Docs: " + docsURL))
}

// commandHelp is the help page of one command, written from its options.
func commandHelp(w io.Writer, fs *flags) {
	here := hereNow()
	c, _ := lookup(fs.Name())
	p, worksHere := c.pageOf(here)
	h := newHelp(w)
	h.blank()
	h.line(h.s.Title("transmog "+c.name) + "    " + p.line)
	if !worksHere {
		h.blank()
		h.para(notHere(c, here))
	}
	if p.about != "" {
		h.blank()
		h.para(p.about)
	}
	if rows := optionRows(fs); len(rows) > 0 {
		h.head("Options")
		h.rows(rows)
	}
	if len(p.examples) > 0 {
		h.head("Examples")
		h.rows(p.examples)
	}
	if p.more != nil {
		p.more(w)
	}
}

// notHere says where a command works when it does not work here.
func notHere(c command, here checks.Scope) string {
	_, router := c.on[checks.ScopeRouter]
	_, client := c.on[checks.ScopeClient]
	switch {
	case router && client:
		return "Not on a computer of its own yet: the status page for computers arrives in v0.5.0. This command works on the travel router, and on a laptop behind one (settings that name the router, or --scope client)."
	case router:
		return "This command runs on the travel router: ssh root@<router> transmog " + c.name
	}
	return "This command does not work here yet."
}

// optionRows lists a command's options in the order they were added: the
// one-letter form, the long form with what it takes, and what it does.
func optionRows(fs *flags) [][2]string {
	anyShort := len(fs.short) > 0
	var rows [][2]string
	for _, name := range fs.order {
		f := fs.Lookup(name)
		// A usage text opens with what the option takes, in backquotes:
		// "`file` Settings file". An option that takes nothing has none.
		takes, usage := flag.UnquoteUsage(f)
		if _, isBool := f.Value.(interface{ IsBoolFlag() bool }); isBool {
			takes = ""
		}
		usage = strings.TrimPrefix(usage, takes+" ")
		left := "--" + name
		if takes != "" {
			left += " " + strings.ToUpper(takes)
		}
		switch letter := fs.short[name]; {
		case letter != "":
			left = "-" + letter + ", " + left
		case anyShort:
			left = "    " + left
		}
		if d := f.DefValue; d != "" && d != "false" && d != "0" && d != "0s" && d != "-1" && d != "[]" && !strings.Contains(usage, "default") {
			usage += " (default " + d + ")"
		}
		rows = append(rows, [2]string{left, usage})
	}
	return rows
}

// helpWriter lays help out: two spaces in, no line past column 78. Its
// style adds weight and color on a terminal that takes them: headings
// stand out, and what can be typed has a color of its own.
type helpWriter struct {
	w io.Writer
	s ui.Style
}

// styleFor is ui.StyleFor. A variable, so a test can turn color on.
var styleFor = ui.StyleFor

func newHelp(w io.Writer) helpWriter { return helpWriter{w, styleFor(w)} }

func (h helpWriter) blank()        { fmt.Fprintln(h.w) }
func (h helpWriter) line(s string) { fmt.Fprintln(h.w, helpPad+s) }

// head starts a block: a blank line, then its title.
func (h helpWriter) head(title string) {
	h.blank()
	h.line(h.s.Title(title))
}

// faint is para for what can be skipped on a first read.
func (h helpWriter) faint(text string) {
	for _, l := range wrapText(text, helpWidth) {
		h.line(h.s.Faint(l))
	}
}

// para writes text wrapped to the help width. A line break in text is
// kept.
func (h helpWriter) para(text string) {
	for _, part := range strings.Split(text, "\n") {
		if strings.TrimSpace(part) == "" {
			h.blank()
			continue
		}
		for _, l := range wrapText(part, helpWidth) {
			h.line(l)
		}
	}
}

// block writes text wrapped and indented under a head.
func (h helpWriter) block(text string) {
	for _, l := range wrapText(text, helpWidth-2) {
		h.line("  " + l)
	}
}

// rows writes two columns under a head: the left one as wide as its
// longest entry, the right one wrapped beside it.
func (h helpWriter) rows(rows [][2]string) { h.rowsAt(rows, 0) }

// rowsAt is rows with the left column at least left wide, for blocks that
// should line up with each other.
func (h helpWriter) rowsAt(rows [][2]string, left int) {
	for _, r := range rows {
		left = max(left, utf8.RuneCountInString(r[0]))
	}
	left = min(left, 34)
	room := helpWidth - 2 - left - 2
	for _, r := range rows {
		lines := wrapText(r[1], room)
		name := r[0]
		if utf8.RuneCountInString(name) > left {
			// Too long for the column: the text starts on the next line.
			h.line("  " + h.s.Key(name))
			name = ""
		}
		if len(lines) == 0 {
			lines = []string{""}
		}
		for _, l := range lines {
			if name == "" && l == "" {
				continue
			}
			// The name is colored, the spaces after it are not.
			gap := strings.Repeat(" ", left-utf8.RuneCountInString(name))
			h.line(strings.TrimRight("  "+h.s.Key(name)+gap+"  "+l, " "))
			name = ""
		}
	}
}

// wrapText breaks s into lines of at most width characters, at spaces.
func wrapText(s string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case utf8.RuneCountInString(line)+1+utf8.RuneCountInString(word) <= width:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// topic is one help page that is not about a command.
type topic struct {
	name  string
	line  func(here checks.Scope) string
	write func(w io.Writer, here checks.Scope)
}

// same is a topic line that reads the same in every place.
func same(s string) func(checks.Scope) string { return func(checks.Scope) string { return s } }

var topics []topic

func init() {
	topics = []topic{
		{"headlines", same("What each headline means and what to do about it"), headlinesHelp},
		{"checks", func(here checks.Scope) string {
			if here == checks.ScopeComputer {
				return "What each row checks, and what a pass does not prove"
			}
			return "What each check does"
		}, checksHelp},
		{"settings", same("Every line of the settings file, with an example"), settingsHelp},
		{"scripts", same("Exit codes and JSON, for scripts"), scriptsHelp},
		{"privacy", same("Everything transmog contacts, and why"), privacyHelp},
	}
}

// statusWord is the word help uses for a headline's color.
var statusMark = map[checks.Status]string{checks.Pass: "✓", checks.Warn: "!", checks.Fail: "✗"}

// headlinesHelp lists the headlines of this place, each with its mark.
func headlinesHelp(w io.Writer, here checks.Scope) {
	h := newHelp(w)
	h.blank()
	h.para(`Every result opens with one headline. "transmog help <name>" explains one, and scripts match the name (verdict.code in the JSON).`)
	h.blank()
	book := headlineBook(here)
	var rows [][2]string
	for _, status := range []checks.Status{checks.Pass, checks.Warn, checks.Fail} {
		for _, hl := range checks.Headlines() {
			if e, ok := book[hl.Code]; ok && e.status == status {
				rows = append(rows, [2]string{statusMark[status] + "  " + hl.Code, hl.Title})
			}
		}
	}
	h.rows(rows)
	h.blank()
	h.line("✓ green: nothing to do    ! amber: not proven, or off on purpose")
	h.line("✗ red: not protected      " + headlinesNote[here])
}

// headlineHelpPage writes the page of one headline, by its code. false:
// there is no such headline.
func headlineHelpPage(w io.Writer, code string, here checks.Scope) bool {
	title := ""
	for _, hl := range checks.Headlines() {
		if hl.Code == code {
			title = hl.Title
		}
	}
	if title == "" {
		return false
	}
	e, ok := headlineBook(here)[code]
	note := ""
	if !ok {
		// A headline of another place: explain it anyway, and say so.
		for _, other := range []checks.Scope{checks.ScopeComputer, checks.ScopeRouter} {
			if other == checks.ScopeComputer && !platform.ComputerMode {
				continue
			}
			if e, ok = headlineBook(other)[code]; ok {
				note = "This headline appears on a travel router, or the laptop behind one."
				if other == checks.ScopeComputer {
					note = "This headline appears on a computer judged on its own, not on a travel router."
				}
				break
			}
		}
	}
	if !ok {
		return false // a headline of a mode this build does not have
	}
	h := newHelp(w)
	h.blank()
	h.line(h.s.Title(statusMark[e.status] + " " + title))
	if note != "" {
		h.blank()
		h.para(note)
	}
	h.head("What it means")
	h.block(e.means)
	h.head("What to do")
	h.block(e.todo)
	h.head("What decides it")
	h.block(e.decides)
	return true
}

// checksHelp explains the rows of a result in this place.
func checksHelp(w io.Writer, here checks.Scope) {
	h := newHelp(w)
	h.blank()
	if !platform.ComputerMode || here != checks.ScopeComputer {
		h.para(`Each check, by the name the status page shows and the name "transmog run" prints. docs/checks.md says what a pass proves for each, and what it does not.`)
		h.blank()
		var rows [][2]string
		for _, id := range routerCheckOrder {
			rows = append(rows, [2]string{checks.Names[id], id + ": " + checks.About[id]})
		}
		h.rows(rows)
		return
	}
	h.para(`Each row of a result, what it does, and what a pass does not prove. "transmog run -v" shows the name in brackets beside each row.`)
	for _, c := range computerChecks() {
		h.head(checks.Names[c.id] + "  [" + c.id + "]")
		h.block(c.what)
		if c.notProven != "" {
			h.block("A pass does not prove: " + c.notProven)
		}
	}
	h.blank()
	h.para(`Only rows about protection decide the headline: Default route, the two Public IP rows, IPv6 and DNS resolver. The others are listed when they need a look, and never change it.`)
}

// settingsHelp explains the settings file.
func settingsHelp(w io.Writer, here checks.Scope) {
	h := newHelp(w)
	h.blank()
	h.para(settingsIntro(here))
	h.blank()
	for _, l := range strings.Split(settingsExample[here == checks.ScopeComputer], "\n") {
		h.line("  " + l)
	}
	width := 0
	for _, g := range settingsGroups(here) {
		for _, r := range g.rows {
			width = max(width, len(r[0]))
		}
	}
	for _, g := range settingsGroups(here) {
		h.head(g.title)
		h.rowsAt(g.rows, width)
	}
	h.blank()
	h.para(settingsClose[here])
}

// scriptsHelp is for people who call transmog from a script.
func scriptsHelp(w io.Writer, here checks.Scope) {
	h := newHelp(w)
	h.blank()
	h.para(`"transmog run" ends with an exit code that follows the color of the headline, so a script does not have to read the text.`)
	h.head("Exit codes")
	h.rows([][2]string{
		{"0", "Green: Protected, or no tunnel expected and nothing wrong"},
		{"1", "Red: not protected"},
		{"3", "Amber: not verified, off on purpose, or protected with warnings"},
		{"2", "Could not run: a wrong option, or settings that do not load"},
	})
	h.head("Output for scripts")
	rows := [][2]string{{"transmog run --json", "The whole result as JSON on standard output"}}
	if here == checks.ScopeComputer {
		rows = append([][2]string{{"transmog run -q", "Only the headline, on one line"}}, rows...)
	}
	h.rows(rows)
	h.head("In the JSON")
	h.rows([][2]string{
		{"schema", "1. It changes only when a field is removed or changes meaning"},
		{"verdict.code", "The headline's name. Match this, not verdict.title, whose wording may change"},
		{"verdict.status", "pass, warn or fail: green, amber or red"},
		{"results", "One entry per row: id, status, value, expected, detail"},
	})
	h.head("Examples")
	h.rows([][2]string{
		{`transmog run -q || echo "check the VPN"`, ""},
		{`test "$(transmog run --json | jq -r .verdict.code)" = protected`, ""},
	})
	h.blank()
	h.para(`Amber is not 0 on purpose: a result that was not proven should not read as success. "transmog help headlines" lists every name.`)
}

// privacyHelp lists what transmog contacts. The lists come from the same
// values the checks use, so this page cannot fall behind them.
func privacyHelp(w io.Writer, here checks.Scope) {
	def := config.Default()
	hosts := func(obs []config.Observer) string {
		var out []string
		for _, o := range obs {
			host := strings.TrimPrefix(o.URL, "https://")
			host, _, _ = strings.Cut(host, "/")
			if !slices.Contains(out, host) {
				out = append(out, host)
			}
		}
		return strings.Join(out, ", ")
	}
	var portal, stun []string
	for _, p := range checks.DefaultPortalProbes {
		host := strings.TrimPrefix(p.URL, "http://")
		host, _, _ = strings.Cut(host, "/")
		portal = append(portal, host)
	}
	for _, s := range checks.DefaultSTUNServers {
		host, _, _ := strings.Cut(s.Addr, ":")
		stun = append(stun, host)
	}
	h := newHelp(w)
	h.blank()
	h.para(`transmog contacts only what a check needs, and only while it runs. It has no telemetry, no crash reports and no update check. Nothing about you or this machine is sent: the services below see a request arrive, and answer with the address it came from.`)
	h.head("On every run")
	h.rows([][2]string{
		{"Login page", strings.Join(portal, ", ") + ": one plain HTTP request each, to see whether a Wi-Fi login page is in the way"},
		{"Public IP", hosts(def.Egress.ObserversV4) + ": one HTTPS request each. They answer with the address your traffic arrives from"},
		{"IPv6", hosts(def.Egress.ObserversV6) + ": the same over IPv6, only when there is an IPv6 route"},
		{"Public IP for UDP", strings.Join(stun, ", ") + ": one small UDP question each (STUN), for the same answer"},
		{"DNS resolver", checks.WhoamiName + ": one lookup through your own resolver. The answer names the resolver that asked"},
	})
	h.head("Only when you ask")
	rows := [][2]string{
		{"run --speed", strings.TrimPrefix(def.Speed.URL, "https://") + ": downloads and uploads for about 15 seconds, 50 to 150 MB"},
	}
	if here == checks.ScopeComputer {
		rows = append(rows,
			[2]string{"dns.expect_filtered", "Lookups of " + strings.Join(def.DNS.AdDomains, ", ") + ", " + def.DNS.ControlDomain + " and iCloud Private Relay's two names, through your own resolver"},
			[2]string{"setup", "The Public IP and DNS resolver requests above, once, before it asks anything"},
		)
	}
	h.rows(rows)
	h.blank()
	h.para(privacyClose[here])
}

// setupAnswersBlock closes the help of `setup` on a computer.
func setupAnswersBlock(w io.Writer) {
	h := newHelp(w)
	h.head("At each question")
	h.rows([][2]string{
		{"y", "Approve what is shown"},
		{"e", "Type an address yourself"},
		{"s", "Skip: nothing changes for that question"},
		{"?", "Explain how to decide"},
	})
	h.blank()
	h.para("Run it again when your VPN or its address changes: it shows what is approved and changes only what you change. " +
		"It never offers an exit address for approval while your traffic is not going into a tunnel.")
}

// exitCodesBlock closes the help of `run`.
func exitCodesBlock(w io.Writer) {
	h := newHelp(w)
	h.blank()
	h.line(h.s.Title("Exit codes") + "                           " + h.s.Faint("More: transmog help scripts"))
	h.line("  0  Green: protected, or nothing to   3  Amber: not verified, or")
	h.line("     protect and nothing wrong            protected with warnings")
	h.line("  1  Red: not protected                2  Could not run")
}
