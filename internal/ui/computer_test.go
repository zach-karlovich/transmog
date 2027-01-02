package ui

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
)

// The screens of a computer judged on its own are pinned whole, at 80
// columns: they are what a person reads, so a change to any word or space
// of them should be a decision, not a side effect.

var (
	tunnel = checks.Route{V4: checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}, V6: checks.Hop{State: checks.RouteNone}}
	wifi   = checks.Route{V4: checks.Hop{State: checks.RouteDirect, Interface: "en0", Link: "wifi"}, V6: checks.Hop{State: checks.RouteNone}}
)

func computerReport(c checks.Computer, results ...checks.Result) checks.Report {
	all := append([]checks.Result{{ID: "captive-portal", Status: checks.Pass, Value: "no portal"}}, results...)
	all = append(all, checks.Result{ID: "clock", Status: checks.Pass, Value: "in sync", Impact: checks.Health})
	return checks.Report{
		Version: "0.4.0", StartedAt: time.Date(2027, 1, 1, 9, 15, 0, 0, time.UTC), DurationMS: 4200, Scope: checks.ScopeComputer,
		ExpectedEgress: "home", ExpectedSource: "auto: the default route leads into a tunnel (utun4)",
		Results: all, Summary: checks.Summary(all), Computer: &c,
	}
}

func protectedReport() checks.Report {
	return computerReport(
		checks.Computer{Route: tunnel, Expect: checks.ExpectInUse, Approved: []string{"203.0.113.7"}, Pinned: true},
		checks.Result{ID: "tunnel-route", Status: checks.Pass, Value: "into a tunnel (utun4)", Expected: "into a tunnel"},
		checks.Result{ID: "egress-ipv4", Status: checks.Pass, Value: "203.0.113.7, approved"},
		checks.Result{ID: "egress-udp", Status: checks.Pass, Value: "203.0.113.7"},
		checks.Result{ID: "egress-ipv6", Status: checks.Pass, Value: "no IPv6 route"},
		checks.Result{ID: "dns-resolver", Status: checks.Pass, Value: "198.51.100.53, approved"},
	)
}

func vpnOffReport() checks.Report {
	return computerReport(
		checks.Computer{Route: wifi, Expect: checks.ExpectOff, Approved: []string{"203.0.113.7"}, Pinned: true},
		checks.Result{ID: "tunnel-route", Status: checks.Warn, Value: "through Wi-Fi (en0), not into a tunnel", Expected: "into a tunnel"},
		checks.Result{ID: "egress-ipv4", Status: checks.Warn, Value: "198.51.100.24, approved is 203.0.113.7"},
		checks.Result{ID: "egress-udp", Status: checks.Warn, Value: "198.51.100.24, approved is 203.0.113.7"},
		checks.Result{ID: "egress-ipv6", Status: checks.Pass, Value: "no IPv6 route"},
		checks.Result{ID: "dns-resolver", Status: checks.Pass, Value: "198.51.100.53, approved"},
	)
}

func notSetUpReport() checks.Report {
	return computerReport(
		checks.Computer{Route: tunnel, Expect: checks.ExpectInUse},
		checks.Result{ID: "tunnel-route", Status: checks.Pass, Value: "into a tunnel (utun4)", Expected: "into a tunnel"},
		checks.Result{ID: "egress-ipv4", Status: checks.Warn, Value: "203.0.113.7, nothing approved yet"},
		checks.Result{ID: "egress-udp", Status: checks.Warn, Value: "203.0.113.7, nothing approved yet"},
		checks.Result{ID: "egress-ipv6", Status: checks.Pass, Value: "no IPv6 route"},
		checks.Result{ID: "dns-resolver", Status: checks.Warn, Value: "198.51.100.53, nothing approved yet"},
	)
}

func renderComputer(t *testing.T, r checks.Report, term Term, opt Options) string {
	t.Helper()
	var buf bytes.Buffer
	if err := RenderComputer(&buf, term, r, opt); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// at is the report's start as the footer shows it, in this machine's zone.
func at(r checks.Report) string { return r.StartedAt.Local().Format("15:04") }

func TestComputerScreens(t *testing.T) {
	cases := []struct {
		name   string
		report checks.Report
		want   string
	}{
		{"protected", protectedReport(), `
  ✓ Protected

  Traffic that follows this computer's default route goes into a tunnel and
  comes out at 203.0.113.7, the address you approved.

    ✓  Wi-Fi login page     none
    ✓  Default route        into a tunnel (utun4)
    ✓  Public IP            203.0.113.7, approved
    ✓  Public IP for UDP    203.0.113.7
    ✓  IPv6                 no IPv6 route
    ✓  DNS resolver         198.51.100.53, approved
    ✓  Clock                correct

  Not checked: apps set to bypass the VPN, and what happens if the tunnel
  drops.

  transmog 0.4.0  ·  this computer  ·  7 checks in 4 s  ·  TIME
`},
		{"the VPN is off", vpnOffReport(), `
  ! Not protected: default route is not tunneled

  Your traffic leaves through Wi-Fi (en0) and comes out at 198.51.100.24. If
  you turned the VPN off on purpose, this is what to expect.

    ✓  Wi-Fi login page     none
    !  Default route        through Wi-Fi (en0), not into a tunnel
    !  Public IP            198.51.100.24, approved is 203.0.113.7
    !  Public IP for UDP    198.51.100.24, approved is 203.0.113.7
    ✓  IPv6                 no IPv6 route
    ✓  DNS resolver         198.51.100.53, approved
    ✓  Clock                correct

  What to do
    Turn the VPN on, then run "transmog run" again.
    More about this result: transmog help untunneled

  transmog 0.4.0  ·  this computer  ·  7 checks in 4 s  ·  TIME
`},
		{"not set up yet", notSetUpReport(), `
  ! Not verified: no exit address approved yet

  Your traffic goes into a tunnel (utun4) and comes out at 203.0.113.7.
  transmog calls that protected only after you approve the address in setup.

    ✓  Wi-Fi login page     none
    ✓  Default route        into a tunnel (utun4)
    !  Public IP            203.0.113.7, nothing approved yet
    !  Public IP for UDP    203.0.113.7, nothing approved yet
    ✓  IPv6                 no IPv6 route
    !  DNS resolver         198.51.100.53, nothing approved yet
    ✓  Clock                correct

  What to do
    Run "transmog setup". It shows you this address and asks whether to
    approve it: two questions, about a minute.
    More about this result: transmog help exit-unpinned

  transmog 0.4.0  ·  this computer  ·  7 checks in 4 s  ·  TIME
`},
	}
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*m`)
	for _, c := range cases {
		want := strings.ReplaceAll(c.want, "TIME", at(c.report))
		plain := renderComputer(t, c.report, Term{Width: 80}, Options{})
		if plain != want {
			t.Errorf("%s:\ngot:\n%s\nwant:\n%s", c.name, plain, want)
		}
		// One screen: 24 lines of 80 columns.
		lines := strings.Split(strings.TrimRight(plain, "\n"), "\n")
		if len(lines) > 24 {
			t.Errorf("%s: %d lines, more than one screen", c.name, len(lines))
		}
		for _, l := range lines {
			if utf8.RuneCountInString(l) > 80 {
				t.Errorf("%s: a line passes 80 columns: %q", c.name, l)
			}
		}
		// Color adds color and nothing else: no word, mark or space of the
		// screen depends on it.
		colored := renderComputer(t, c.report, Term{Width: 80, Color: true}, Options{})
		if !strings.Contains(colored, "\x1b[") {
			t.Errorf("%s: a color terminal got no color", c.name)
		}
		if stripped := ansi.ReplaceAllString(colored, ""); stripped != plain {
			t.Errorf("%s: with the color codes removed, the colored screen differs from the plain one:\n%s", c.name, stripped)
		}
	}
}

// -q is for scripts and status bars: the headline alone, on one line.
func TestComputerQuiet(t *testing.T) {
	if got := renderComputer(t, protectedReport(), Term{Width: 80, Color: true}, Options{Quiet: true}); got != "Protected\n" {
		t.Errorf("got %q", got)
	}
	if got := renderComputer(t, vpnOffReport(), Term{Width: 80}, Options{Quiet: true}); got != "Not protected: default route is not tunneled\n" {
		t.Errorf("got %q", got)
	}
}

// A row that is not a pass says what was seen and what was expected. The
// rows a computer has of its own say both in their value; a row shared with
// the router gets a line for what a pass needs.
func TestComputerProblemRowSaysWhatWasExpected(t *testing.T) {
	r := protectedReport()
	r.Results[len(r.Results)-1] = checks.Result{ID: "clock", Status: checks.Warn, Value: "4m fast", Expected: "within 1 minute", Impact: checks.Health}
	out := renderComputer(t, r, Term{Width: 80}, Options{})
	if !strings.Contains(out, "    !  Clock                4m fast\n                            expected: within 1 minute\n") {
		t.Errorf("the clock row should say what was expected:\n%s", out)
	}
	if strings.Contains(renderComputer(t, protectedReport(), Term{Width: 80}, Options{}), "expected:") {
		t.Error("a screen with nothing wrong should have no \"expected\" lines")
	}
}

// -v adds each row's internal name, which "transmog help checks" and the
// JSON use, every detail, and why this mode was chosen.
func TestComputerVerbose(t *testing.T) {
	r := protectedReport()
	r.Results[1].Detail = "read from this computer's routing table; nothing is sent over the network for it"
	out := renderComputer(t, r, Term{Width: 80}, Options{Verbose: true, ModeWhy: "the settings name no travel router"})
	for _, want := range []string{
		"[tunnel-route]", "[egress-ipv4]", "[clock]",
		"read from this computer's routing table",
		"expected: into a tunnel",
		"Judged as a computer of its own: the settings name no travel router.",
		"Tunnel: in use, so it is judged (auto: the default route leads into a tunnel",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("-v lacks %q:\n%s", want, out)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(l) > 80 {
			t.Errorf("a line passes 80 columns: %q", l)
		}
	}
}

// A run names the settings file it read when that is not the person's own,
// and a row that was not checked says why.
func TestComputerSettingsNoteAndSkippedRow(t *testing.T) {
	r := protectedReport()
	r.Results[3] = checks.Result{ID: "egress-udp", Status: checks.Skip, Detail: "no internet"}
	out := renderComputer(t, r, Term{Width: 80}, Options{SettingsNote: "settings: config.local.json"})
	if !strings.HasSuffix(out, "\n  settings: config.local.json\n") {
		t.Errorf("the settings file should be the last line:\n%s", out)
	}
	if !strings.Contains(out, "    ·  Public IP for UDP    not checked: no internet\n") {
		t.Errorf("a skipped row should say why:\n%s", out)
	}
}

// Settings that do not load are shown on the screen, since the defaults
// were used and the result would otherwise mislead.
func TestComputerShowsSettingsProblems(t *testing.T) {
	r := notSetUpReport()
	r.ConfigErrors = []string{`exit_ips "10.20.0.5": must be a public address, not a private, tailnet or reserved one`}
	out := renderComputer(t, r, Term{Width: 80}, Options{})
	if !strings.Contains(out, "Settings problem, so the defaults were used: exit_ips") {
		t.Errorf("the settings problem is missing:\n%s", out)
	}
}
