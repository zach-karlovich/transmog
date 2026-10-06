package ui

import (
	"bytes"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/zach-karlovich/transmog/internal/checks"
)

func sampleReport() checks.Report {
	results := []checks.Result{
		{ID: "on-router", Category: "network", Status: checks.Pass, Value: "192.168.8.1 via en0",
			Detail: "the default gateway is the router (IP and MAC match)"},
		{ID: "egress-ipv4", Category: "egress", Status: checks.Pass, Value: "203.0.113.7",
			Detail: "traffic exits through home (the exit node); observers: www.cloudflare.com: 203.0.113.7, api.ipify.org: 203.0.113.7"},
		{ID: "dns-resolver", Category: "dns", Status: checks.Fail, Value: "198.51.100.1", Expected: "74.63.16.0/20",
			Detail: "upstream resolver is not an expected one: DNS may be answered by the local network's resolver. If this resolver is legitimate, add its range to dns.resolver_cidrs"},
		{ID: "nas-ping", Category: "tailnet", Status: checks.Skip, Detail: "nas.host not configured"},
		{ID: "acl-blocked", Category: "tailnet", Status: checks.Warn, Value: "5/6 blocked", Expected: "6/6 blocked",
			Detail: "100.64.0.1:22 blocked; 100.64.0.1:445 refused: the host answered, so the ACL permits this port"},
	}
	return checks.Report{
		Version: "test", StartedAt: time.Date(2026, 9, 23, 18, 0, 0, 0, time.UTC), Scope: checks.ScopeClient,
		ExpectedEgress: "home", ExpectedSource: "config", Results: results, Summary: checks.Summary(results),
	}
}

func render(t *testing.T, term Term, opt Options) string {
	t.Helper()
	var buf bytes.Buffer
	if err := Render(&buf, term, sampleReport(), opt); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestRenderPlainHasNoColorCodes(t *testing.T) {
	out := render(t, Term{Width: 80}, Options{})
	if strings.Contains(out, "\x1b[") {
		t.Fatal("plain output must not contain ANSI escapes")
	}
	for _, want := range []string{
		"THIS DEVICE", "PUBLIC IP AND LEAKS", "DNS", "HOME OVER TAILSCALE", // grouped sections
		"✓  on-router", "✗  dns-resolver", "!  acl-blocked", "–  nas-ping",
		"expected: 74.63.16.0/20", // failures show what a pass needs
		"2 passed", "1 warning", "1 failed", "1 skipped",
		"Not fully protected: dns-resolver",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestRenderRespectsWidth(t *testing.T) {
	for _, width := range []int{50, 80, 120} {
		out := render(t, Term{Width: width}, Options{Verbose: true})
		for _, line := range strings.Split(out, "\n") {
			if n := utf8.RuneCountInString(line); n > width {
				t.Errorf("width %d: line is %d runes: %q", width, n, line)
			}
		}
	}
}

func TestRenderColorWhenEnabled(t *testing.T) {
	out := render(t, Term{Width: 80, Color: true}, Options{})
	if !strings.Contains(out, red) || !strings.Contains(out, green) {
		t.Fatal("colored output should use status colors")
	}
}

// Passing checks are one line (their value) by default; detail needs -v.
func TestPassDetailIsConciseUnlessVerbose(t *testing.T) {
	short := render(t, Term{Width: 100}, Options{})
	if strings.Contains(short, "observers:") || strings.Contains(short, "traffic exits through home") {
		t.Error("passing check should show only its value by default")
	}
	if !strings.Contains(short, "egress-ipv4   203.0.113.7") {
		t.Error("passing check should keep its value")
	}
	long := render(t, Term{Width: 100}, Options{Verbose: true})
	if !strings.Contains(long, "observers:") || !strings.Contains(long, "traffic exits through home") {
		t.Error("verbose should show all detail")
	}
}

// Checks that only apply elsewhere are hidden unless verbose.
func TestOutOfScopeSkipsHidden(t *testing.T) {
	r := sampleReport()
	r.Results = append(r.Results, checks.Result{ID: "fail-closed", Category: "egress", Status: checks.Skip,
		Detail: "valid on router only; running as client"})
	var b strings.Builder
	if err := Render(&b, Term{Width: 100}, r, Options{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "fail-closed") {
		t.Error("out-of-scope skip should be hidden")
	}
	b.Reset()
	_ = Render(&b, Term{Width: 100}, r, Options{Verbose: true})
	if !strings.Contains(b.String(), "fail-closed") {
		t.Error("verbose should list it")
	}
}

// Problem checks always show every clause, each on its own line.
func TestProblemDetailSplitsClauses(t *testing.T) {
	out := render(t, Term{Width: 100}, Options{})
	a := strings.Index(out, "100.64.0.1:22 blocked")
	b := strings.Index(out, "100.64.0.1:445 refused")
	if a < 0 || b < 0 || !strings.Contains(out[a:b], "\n") {
		t.Fatalf("clauses should be on separate lines:\n%s", out)
	}
}

func TestWrap(t *testing.T) {
	tests := []struct {
		in    string
		width int
		want  []string
	}{
		{"one two three", 7, []string{"one two", "three"}},
		{"short", 20, []string{"short"}},
		{"", 10, nil},
		{"abcdefghij", 4, []string{"abcd", "efgh", "ij"}}, // hard split of a long word
		{"a abcdefgh", 4, []string{"a", "abcd", "efgh"}},
	}
	for _, tt := range tests {
		got := wrap(tt.in, tt.width)
		if strings.Join(got, "|") != strings.Join(tt.want, "|") {
			t.Errorf("wrap(%q, %d) = %q, want %q", tt.in, tt.width, got, tt.want)
		}
	}
}

func TestSplitClausesKeepsParentheses(t *testing.T) {
	got := splitClauses("uses the LAN (a: en0; b: none); note: x")
	if len(got) != 2 || got[0] != "uses the LAN (a: en0; b: none)" || got[1] != "note: x" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 4); got != "abc…" {
		t.Errorf("got %q", got)
	}
	if got := truncate("abc", 4); got != "abc" {
		t.Errorf("got %q", got)
	}
}

func TestDetectNonTerminalIsPlain(t *testing.T) {
	term := Detect(&bytes.Buffer{})
	if term.Interactive || term.Color {
		t.Fatalf("a buffer is not a terminal: %+v", term)
	}
	if term.Width < minWidth || term.Width > maxWidth {
		t.Fatalf("width %d out of bounds", term.Width)
	}
}

// A spinner on a non-terminal must write nothing, so piped output stays clean.
func TestSpinnerSilentWhenNotInteractive(t *testing.T) {
	var buf bytes.Buffer
	s := NewSpinner(&buf, Term{Width: 80})
	s.Start("working")
	s.Set("still working")
	time.Sleep(2 * spinnerTick)
	s.Stop()
	if buf.Len() != 0 {
		t.Fatalf("wrote %q", buf.String())
	}
}

func TestSpinnerDrawsAndClears(t *testing.T) {
	var buf syncBuffer
	s := NewSpinner(&buf, Term{Width: 80, Interactive: true})
	s.Start("running checks")
	time.Sleep(2 * spinnerTick)
	s.Stop()
	out := buf.String()
	if !strings.Contains(out, "running checks") || !strings.HasSuffix(out, clearLine) {
		t.Fatalf("got %q", out)
	}
}
