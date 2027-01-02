package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// What is expected of the tunnel on a computer, resolved on every run. The
// first rule that matches wins, in the order of the plan's table
// (docs/plan-wider-audience.md, section 3.3, "What is expected"):
//
//  1. what the person said, in the settings or with --expect: home means a
//     tunnel must be up, none and direct mean no tunnel should carry this
//     computer's traffic;
//  3. the default route leads into a tunnel: it is in use, so it is judged;
//  4. no tunnel on the default route, but an exit is approved: the tunnel
//     is off. A tunnel that is off while the settings describe one is
//     never "no tunnel expected", or turning the VPN off would read green;
//  5. otherwise no tunnel is expected.
//
// Rule 2 (Tailscale's own answer) is not built yet. A default route that
// cannot be classified, or is split, fits none of the automatic rules: it
// is neither "a tunnel" nor "no tunnel".
func TestResolveComputer(t *testing.T) {
	var (
		tunnel  = checks.Route{V4: checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}, V6: checks.Hop{State: checks.RouteNone}}
		wifi    = checks.Route{V4: checks.Hop{State: checks.RouteDirect, Interface: "en0", Link: platform.KindWiFi}, V6: checks.Hop{State: checks.RouteNone}}
		unknown = checks.Route{V4: checks.Hop{State: checks.RouteUnknown, Interface: "ppp0"}, V6: checks.Hop{State: checks.RouteNone}}
		split   = checks.Route{V4: checks.Hop{State: checks.RouteSplit, Interface: "utun4", Also: "en0"}, V6: checks.Hop{State: checks.RouteNone}}

		auto = checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
		said = func(p config.Profile, source string) checks.ExpectedProfile {
			return checks.ExpectedProfile{Profile: p, Source: source}
		}
	)
	tests := []struct {
		row     string // the row of the plan's table, or "-" for a route that fits none
		name    string
		base    checks.ExpectedProfile
		route   checks.Route
		pinned  bool
		want    string
		profile config.Profile // the report's expected_egress word
	}{
		// Row 1: what the person said wins over everything the run sees.
		{"1", "home in the settings, the tunnel is up", said(config.ProfileHome, "config"), tunnel, true, checks.ExpectRequired, config.ProfileHome},
		{"1", "home in the settings, the tunnel is down", said(config.ProfileHome, "config"), wifi, true, checks.ExpectRequired, config.ProfileHome},
		{"1", "home in the settings, nothing approved", said(config.ProfileHome, "config"), wifi, false, checks.ExpectRequired, config.ProfileHome},
		{"1", "--expect home, the route cannot be classified", said(config.ProfileHome, "flag"), unknown, false, checks.ExpectRequired, config.ProfileHome},
		{"1", "--expect home, the route is split", said(config.ProfileHome, "flag"), split, true, checks.ExpectRequired, config.ProfileHome},
		{"1", "none in the settings, no tunnel", said(config.ProfileNone, "config"), wifi, false, checks.ExpectNone, config.ProfileNone},
		{"1", "none in the settings, though an exit is approved", said(config.ProfileNone, "config"), wifi, true, checks.ExpectNone, config.ProfileNone},
		{"1", "none in the settings, though a tunnel carries the traffic", said(config.ProfileNone, "config"), tunnel, true, checks.ExpectNone, config.ProfileNone},
		{"1", "--expect none, the route cannot be classified", said(config.ProfileNone, "flag"), unknown, false, checks.ExpectNone, config.ProfileNone},
		{"1", "direct means the same as none here", said(config.ProfileDirect, "config"), wifi, true, checks.ExpectNone, config.ProfileDirect},
		{"1", "--expect direct, though a tunnel carries the traffic", said(config.ProfileDirect, "flag"), tunnel, false, checks.ExpectNone, config.ProfileDirect},
		// Row 3: nothing said, and the default route leads into a tunnel.
		{"3", "a tunnel in use, an exit approved", auto, tunnel, true, checks.ExpectInUse, config.ProfileHome},
		{"3", "a tunnel in use, nothing approved", auto, tunnel, false, checks.ExpectInUse, config.ProfileHome},
		// Row 4: nothing said, no tunnel, but an exit is approved.
		{"4", "no tunnel, an exit approved: the tunnel is off", auto, wifi, true, checks.ExpectOff, config.ProfileDirect},
		// Row 5: nothing said, no tunnel, nothing approved.
		{"5", "no tunnel, nothing approved", auto, wifi, false, checks.ExpectNone, config.ProfileNone},
		// The route cannot be classified, so no automatic rule fits.
		{"-", "an interface that cannot be classified", auto, unknown, false, checks.ExpectUnknown, config.ProfileUnset},
		{"-", "an interface that cannot be classified, an exit approved", auto, unknown, true, checks.ExpectUnknown, config.ProfileUnset},
		{"-", "a split route", auto, split, false, checks.ExpectUnknown, config.ProfileUnset},
		{"-", "a split route, an exit approved", auto, split, true, checks.ExpectUnknown, config.ProfileUnset},
	}
	for _, tt := range tests {
		name := "row " + tt.row + ", " + tt.name
		got := ResolveComputer(tt.base, tt.route, tt.pinned)
		if got.State != tt.want || got.Profile != tt.profile {
			t.Errorf("%s: expected %q (reported as %q), want %q (%q)", name, got.State, got.Profile, tt.want, tt.profile)
		}
		// The report says where the expectation came from: the person's own
		// word keeps its source, and anything worked out says "auto".
		switch {
		case tt.base.Profile != config.ProfileUnset && got.Source != tt.base.Source:
			t.Errorf("%s: source %q, want %q", name, got.Source, tt.base.Source)
		case tt.base.Profile == config.ProfileUnset && !strings.HasPrefix(got.Source, "auto"):
			t.Errorf("%s: source %q, want it to say it was worked out (auto)", name, got.Source)
		}
		// What was worked out is reported in the words the report already
		// uses (home, direct, none), the same way everywhere.
		if tt.base.Profile == config.ProfileUnset && got.Profile != checks.ComputerProfile(got.State) {
			t.Errorf("%s: reported as %q, but %q reads %q elsewhere", name, got.Profile, got.State, checks.ComputerProfile(got.State))
		}
	}

	// A tunnel in use names its interface in the source, so the report
	// shows which tunnel was judged.
	if got := ResolveComputer(auto, tunnel, true); !strings.Contains(got.Source, "utun4") {
		t.Errorf("a tunnel in use: source %q does not name the tunnel", got.Source)
	}
}

// idsOf lists the IDs of checks, in order.
func idsOf(list []checks.Check) []string {
	ids := make([]string, len(list))
	for i, c := range list {
		ids[i] = c.Info().ID
	}
	return ids
}

// The rows of a computer's report. A computer judged on its own gets the
// default-route row, the three public-address rows, the resolver row and
// the clock, and nothing that judges a travel router, its LAN or a
// tailnet. The ad-blocking and Private Relay rows appear only when the
// settings say DNS is meant to be filtered (dns.expect_filtered): most
// computers have no filtering to check.
//
// Every row is declared for a computer. A check left with the router's
// scope would be skipped on a computer without a word.
func TestComputerCheckList(t *testing.T) {
	route := checks.Route{V4: checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}, V6: checks.Hop{State: checks.RouteNone}}
	filtered, err := config.Parse([]byte(`{"dns": {"expect_filtered": true}}`))
	if err != nil {
		t.Fatal(err)
	}
	always := []string{"tunnel-route", "egress-ipv4", "egress-udp", "egress-ipv6", "dns-resolver", "clock"}
	cases := []struct {
		name string
		cfg  *config.Config
		want []string
	}{
		{"no settings", config.Default(), always},
		{"DNS is meant to be filtered", filtered, append(slices.Clone(always), "dns-sinkhole", "private-relay")},
	}
	for _, c := range cases {
		list := computerChecks(c.cfg, route, &checks.Paths{}, checks.ExpectInUse)
		got, want := idsOf(list), slices.Clone(c.want)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the rows are %v, want %v", c.name, got, want)
		}
		for _, check := range list {
			if info := check.Info(); info.Scope != checks.ScopeComputer {
				t.Errorf("%s: %s is declared for %q, so it would be skipped on a computer", c.name, info.ID, info.Scope)
			}
		}
	}

	// The clock stays a health row, and the rows that ask the internet
	// still say so: that is what lets a run behind a login page skip them
	// at once.
	for _, check := range computerChecks(filtered, route, &checks.Paths{}, checks.ExpectInUse) {
		info := check.Info()
		switch info.ID {
		case "tunnel-route":
			if info.Needs == checks.NeedsInternet {
				t.Error("tunnel-route reads the routing table and must not wait for the internet")
			}
		case "clock", "dns-sinkhole", "private-relay":
			if info.Impact != checks.Health || info.Needs != checks.NeedsInternet {
				t.Errorf("%s: impact %q, needs %q, want a health row that needs the internet", info.ID, info.Impact, info.Needs)
			}
		default:
			if info.Impact == checks.Health || info.Needs != checks.NeedsInternet {
				t.Errorf("%s: impact %q, needs %q, want a protection row that needs the internet", info.ID, info.Impact, info.Needs)
			}
		}
	}

	// The login-page probe that runs first is a computer's row too.
	for _, r := range []checks.Route{route, {V4: checks.Hop{State: checks.RouteDirect, Interface: "en0", Link: platform.KindWiFi}}} {
		if info := computerPortal(r).Info(); info.ID != "captive-portal" || info.Scope != checks.ScopeComputer {
			t.Errorf("the login-page probe with the route %s: %+v", r.V4.State, info)
		}
	}
}

// When an answer turned out to have left by another interface than the
// tunnel's, the finished report is rewritten to say "split" in one voice:
// its route, what is expected of the tunnel, and the route's own row. The
// headline then is "Not verified", never "Protected", though every
// public-address row named the approved address.
func TestSplitRouteRewritesTheReport(t *testing.T) {
	tunnel := checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}
	route := checks.Route{V4: tunnel, V6: checks.Hop{State: checks.RouteNone}}
	auto := checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}

	// One answer left from an address that Wi-Fi holds.
	wifi := netip.MustParseAddr("10.20.0.57")
	paths := &checks.Paths{Interface: func(a netip.Addr) string {
		if a == wifi {
			return "en0"
		}
		return ""
	}}
	paths.Confirm(tunnel, []checks.Observation{{Operator: "a", Addr: netip.MustParseAddr("203.0.113.7"), Local: wifi}}, false)
	confirmed, changed := paths.Route(route)
	if !changed {
		t.Fatal("the stray answer was not recorded")
	}

	expect := ResolveComputer(auto, route, true)
	pass := func(id, value string) checks.Result {
		return checks.Result{ID: id, Scope: checks.ScopeComputer, Status: checks.Pass, Value: value}
	}
	report := checks.Report{
		Tool: "transmog", Scope: checks.ScopeComputer, ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
		Computer: &checks.Computer{Route: route, Expect: expect.State, Approved: []string{"203.0.113.7"}, Pinned: true},
		Results: []checks.Result{
			pass("captive-portal", "none"), pass(checks.TunnelRouteID, "into a tunnel (utun4)"),
			pass("egress-ipv4", "203.0.113.7, approved"), pass("egress-udp", "203.0.113.7"),
			pass("egress-ipv6", "no IPv6 route"), pass("dns-resolver", "198.51.100.53, approved"), pass("clock", "in sync"),
		},
	}
	if v := report.Verdict(); v.Code != "protected" {
		t.Fatalf("before: %q (%s), want protected", v.Title, v.Code)
	}

	splitRoute(&report, auto, confirmed, true)

	if got := report.Computer.Route.V4; got.State != checks.RouteSplit || got.Also != "en0" {
		t.Errorf("the report's route is %+v, want split with en0", got)
	}
	if report.Computer.Expect != checks.ExpectUnknown || report.ExpectedEgress != "unset" {
		t.Errorf("what is expected is %q (%q), want unknown (unset)", report.Computer.Expect, report.ExpectedEgress)
	}
	for _, r := range report.Results {
		if r.ID == checks.TunnelRouteID && (r.Status != checks.Warn || !strings.Contains(r.Value, "split") || !strings.Contains(r.Detail, "reached another way")) {
			t.Errorf("the route's row is %s %q (%s), want a warning that says split and why", r.Status, r.Value, r.Detail)
		}
	}
	if v := report.Verdict(); v.Code != "route-unknown" || v.Status != checks.Warn || !strings.Contains(v.Sentence, "en0") {
		t.Errorf("after: %s %q (%s): %q, want warn (route-unknown) naming en0", v.Status, v.Title, v.Code, v.Sentence)
	}

	// What the person said still wins: a tunnel that must be up.
	home := checks.ExpectedProfile{Profile: config.ProfileHome, Source: "config"}
	splitRoute(&report, home, confirmed, true)
	if report.Computer.Expect != checks.ExpectRequired || report.ExpectedEgress != "home" {
		t.Errorf("with expected_egress home: %q (%q)", report.Computer.Expect, report.ExpectedEgress)
	}
}

// Every public-address row of a run is given the same Paths, or a row
// could pass on the routing table alone.
func TestEveryExitRowIsTiedToTheTunnel(t *testing.T) {
	paths := &checks.Paths{}
	route := checks.Route{V4: checks.Hop{State: checks.RouteTunnel, Interface: "utun4"}, V6: checks.Hop{State: checks.RouteNone}}
	tied := 0
	for _, c := range computerRows(config.Default(), route, paths, checks.ExpectInUse) {
		switch c := c.(type) {
		case checks.ExitV4:
			if c.Paths == paths {
				tied++
			}
		case checks.ExitUDP:
			if c.Paths == paths {
				tied++
			}
		case checks.ExitV6:
			if c.Paths == paths {
				tied++
			}
		}
	}
	if tied != 3 {
		t.Errorf("%d of the 3 public-address rows are tied to the tunnel", tied)
	}
}
