package checks

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The routes a computer's report can carry.
var (
	routeTunnel  = Route{V4: hopTunnel, V6: hopNone}
	routeWiFi    = Route{V4: hopWiFi, V6: hopNone}
	routeUnknown = Route{V4: hopUnknown, V6: hopNone}
	routeSplit   = Route{V4: hopSplit, V6: hopNone}
	routeNone    = Route{V4: hopNone, V6: hopNone}
)

// row is one row of a computer's report, written by hand.
func row(id string, status Status, value string) Result {
	return Result{ID: id, Scope: ScopeComputer, Status: status, Value: value}
}

// asRow is a row as a check itself reported it.
func asRow(id string, o Outcome) Result {
	return Result{ID: id, Scope: ScopeComputer, Status: o.Status, Value: o.Value, Expected: o.Expected, Detail: o.Detail, Fix: o.Fix}
}

// greenRows is a run where everything is confirmed: the default route
// leads into a tunnel, TCP and UDP come out at the approved address, there
// is no IPv6 route, and an approved resolver answers.
func greenRows() []Result {
	clock := row("clock", Pass, "in sync")
	clock.Impact = Health
	return []Result{
		row("captive-portal", Pass, "no portal"),
		row(TunnelRouteID, Pass, "into a tunnel (utun4)"),
		row("egress-ipv4", Pass, "203.0.113.7, approved"),
		row("egress-udp", Pass, "203.0.113.7"),
		row("egress-ipv6", Pass, "no IPv6 route"),
		row("dns-resolver", Pass, "198.51.100.20, approved"),
		clock,
	}
}

// but is rows with some of them changed: a row with the same ID is
// replaced, any other is added at the end.
func but(rows []Result, changed ...Result) []Result {
	out := slices.Clone(rows)
	for _, c := range changed {
		if i := slices.IndexFunc(out, func(r Result) bool { return r.ID == c.ID }); i >= 0 {
			out[i] = c
		} else {
			out = append(out, c)
		}
	}
	return out
}

// without is rows with one of them left out.
func without(rows []Result, id string) []Result {
	return slices.DeleteFunc(slices.Clone(rows), func(r Result) bool { return r.ID == id })
}

// computerRun is a report from computer mode: the route, what is expected
// of the tunnel, whether an IPv4 exit is approved, and the rows.
func computerRun(route Route, expect string, pinned bool, rows []Result) Report {
	c := &Computer{Route: route, Expect: expect, Pinned: pinned}
	if pinned {
		c.Approved = []string{"203.0.113.7"}
	}
	return Report{Tool: "transmog", Scope: ScopeComputer, ExpectedEgress: string(ComputerProfile(expect)),
		ExpectedSource: "auto", Computer: c, Results: rows}
}

// said is a report whose expectation a person set, in the settings
// ("config") or with --expect ("flag").
func said(r Report, word, source string) Report {
	r.ExpectedEgress, r.ExpectedSource = word, source
	return r
}

// The rows of runs that are not green, as the checks word them.
var (
	offRows = but(greenRows(),
		row(TunnelRouteID, Warn, "through Wi-Fi (en0), not into a tunnel"),
		row("egress-ipv4", Warn, "198.51.100.9, approved is 203.0.113.7"),
		row("egress-udp", Warn, "198.51.100.9, approved is 203.0.113.7"))
	noneRows = but(greenRows(),
		row(TunnelRouteID, Pass, "through Wi-Fi (en0), no tunnel expected"),
		row("egress-ipv4", Pass, "198.51.100.9"),
		row("egress-udp", Pass, "198.51.100.9"))
	unknownRows = but(greenRows(),
		row(TunnelRouteID, Warn, "through ppp0, which transmog cannot classify"),
		row("egress-ipv4", Warn, "203.0.113.7, approved, but not through a tunnel"),
		row("egress-udp", Warn, "203.0.113.7, approved, but not through a tunnel"))
	unexpectedRows = but(greenRows(),
		row(TunnelRouteID, Warn, "into a tunnel (utun4), though none is expected"),
		row("egress-ipv4", Warn, "203.0.113.7, through a tunnel that is not expected"),
		row("egress-udp", Warn, "203.0.113.7, through a tunnel that is not expected"))
)

// blockedRows is a run that got no further than the login-page probe:
// portal is what that probe found, and every row that needs the internet
// was skipped.
func blockedRows(portal string) []Result {
	rows := []Result{
		row("captive-portal", Warn, portal),
		row(TunnelRouteID, Pass, "through Wi-Fi (en0), no tunnel expected"),
	}
	for _, id := range []string{"egress-ipv4", "egress-udp", "egress-ipv6", "dns-resolver", "clock"} {
		rows = append(rows, Result{ID: id, Scope: ScopeComputer, Status: Skip, Detail: "no internet"})
	}
	return rows
}

// verdictOf computes the headline of a report and checks what holds for
// every headline in computer mode: it has a code and a sentence; a result
// that is not green ends its "What to do" by naming its help page, and a
// green one asks for nothing; and "Protected" says what was not checked.
func verdictOf(t *testing.T, name string, r Report) Verdict {
	t.Helper()
	v := r.Verdict()
	if v.Code == "" || v.Code != verdictCodes[v.Title] {
		t.Errorf("%s: code %q for the headline %q", name, v.Code, v.Title)
	}
	if v.Sentence == "" {
		t.Errorf("%s: %q has no sentence under it", name, v.Title)
	}
	help := "More about this result: transmog help " + v.Code
	switch {
	case v.Status == Pass && len(v.Todo) != 0:
		t.Errorf("%s: a green result asks for something: %q", name, v.Todo)
	case v.Status != Pass && (len(v.Todo) == 0 || v.Todo[len(v.Todo)-1] != help):
		t.Errorf("%s: what to do is %q, want it to end with %q", name, v.Todo, help)
	}
	for _, line := range v.Todo {
		if strings.TrimSpace(line) == "" {
			t.Errorf("%s: an empty line in what to do: %q", name, v.Todo)
		}
	}
	if v.Title == TitleProtected && v.NotChecked == "" {
		t.Errorf("%s: \"Protected\" does not say what was not checked", name)
	}
	return v
}

// Every headline a computer can get, one case or more for each row of the
// plan's table (docs/plan-wider-audience.md, section 3.3), in its order.
// The titles and codes are written out here on purpose: scripts match the
// codes and people read the titles, so a change to either is a decision.
func TestComputerVerdictRows(t *testing.T) {
	const (
		titleUntunneled = "Not protected: default route is not tunneled"
		titleUnknown    = "Not verified: cannot tell whether the default route is a tunnel"
		titleOtherVPN   = "Not verified: another VPN is in use"
	)
	intoTunnelV6 := Route{V4: hopTunnel, V6: hopTunnel}
	tests := []struct {
		row    string // the row of the plan's table
		name   string
		report Report
		title  string
		code   string
		status Status
	}{
		{"1", "a login page blocks the internet",
			computerRun(routeWiFi, ExpectNone, false, blockedRows(PortalPending)),
			"Not protected yet: captive portal", "portal", Warn},
		{"2", "no internet",
			computerRun(routeWiFi, ExpectNone, false, blockedRows(PortalOffline)),
			"No internet on the uplink", "offline", Warn},
		{"2", "nothing answers through the tunnel",
			computerRun(routeTunnel, ExpectInUse, true, but(blockedRows(PortalTunnel), row(TunnelRouteID, Pass, "into a tunnel (utun4)"))),
			"No internet through the tunnel", "tunnel-no-internet", Warn},
		{"2", "no route to the internet at all, before anything was asked",
			computerRun(routeNone, ExpectNone, false, []Result{row(TunnelRouteID, Warn, "no route to the internet")}),
			"No internet on the uplink", "offline", Warn},
		{"3", "the default route leaves by an interface that cannot be classified",
			computerRun(routeUnknown, ExpectUnknown, true, unknownRows),
			titleUnknown, "route-unknown", Warn},
		{"3", "the default route is split over two interfaces",
			computerRun(routeSplit, ExpectUnknown, true, but(unknownRows, row(TunnelRouteID, Warn, "split: part through utun4, part through en0"))),
			titleUnknown, "route-unknown", Warn},
		{"4", "expected_egress is none, and the default route leads into a tunnel",
			said(computerRun(routeTunnel, ExpectNone, true, unexpectedRows), "none", "config"),
			titleOtherVPN, "other-vpn", Warn},
		{"4", "--expect direct, and the default route leads into a tunnel",
			said(computerRun(routeTunnel, ExpectNone, false, unexpectedRows), "direct", "flag"),
			titleOtherVPN, "other-vpn", Warn},
		{"5", "no tunnel on the default route, and none is expected",
			computerRun(routeWiFi, ExpectNone, false, noneRows),
			"No tunnel on this computer's default route", "no-tunnel-here", Pass},
		{"6", "no tunnel on the default route, and an exit is approved",
			computerRun(routeWiFi, ExpectOff, true, offRows),
			titleUntunneled, "untunneled", Warn},
		{"7", "no tunnel on the default route, and expected_egress is home",
			said(computerRun(routeWiFi, ExpectRequired, true, but(offRows,
				row(TunnelRouteID, Fail, "through Wi-Fi (en0), not into a tunnel"),
				row("egress-ipv4", Fail, "198.51.100.9, approved is 203.0.113.7"))), "home", "config"),
			titleUntunneled, "untunneled", Fail},
		{"8", "a tunnel in use, an exit approved, IPv4 comes out somewhere else",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(),
				row("egress-ipv4", Fail, "198.51.100.9, approved is 203.0.113.7"),
				row("egress-udp", Fail, "198.51.100.9, approved is 203.0.113.7"))),
			"Not protected: exit is not an address you approved", "exit-unapproved", Fail},
		{"9", "a tunnel in use, an exit approved, IPv6 comes out of it at another address",
			computerRun(intoTunnelV6, ExpectInUse, true, but(greenRows(), row("egress-ipv6", Fail, "2001:db8:ffff::9, not an address you approved"))),
			"Not protected: IPv6 exits at an address you did not approve", "ipv6-unapproved", Fail},
		{"9", "a tunnel in use, an exit approved, IPv6 goes around the tunnel",
			computerRun(Route{V4: hopTunnel, V6: hopWiFi}, ExpectInUse, true, but(greenRows(),
				row(TunnelRouteID, Warn, "IPv4 into a tunnel (utun4), IPv6 through Wi-Fi (en0)"),
				row("egress-ipv6", Fail, "2001:db8:ffff::9, around the tunnel"))),
			"Not protected: IPv6 exits at an address you did not approve", "ipv6-unapproved", Fail},
		{"10", "another protection check failed: UDP comes out somewhere else",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-udp", Fail, "198.51.100.9, approved is 203.0.113.7"))),
			"Not fully protected", "failing", Fail},
		{"11", "a tunnel in use and nothing approved",
			computerRun(routeTunnel, ExpectInUse, false, but(greenRows(),
				row("egress-ipv4", Warn, "203.0.113.7, nothing approved yet"),
				row("egress-udp", Warn, "203.0.113.7, nothing approved yet"),
				row("dns-resolver", Warn, "198.51.100.20, nothing approved yet"))),
			"Not verified: no exit address approved yet", "exit-unpinned", Warn},
		{"12", "a tunnel in use, but the services disagree or too few answered",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-ipv4", Warn, egressUndetermined))),
			"Not verified: public IP not proven", "unproven", Warn},
		{"13", "a protection check warned: a resolver that is not approved answers",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("dns-resolver", Warn, "203.0.113.9, approved is 198.51.100.0/24"))),
			"Protected, with warnings", "warnings", Warn},
		{"14", "a tunnel in use, the exit approved and confirmed, no IPv6 route",
			computerRun(routeTunnel, ExpectInUse, true, greenRows()),
			"Protected", "protected", Pass},
		{"14", "the same, with IPv6 into the tunnel and out at an approved address",
			computerRun(intoTunnelV6, ExpectInUse, true, but(greenRows(), row("egress-ipv6", Pass, "2001:db8::7, approved"))),
			"Protected", "protected", Pass},
		{"14", "the same, because expected_egress is home",
			said(computerRun(routeTunnel, ExpectRequired, true, greenRows()), "home", "config"),
			"Protected", "protected", Pass},
	}
	seen := map[string]bool{}
	for _, tt := range tests {
		name := "row " + tt.row + ", " + tt.name
		v := verdictOf(t, name, tt.report)
		if v.Title != tt.title || v.Code != tt.code || v.Status != tt.status {
			t.Errorf("%s: got %s %q (%s), want %s %q (%s)", name, v.Status, v.Title, v.Code, tt.status, tt.title, tt.code)
		}
		seen[tt.code] = true
	}
	// No headline of the table is left without a case.
	for _, code := range []string{"portal", "offline", "tunnel-no-internet", "route-unknown", "other-vpn", "no-tunnel-here",
		"untunneled", "exit-unapproved", "ipv6-unapproved", "failing", "exit-unpinned", "unproven", "warnings", "protected"} {
		if !seen[code] {
			t.Errorf("no case for the headline %q", code)
		}
	}
}

// The first row of the table that matches wins. These are runs that match
// more than one row.
func TestComputerVerdictFirstRowWins(t *testing.T) {
	undetermined := row("egress-ipv4", Warn, egressUndetermined)
	tests := []struct {
		name   string
		report Report
		code   string
	}{
		{"a login page, though the route cannot be classified",
			computerRun(routeUnknown, ExpectUnknown, false, blockedRows(PortalPending)), "portal"},
		{"a login page, though a tunnel must be up and is not",
			said(computerRun(routeWiFi, ExpectRequired, true, but(blockedRows(PortalPending), row(TunnelRouteID, Fail, "through Wi-Fi (en0), not into a tunnel"))), "home", "config"), "portal"},
		{"no internet, though the route cannot be classified",
			computerRun(routeUnknown, ExpectUnknown, false, blockedRows(PortalOffline)), "offline"},
		{"a route that cannot be classified, though none is expected",
			said(computerRun(routeUnknown, ExpectNone, false, unknownRows), "none", "config"), "route-unknown"},
		{"a route that cannot be classified, though a tunnel must be up",
			said(computerRun(routeUnknown, ExpectRequired, true, unknownRows), "home", "config"), "route-unknown"},
		{"a tunnel that is not expected, whatever its exit",
			said(computerRun(routeTunnel, ExpectNone, true, but(unexpectedRows, row("egress-ipv6", Fail, "2001:db8:ffff::9"))), "none", "config"), "other-vpn"},
		{"IPv4 and IPv6 both come out at the wrong place: IPv4 is named",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(),
				row("egress-ipv4", Fail, "198.51.100.9, approved is 203.0.113.7"),
				row("egress-ipv6", Fail, "2001:db8:ffff::9, not an address you approved"))), "exit-unapproved"},
		{"IPv6 at the wrong place and UDP too: IPv6 is named",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(),
				row("egress-udp", Fail, "198.51.100.9, approved is 203.0.113.7"),
				row("egress-ipv6", Fail, "2001:db8:ffff::9, not an address you approved"))), "ipv6-unapproved"},
		{"a failed check comes before \"nothing approved yet\"",
			computerRun(routeTunnel, ExpectInUse, false, but(greenRows(), row("egress-udp", Fail, "no answer"))), "failing"},
		{"nothing approved comes before \"public IP not proven\"",
			computerRun(routeTunnel, ExpectInUse, false, but(greenRows(), undetermined)), "exit-unpinned"},
		{"\"public IP not proven\" comes before other warnings",
			computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), undetermined, row("dns-resolver", Warn, "203.0.113.9, approved is 198.51.100.0/24"))), "unproven"},
	}
	for _, tt := range tests {
		if v := verdictOf(t, tt.name, tt.report); v.Code != tt.code {
			t.Errorf("%s: got %q (%s), want %s", tt.name, v.Title, v.Code, tt.code)
		}
	}
}

// Rows 4, 5 and 6 describe a state (a tunnel nobody expected, no tunnel, a
// tunnel that is off). Each keeps its title and takes the worse status when
// a protection check warned or failed, so a real problem is never hidden
// behind a calm headline. A health problem is not one: it leaves the
// status alone.
func TestComputerVerdictTakesTheWorseStatus(t *testing.T) {
	allPass := func(routeValue string) []Result { return but(greenRows(), row(TunnelRouteID, Pass, routeValue)) }
	states := []struct {
		row    string
		name   string
		report Report
		code   string
		status Status // with every row green
	}{
		{"4", "a tunnel, though none is expected", computerRun(routeTunnel, ExpectNone, false, allPass("into a tunnel (utun4)")), "other-vpn", Warn},
		{"5", "no tunnel, and none expected", computerRun(routeWiFi, ExpectNone, false, allPass("through Wi-Fi (en0), no tunnel expected")), "no-tunnel-here", Pass},
		{"6", "the tunnel is off", computerRun(routeWiFi, ExpectOff, true, allPass("through Wi-Fi (en0)")), "untunneled", Warn},
	}
	clockOff := row("clock", Fail, "2 hours off")
	clockOff.Impact = Health
	for _, s := range states {
		with := func(rows ...Result) Report {
			r := s.report
			r.Results = but(s.report.Results, rows...)
			return r
		}
		cases := []struct {
			name   string
			report Report
			want   Status
		}{
			{"every row green", s.report, s.status},
			{"a protection check warned", with(row("dns-resolver", Warn, "203.0.113.9, nothing approved yet")), Warn},
			{"a protection check failed", with(row("egress-ipv6", Fail, "2001:db8:ffff::9")), Fail},
			{"one warned and one failed", with(row("dns-resolver", Warn, "203.0.113.9"), row("egress-ipv6", Fail, "2001:db8:ffff::9")), Fail},
			{"only a health check failed", with(clockOff), s.status},
		}
		for _, c := range cases {
			name := "row " + s.row + ", " + s.name + ", " + c.name
			v := verdictOf(t, name, c.report)
			if v.Code != s.code || v.Status != c.want {
				t.Errorf("%s: got %s %q (%s), want %s (%s)", name, v.Status, v.Title, v.Code, c.want, s.code)
			}
		}
	}
}

// Row 3 takes the worse status, as rows 4 to 6 do: the router's rule that
// a failed protection check is always red holds on a computer too. When
// transmog cannot tell whether the default route is a tunnel the headline
// is amber by itself, but here a row failed on what was measured, not on
// a guess about the route: expected_egress is home, an exit is approved,
// and two services agree on another address. That is red, and the
// sentence names the row.
func TestRouteUnknownTurnsRedWhenACheckFailed(t *testing.T) {
	for _, route := range []Route{routeUnknown, routeSplit} {
		exit := asRow("egress-ipv4", judgeExit(agreedB, pinA, route.V4, ExpectRequired))
		routeRow := asRow(TunnelRouteID, TunnelRoute{Route: route, Expect: ExpectRequired}.Run(context.Background()))
		r := said(computerRun(route, ExpectRequired, true, but(greenRows(), routeRow, exit)), "home", "config")
		v := verdictOf(t, "route "+route.V4.State, r)
		if v.Code != "route-unknown" || v.Status != Fail || !strings.Contains(v.Sentence, "Failing: Public IP.") {
			t.Errorf("route %s, tunnel required, %q is %s: got %s %q (%s) %q, want fail (route-unknown) naming the row",
				route.V4.State, "egress-ipv4", exit.Status, v.Status, v.Title, v.Code, v.Sentence)
		}
		// With the rows only warning, it stays amber.
		amber := but(greenRows(), routeRow, asRow("egress-ipv4", judgeExit(agreedA, pinA, route.V4, ExpectRequired)))
		if v := verdictOf(t, "route "+route.V4.State+", approved address", said(computerRun(route, ExpectRequired, true, amber), "home", "config")); v.Code != "route-unknown" || v.Status != Warn {
			t.Errorf("route %s, the approved address seen: got %s (%s), want warn (route-unknown)", route.V4.State, v.Status, v.Code)
		}
	}
}

// At home with the VPN off, traffic comes out at the approved address with
// no tunnel at all. An address that matches is not protection, so this is
// "default route is not tunneled" and never "Protected": amber when the
// tunnel is off by choice, red when the settings say it must be up.
func TestAtHomeWithTheVPNOffIsNeverProtected(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		expect string
		want   Status
	}{{ExpectOff, Warn}, {ExpectRequired, Fail}} {
		// The rows as the checks themselves report them: two services
		// agree on the approved address, and the route is plain Wi-Fi.
		exit := judgeExit(agreedA, pinA, hopWiFi, c.expect)
		if exit.Status == Pass {
			t.Errorf("expecting %s: the approved address without a tunnel passes the Public IP row: %q", c.expect, exit.Value)
		}
		rows := but(greenRows(),
			asRow(TunnelRouteID, TunnelRoute{Route: routeWiFi, Expect: c.expect}.Run(ctx)),
			asRow("egress-ipv4", exit), asRow("egress-udp", exit))
		v := verdictOf(t, "at home, expecting "+c.expect, computerRun(routeWiFi, c.expect, true, rows))
		if v.Code != "untunneled" || v.Status != c.want {
			t.Errorf("expecting %s: got %s %q (%s), want %s (untunneled)", c.expect, v.Status, v.Title, v.Code, c.want)
		}
		// Even if every row were green, the route decides.
		v = verdictOf(t, "at home, every row green, expecting "+c.expect, computerRun(routeWiFi, c.expect, true, greenRows()))
		if v.Code != "untunneled" || v.Status != c.want {
			t.Errorf("expecting %s, every row green: got %s %q (%s), want %s (untunneled)", c.expect, v.Status, v.Title, v.Code, c.want)
		}
	}
}

// "Protected" is claimed only when all of it holds: the default route
// leads into a tunnel that is expected, an IPv4 exit is approved, the
// Public IP row passed, and no protection row warned or failed. Take any
// one away and the word is gone, however green the rest is.
func TestProtectedNeedsATunnelAnApprovedExitAndProof(t *testing.T) {
	claimsProtection := func(v Verdict) bool {
		return v.Title == TitleProtected || v.Title == TitleWarnings || v.Code == "protected" || v.Code == "warnings"
	}

	// No tunnel on the default route: never, whatever is expected and
	// whatever the rows say. Green is left for "no tunnel and none
	// expected" alone.
	for _, v4 := range []Hop{hopWiFi, hopUnknown, {State: RouteUnknown}, hopSplit, hopNone} {
		for _, expect := range everyExpect {
			for _, pinned := range []bool{true, false} {
				v := computerRun(Route{V4: v4, V6: hopNone}, expect, pinned, greenRows()).Verdict()
				where := "route " + v4.State + ", expecting " + expect
				if claimsProtection(v) {
					t.Errorf("%s: every row green reads %q", where, v.Title)
				}
				if v.Status == Pass && (v.Code != "no-tunnel-here" || v4.State != RouteDirect || expect != ExpectNone) {
					t.Errorf("%s: green with %q", where, v.Title)
				}
			}
		}
	}

	// A tunnel on the default route, and one thing missing.
	skipped := Result{ID: "egress-ipv4", Scope: ScopeComputer, Status: Skip}
	tests := []struct {
		name   string
		report Report
		code   string // "" when only "not green" is required
	}{
		{"nothing approved", computerRun(routeTunnel, ExpectInUse, false, greenRows()), "exit-unpinned"},
		{"no tunnel should be there", computerRun(routeTunnel, ExpectNone, true, greenRows()), "other-vpn"},
		{"the Public IP row is missing", computerRun(routeTunnel, ExpectInUse, true, without(greenRows(), "egress-ipv4")), "unproven"},
		{"the Public IP row was skipped", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), skipped)), "unproven"},
		{"the Public IP row is undetermined", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-ipv4", Warn, egressUndetermined))), "unproven"},
		{"the UDP row is undetermined", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-udp", Warn, egressUndetermined))), ""},
		{"the IPv6 row is undetermined", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-ipv6", Warn, egressUndetermined))), ""},
		{"IPv6 has a route around the tunnel", computerRun(Route{V4: hopTunnel, V6: hopWiFi}, ExpectInUse, true,
			but(greenRows(), row(TunnelRouteID, Warn, "IPv4 into a tunnel (utun4), IPv6 through Wi-Fi (en0)"))), ""},
		{"a resolver that is not approved", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("dns-resolver", Warn, "203.0.113.9"))), ""},
	}
	for _, tt := range tests {
		v := verdictOf(t, tt.name, tt.report)
		if v.Status == Pass || v.Title == TitleProtected {
			t.Errorf("%s: got %s %q", tt.name, v.Status, v.Title)
		}
		if tt.code != "" && v.Code != tt.code {
			t.Errorf("%s: got %q (%s), want %s", tt.name, v.Title, v.Code, tt.code)
		}
	}
}

// When a tunnel must be up (expected_egress or --expect says home) and the
// default route does not use one, the headline is red without any row
// having to fail, and its sentence says where the demand came from.
func TestRequiredTunnelMissingIsRed(t *testing.T) {
	for _, c := range []struct{ source, says string }{{"config", "expected_egress"}, {"flag", "--expect"}} {
		for name, rows := range map[string][]Result{"every row green": greenRows(), "the rows as the checks word them": offRows} {
			v := verdictOf(t, name, said(computerRun(routeWiFi, ExpectRequired, true, rows), "home", c.source))
			if v.Code != "untunneled" || v.Status != Fail {
				t.Errorf("%s, home from the %s: got %s %q (%s), want fail (untunneled)", name, c.source, v.Status, v.Title, v.Code)
			}
			if !strings.Contains(v.Sentence, c.says) || !strings.Contains(v.Sentence, "home") {
				t.Errorf("%s, home from the %s: the sentence does not say so: %q", name, c.source, v.Sentence)
			}
		}
	}
}

// A split tunnel: a tunnel is up, but the default route does not use it.
// The headline is one of the "no tunnel on the default route" rows, and
// its sentence names the tunnel that exists, so "not tunneled" is not read
// as "no VPN running".
func TestIdleTunnelIsNamedInTheSentence(t *testing.T) {
	oneIdle := Route{V4: hopWiFi, V6: hopNone, Idle: []string{"utun4"}}
	twoIdle := Route{V4: hopWiFi, V6: hopNone, Idle: []string{"utun4", "utun6"}}
	tests := []struct {
		name   string
		report Report
		code   string
		names  []string
	}{
		{"none expected", computerRun(oneIdle, ExpectNone, false, noneRows), "no-tunnel-here", []string{"utun4"}},
		{"an exit is approved", computerRun(oneIdle, ExpectOff, true, offRows), "untunneled", []string{"utun4"}},
		{"a tunnel must be up", said(computerRun(oneIdle, ExpectRequired, true, offRows), "home", "config"), "untunneled", []string{"utun4"}},
		{"two tunnels are up", computerRun(twoIdle, ExpectOff, true, offRows), "untunneled", []string{"utun4", "utun6"}},
	}
	for _, tt := range tests {
		v := verdictOf(t, tt.name, tt.report)
		if v.Code != tt.code {
			t.Errorf("%s: got %q (%s), want %s", tt.name, v.Title, v.Code, tt.code)
		}
		for _, tunnel := range tt.names {
			if !strings.Contains(v.Sentence, tunnel) {
				t.Errorf("%s: the sentence does not name %s: %q", tt.name, tunnel, v.Sentence)
			}
		}
	}
	// With no tunnel up, none is named.
	if v := computerRun(routeWiFi, ExpectOff, true, offRows).Verdict(); strings.Contains(v.Sentence, "utun") {
		t.Errorf("no tunnel is up, yet the sentence names one: %q", v.Sentence)
	}
}

// "No tunnel on this computer's default route" is green because nothing
// was expected and nothing is wrong. It is not a claim of safety: its
// sentence says transmog looked only at this computer, that a router on
// the way may still tunnel the traffic, and that the router can be checked.
func TestNoTunnelHereIsNotAClaimOfSafety(t *testing.T) {
	v := verdictOf(t, "no tunnel, none expected", computerRun(routeWiFi, ExpectNone, false, noneRows))
	if v.Code != "no-tunnel-here" || v.Status != Pass {
		t.Fatalf("got %s %q (%s)", v.Status, v.Title, v.Code)
	}
	for _, says := range []string{"only at this computer", "router", "en0"} {
		if !strings.Contains(v.Sentence, says) {
			t.Errorf("the sentence does not say %q: %q", says, v.Sentence)
		}
	}
	if strings.Contains(strings.ToLower(v.Title+" "+v.Sentence), "protected") {
		t.Errorf("the headline or its sentence speaks of protection: %q %q", v.Title, v.Sentence)
	}
}

// Health rows (the clock, ad blocking) and the speed test are listed apart
// and never change a headline: a clock that is off is worth a look, but it
// does not make a tunnel leak. A protection problem next to them still
// decides.
func TestComputerVerdictHealth(t *testing.T) {
	clockOff := row("clock", Fail, "2 hours off")
	clockOff.Impact = Health
	adsNotBlocked := row("dns-sinkhole", Warn, "not blocked")
	adsNotBlocked.Impact = Health
	slow := row(SpeedID, Fail, "3 Mbps")

	tests := []struct {
		name   string
		report Report
		code   string
		status Status
	}{
		{"protected", computerRun(routeTunnel, ExpectInUse, true, greenRows()), "protected", Pass},
		{"no tunnel, none expected", computerRun(routeWiFi, ExpectNone, false, noneRows), "no-tunnel-here", Pass},
		{"the tunnel is off", computerRun(routeWiFi, ExpectOff, true, offRows), "untunneled", Warn},
		{"nothing approved", computerRun(routeTunnel, ExpectInUse, false, but(greenRows(), row("egress-ipv4", Warn, "203.0.113.7, nothing approved yet"))), "exit-unpinned", Warn},
		{"UDP comes out somewhere else", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-udp", Fail, "198.51.100.9"))), "failing", Fail},
	}
	for _, tt := range tests {
		r := tt.report
		r.Results = but(tt.report.Results, clockOff, adsNotBlocked, slow)
		v := verdictOf(t, tt.name, r)
		if v.Code != tt.code || v.Status != tt.status {
			t.Errorf("%s, with the clock off, ads not blocked and a slow link: got %s %q (%s), want %s (%s)",
				tt.name, v.Status, v.Title, v.Code, tt.status, tt.code)
		}
		if !slices.Equal(v.Health, []string{"clock", "dns-sinkhole"}) {
			t.Errorf("%s: health rows listed apart: %v, want clock and dns-sinkhole", tt.name, v.Health)
		}
		if slices.Contains(v.IDs, "clock") || slices.Contains(v.IDs, "dns-sinkhole") || slices.Contains(v.IDs, SpeedID) {
			t.Errorf("%s: a health row or the speed test is among the rows that decided: %v", tt.name, v.IDs)
		}
		if !strings.Contains(v.Sentence, "not a protection problem") {
			t.Errorf("%s: the sentence does not set the health rows apart: %q", tt.name, v.Sentence)
		}
	}
}

// What is left open under a green "Protected" travels with it: apps that
// are set to bypass the VPN, and what happens if the tunnel drops. A run
// cannot see either, and the word must not be read as more than it is.
func TestProtectedSaysWhatWasNotChecked(t *testing.T) {
	v := verdictOf(t, "protected", computerRun(routeTunnel, ExpectInUse, true, greenRows()))
	if v.Code != "protected" || v.NotChecked != NotCheckedOnAComputer {
		t.Fatalf("got %q (%s), not checked: %q", v.Title, v.Code, v.NotChecked)
	}
	for _, says := range []string{"bypass", "tunnel drops"} {
		if !strings.Contains(v.NotChecked, says) {
			t.Errorf("what was not checked does not mention %q: %q", says, v.NotChecked)
		}
	}
	// The sentence names the exit, so the person can see what was approved.
	if !strings.Contains(v.Sentence, "203.0.113.7") {
		t.Errorf("the sentence does not name the exit: %q", v.Sentence)
	}
	// With warnings the claim is still "Protected", so the note stays.
	warned := verdictOf(t, "protected, with warnings",
		computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("dns-resolver", Warn, "203.0.113.9, approved is 198.51.100.0/24"))))
	if warned.Code != "warnings" || warned.NotChecked == "" {
		t.Errorf("with warnings: %q (%s), not checked: %q", warned.Title, warned.Code, warned.NotChecked)
	}
}

// The router's and the laptop's headlines do not gain the computer's
// fields, and a report marked as a computer's but without its route (an
// old or foreign file) is judged the old way instead of crashing.
func TestOtherModesKeepTheirVerdict(t *testing.T) {
	for _, scope := range []Scope{ScopeRouter, ScopeClient} {
		r := Report{Scope: scope, ExpectedEgress: "home", Results: []Result{homeEgress, {ID: "b", Status: Warn}}}
		v := r.Verdict()
		if v.Title != TitleWarnings || len(v.Todo) != 0 || v.NotChecked != "" {
			t.Errorf("%s: %+v", scope, v)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{`"todo"`, `"not_checked"`, `"computer"`} {
			if strings.Contains(string(b), key) {
				t.Errorf("%s: the report's JSON has gained %s: %s", scope, key, b)
			}
		}
	}
	v := Report{Scope: ScopeComputer, ExpectedEgress: "home", Results: []Result{homeEgress}}.Verdict()
	if v.Title != TitleProtected {
		t.Errorf("a computer report without its route: %+v", v)
	}
}

// A computer's report as JSON carries its headline's code, which scripts
// match, what to do about it, and the route it was judged by.
func TestComputerReportJSON(t *testing.T) {
	verdictIn := func(r Report) (map[string]any, map[string]any) {
		t.Helper()
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		v, _ := doc["verdict"].(map[string]any)
		return v, doc
	}
	v, doc := verdictIn(computerRun(routeTunnel, ExpectInUse, true, greenRows()))
	if v["code"] != "protected" || v["title"] != "Protected" || v["not_checked"] != NotCheckedOnAComputer {
		t.Errorf("protected: verdict %v", v)
	}
	if _, has := v["todo"]; has {
		t.Errorf("protected: a green verdict has something to do: %v", v["todo"])
	}
	if doc["scope"] != "computer" || doc["computer"] == nil {
		t.Errorf("protected: scope %v, computer %v", doc["scope"], doc["computer"])
	}

	v, _ = verdictIn(computerRun(routeWiFi, ExpectOff, true, offRows))
	todo, _ := v["todo"].([]any)
	if v["code"] != "untunneled" || len(todo) == 0 || todo[len(todo)-1] != "More about this result: transmog help untunneled" {
		t.Errorf("the tunnel is off: verdict %v", v)
	}
}

// A report is also read back from its JSON (a saved run, a page showing
// stored runs), and the headline is computed again from what was read. It
// must be the headline the run had: whoever reads the JSON gets the same
// one.
func TestComputerReportReadBackKeepsItsHeadline(t *testing.T) {
	tests := []struct {
		name   string
		report Report
	}{
		{"protected", computerRun(routeTunnel, ExpectInUse, true, greenRows())},
		{"IPv4 comes out somewhere else", computerRun(routeTunnel, ExpectInUse, true, but(greenRows(), row("egress-ipv4", Fail, "198.51.100.9, approved is 203.0.113.7")))},
		{"nothing approved", computerRun(routeTunnel, ExpectInUse, false, but(greenRows(), row("egress-ipv4", Warn, "203.0.113.7, nothing approved yet")))},
		{"the tunnel is off", computerRun(routeWiFi, ExpectOff, true, offRows)},
		{"no tunnel, none expected", computerRun(routeWiFi, ExpectNone, false, noneRows)},
	}
	for _, tt := range tests {
		b, err := json.Marshal(tt.report)
		if err != nil {
			t.Fatal(err)
		}
		var back Report
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		want, got := tt.report.Verdict(), back.Verdict()
		if got.Code != want.Code || got.Status != want.Status {
			t.Errorf("%s: the run said %s (%s), read back it says %s (%s)", tt.name, want.Code, want.Status, got.Code, got.Status)
		}
	}
}
