package agent

// Computer mode: one run on a computer judged on its own. It has its own
// list of checks and its own way to decide what is expected, so the
// router's run (Run, wiring.checks, Resolve) is not touched by it.
//
// Nothing here needs special rights, and nothing is read from Tailscale
// yet: the routing table says whether a tunnel carries the traffic.

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// ComputerExpect is what is expected of the tunnel on a computer, and why.
type ComputerExpect struct {
	State string // checks.ExpectRequired and the like
	// Profile is the same in the report's older vocabulary
	// (expected_egress), and Source where it came from.
	Profile config.Profile
	Source  string
}

// ResolveComputer decides what is expected. The first rule that matches
// wins. It follows the router's rule, with the routing table standing in
// for the router's exit node setting:
//
//  1. expected_egress or --expect says it: home means a tunnel must be up,
//     none and direct mean no tunnel should carry this computer's traffic;
//  2. the default route leads into a tunnel: a tunnel is in use, so it is
//     judged;
//  3. no tunnel on the default route, but an exit is approved: the tunnel
//     is off. A tunnel that is off while the settings describe one is
//     never "no tunnel expected";
//  4. otherwise no tunnel is expected.
//
// It is pure, so every combination is table-tested.
func ResolveComputer(base checks.ExpectedProfile, route checks.Route, pinned bool) ComputerExpect {
	switch base.Profile {
	case config.ProfileHome:
		return ComputerExpect{State: checks.ExpectRequired, Profile: base.Profile, Source: base.Source}
	case config.ProfileNone, config.ProfileDirect:
		return ComputerExpect{State: checks.ExpectNone, Profile: base.Profile, Source: base.Source}
	}
	switch route.V4.State {
	case checks.RouteTunnel:
		return ComputerExpect{State: checks.ExpectInUse, Profile: config.ProfileHome,
			Source: "auto: the default route leads into a tunnel (" + route.V4.Interface + ")"}
	case checks.RouteUnknown, checks.RouteSplit:
		return ComputerExpect{State: checks.ExpectUnknown, Profile: config.ProfileUnset,
			Source: "auto: the default route could not be classified"}
	}
	if pinned {
		return ComputerExpect{State: checks.ExpectOff, Profile: config.ProfileDirect,
			Source: "auto: no tunnel on the default route, and an exit address is approved"}
	}
	return ComputerExpect{State: checks.ExpectNone, Profile: config.ProfileNone, Source: "auto: no tunnel on the default route"}
}

// readRoute reads this computer's route to the internet from its routing
// table. Nothing is sent. paths is for confirming it against the answers
// of the services (checks.Paths).
func readRoute() (route checks.Route, paths *checks.Paths) {
	locals, _ := platform.LocalAddrs() // none: the route reads as unknown, never as a tunnel
	route = checks.ReadRoute(platform.SourceAddr, locals, platform.InterfaceKind)
	return route, &checks.Paths{Interface: func(a netip.Addr) string { return platform.InterfaceOf(a, locals) }}
}

// computerChecks builds the rows of a computer's report, in order.
func computerChecks(cfg *config.Config, route checks.Route, paths *checks.Paths, expect string) []checks.Check {
	list := computerRows(cfg, route, paths, expect)
	for i, c := range list {
		list[i] = checks.Here(c)
	}
	return list
}

// computerRows is computerChecks before each check is marked as one that
// runs on a computer.
func computerRows(cfg *config.Config, route checks.Route, paths *checks.Paths, expect string) []checks.Check {
	pins := checks.Pins(cfg.Exits)
	// One round of IPv4 requests per run, shared by the public address
	// (what they say) and the clock (their Date headers).
	round := &checks.ObserverRound{Client: checks.NewHTTPClient("tcp4", observerTimeout), Observers: cfg.Egress.ObserversV4}
	var system checks.Resolver = net.DefaultResolver
	list := []checks.Check{
		checks.TunnelRoute{Route: route, Expect: expect},
		checks.ExitV4{Round: round, Pins: pins, Route: route, Paths: paths, Expect: expect},
		checks.ExitUDP{Servers: checks.DefaultSTUNServers, Timeout: observerTimeout, Pins: pins, Route: route, Paths: paths, Expect: expect},
		checks.ExitV6{Client: checks.NewHTTPClient("tcp6", observerTimeout), Observers: cfg.Egress.ObserversV6, Pins: pins, Route: route, Paths: paths, Expect: expect},
		checks.ApprovedResolver{Resolver: system, Approved: cfg.ApprovedResolvers, Expect: expect},
	}
	if cfg.DNS.ExpectFiltered {
		// Only when the settings say DNS is meant to be filtered: most
		// computers have no ad blocking to check.
		named := checks.NamedResolver{Name: "system", Resolver: system}
		list = append(list,
			checks.Sinkhole{Resolvers: []checks.NamedResolver{named}, AdDomains: cfg.DNS.AdDomains, ControlDomain: cfg.DNS.ControlDomain},
			checks.PrivateRelay{Resolver: named, Control: cfg.DNS.ControlDomain},
		)
	}
	return append(list, checks.Clock{Round: round})
}

// computerPortal is the login-page probe, which runs first: behind a login
// page, or with no internet, the rows that need the internet are skipped
// with the reason instead of timing out one by one.
func computerPortal(route checks.Route) checks.Check {
	portal := checks.CaptivePortal{Client: checks.NewHTTPClient("tcp4", portalTimeout), Probes: checks.DefaultPortalProbes}
	if route.V4.State == checks.RouteTunnel {
		portal.Tunnel = "the tunnel (" + route.V4.Interface + ")"
	}
	return checks.Here(portal)
}

// runComputer is Run in computer mode.
func (a *Agent) runComputer(ctx context.Context, cfg *config.Config, base checks.ExpectedProfile, speed bool, h Hooks) checks.Report {
	route, paths := readRoute()
	pins := checks.Pins(cfg.Exits)
	// An exit of either family says that a tunnel is described. Calling
	// anything protected takes an IPv4 one (Computer.Pinned).
	expect := ResolveComputer(base, route, len(pins) > 0)

	report := checks.Report{
		Tool: "transmog", Version: a.version, StartedAt: time.Now().UTC(), Scope: checks.ScopeComputer,
		ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
		ConfigErrors: a.ConfigErrors(), ConfigNotes: cfg.Notes(),
		Computer: &checks.Computer{Route: route, Expect: expect.State, Approved: pins.Strings(), Pinned: len(pins.Family(false)) > 0},
	}
	if expect.Profile == config.ProfileUnset {
		report.ExpectedEgress = "unset"
	}

	pre := []checks.Check{computerPortal(route)}
	list := computerChecks(cfg, route, paths, expect.State)
	var last []checks.Check
	if speed {
		last = []checks.Check{checks.Here(speedCheck(cfg, h.Speed))}
	}
	if h.Started != nil {
		var ids []string
		for _, group := range [][]checks.Check{pre, list, last} {
			for _, c := range group {
				ids = append(ids, c.Info().ID)
			}
		}
		h.Started(ids)
	}

	results := a.runPreconditions(ctx, pre, list, h.CheckDone)
	for i := range results {
		computerPortalWords(&results[i], route)
	}
	runCtx, cancel := context.WithTimeout(ctx, RunDeadline)
	results = append(results, checks.RunAll(runCtx, a.scope, list, h.CheckDone)...)
	cancel()
	if speed {
		speedCtx, cancel := context.WithTimeout(ctx, SpeedDeadline)
		results = append(results, checks.RunAll(speedCtx, a.scope, last, h.CheckDone)...)
		cancel()
	}
	for i := range results {
		computerSkipWords(&results[i])
	}
	report.Results = results
	if confirmed, changed := paths.Route(route); changed {
		splitRoute(&report, base, confirmed, len(pins) > 0)
	}
	report.Summary = checks.Summary(results)
	report.DurationMS = time.Since(report.StartedAt).Milliseconds()
	return report
}

// splitRoute rewrites a finished report whose route read as a tunnel when
// an answer turned out to have left by another interface (checks.Paths):
// the route is a split after all. The report then says so in one voice:
// its route, what is expected of the tunnel, and the route's own row. The
// public-address rows already judged themselves against the split.
func splitRoute(report *checks.Report, base checks.ExpectedProfile, confirmed checks.Route, described bool) {
	expect := ResolveComputer(base, confirmed, described)
	report.Computer.Route, report.Computer.Expect = confirmed, expect.State
	report.ExpectedEgress, report.ExpectedSource = string(expect.Profile), expect.Source
	if expect.Profile == config.ProfileUnset {
		report.ExpectedEgress = "unset"
	}
	for i, r := range report.Results {
		if r.ID != checks.TunnelRouteID {
			continue
		}
		o := checks.TunnelRoute{Route: confirmed, Expect: expect.State}.Run(context.Background())
		r.Status, r.Value, r.Expected = o.Status, o.Value, o.Expected
		r.Detail = "the routing table sends the addresses transmog samples into the tunnel, but a service it asked was reached another way; " + o.Detail
		report.Results[i] = r
	}
}

// computerPortalWords rewrites the login-page row for a computer: the
// check's own words are the router's (its uplink, its side switch).
func computerPortalWords(r *checks.Result, route checks.Route) {
	if r.ID != "captive-portal" {
		return
	}
	tunneled := route.V4.State == checks.RouteTunnel
	switch {
	case r.Value == checks.PortalPending:
		r.Detail = "the network answers in place of other sites, which is what a login page does; open any http:// page in a browser to get it"
	case r.Value == checks.PortalTunnel:
		r.Detail = "nothing answered through the tunnel: it is down, or the network underneath has no internet or wants a login"
	case r.Value == checks.PortalOffline:
		r.Detail = "nothing answered: this computer has no internet"
	case r.Status == checks.Pass && tunneled:
		r.Detail = "asked through the tunnel, which cannot see a login page on the network underneath; " + r.Detail
	}
}

// computerSkipWords does the same for the reason a row was skipped.
func computerSkipWords(r *checks.Result) {
	if r.Status != checks.Skip {
		return
	}
	switch r.Detail {
	case "the uplink has no internet":
		r.Detail = "no internet"
	case "nothing answers through the tunnel: it is down, or the uplink is":
		r.Detail = "nothing answers through the tunnel"
	case "blocked by a captive portal: log in first":
		r.Detail = "the network wants a login first"
	}
}

// ExitNow is what setup reads before it asks anything: the route, where
// traffic comes out over IPv4 and IPv6, and who answers DNS.
type ExitNow struct {
	Route  checks.Route
	V4, V6 checks.Seen
	// Resolvers is every address the resolver was seen at, IPv4 first: one
	// that uses IPv4 and IPv6 can be seen at an address of each.
	Resolvers []netip.Addr
	// ResolverErr is why Resolvers is empty.
	ResolverErr error
}

// LookAtExit reads the route and asks the services, at the same time.
func LookAtExit(ctx context.Context, cfg *config.Config) ExitNow {
	ctx, cancel := context.WithTimeout(ctx, RunDeadline)
	defer cancel()
	route, paths := readRoute()
	now := ExitNow{Route: route}
	done := make(chan struct{}, 3)
	go func() {
		now.V4 = checks.SeeExit(ctx, checks.NewHTTPClient("tcp4", observerTimeout), cfg.Egress.ObserversV4, false)
		done <- struct{}{}
	}()
	go func() {
		if now.Route.V6.State != checks.RouteNone {
			now.V6 = checks.SeeExit(ctx, checks.NewHTTPClient("tcp6", observerTimeout), cfg.Egress.ObserversV6, true)
		}
		done <- struct{}{}
	}()
	go func() {
		now.Resolvers, now.ResolverErr = checks.WhoAnswers(ctx, net.DefaultResolver)
		done <- struct{}{}
	}()
	for range 3 {
		<-done
	}
	// Setup offers an address only when it came out of the tunnel: every
	// answer must have left by the tunnel's own interface.
	paths.Confirm(route.V4, now.V4.Answers, false)
	paths.Confirm(route.V6, now.V6.Answers, true)
	now.Route, _ = paths.Route(route)
	return now
}
