package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

var (
	exitNode  = netip.MustParseAddr("100.64.0.20")
	otherNode = netip.MustParseAddr("100.64.0.30")
	homeIP    = netip.MustParseAddr("203.0.113.10")
	hotelIP   = netip.MustParseAddr("198.51.100.4")
)

// tailscaled states.
var (
	tsAbsent    = platform.TailscaleState{Absent: true, Err: errors.New("no socket")}
	tsLoggedOut = platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "NeedsLogin"}}
	tsStopped   = platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Stopped"}}
	tsExit      = platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running", ExitNode: []netip.Addr{exitNode}}}
	tsNoExit    = platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running"}}
)

func TestExpectedProfilePrecedence(t *testing.T) {
	home := &config.Config{Profile: config.ProfileHome}
	tests := []struct {
		name   string
		cfg    *config.Config
		flag   string
		want   config.Profile
		source string
	}{
		{"flag wins over config", home, "direct", config.ProfileDirect, "flag"},
		{"flag none", home, "none", config.ProfileNone, "flag"},
		{"flag auto is no flag", home, "auto", config.ProfileHome, "config"},
		{"config when no flag", home, "", config.ProfileHome, "config"},
		{"auto", &config.Config{}, "", config.ProfileUnset, "auto"},
	}
	for _, tt := range tests {
		got, err := ExpectedProfile(tt.cfg, tt.flag)
		if err != nil || got.Profile != tt.want || got.Source != tt.source {
			t.Errorf("%s: got %+v %v", tt.name, got, err)
		}
	}
	if _, err := ExpectedProfile(home, "mullvad"); err == nil {
		t.Fatal("unknown --expect must be rejected")
	}
}

// The exit node GL is set to use is offered for exit_node.host when config
// does not name one, so the side switch can always turn it back on.
func TestIntentFixes(t *testing.T) {
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
	pinned := &config.Config{ExitNode: config.ExitNode{Addr: exitNode}}
	tests := []struct {
		name string
		cfg  *config.Config
		in   Inputs
		want string
	}{
		{"offered", &config.Config{}, Inputs{Router: true, Intent: home}, exitNode.String()},
		{"GL disabled, still offered", &config.Config{}, Inputs{Router: true, Intent: platform.ExitNodeIntent{ExitNode: exitNode}}, exitNode.String()},
		{"already pinned", pinned, Inputs{Router: true, Intent: home}, ""},
		{"no exit node set", &config.Config{}, Inputs{Router: true, Intent: platform.ExitNodeIntent{Enabled: true}}, ""},
		{"not GL", &config.Config{}, Inputs{Router: true, IntentErr: errors.New("no GL")}, ""},
		{"laptop", &config.Config{}, Inputs{Intent: home}, ""},
	}
	for _, tt := range tests {
		fixes := intentFixes(tt.cfg, tt.in)
		got := ""
		if len(fixes) == 1 {
			got = fixes[0].Value
			if fixes[0].Key != "exit_node.host" || fixes[0].Why == "" {
				t.Errorf("%s: fix %+v", tt.name, fixes[0])
			}
		}
		if got != tt.want || len(fixes) > 1 {
			t.Errorf("%s: fixes %+v, want value %q", tt.name, fixes, tt.want)
		}
	}
	r := checks.Report{Fixes: intentFixes(&config.Config{}, Inputs{Router: true, Intent: home}),
		Results: []checks.Result{{ID: "egress-ipv4", Fix: &checks.Fix{Key: "home_ip", Value: homeIP.String()}}}}
	s := checks.Suggestions(r)
	if len(s) != 2 || s[0].Key != "exit_node.host" || s[0].From != "router" || s[1].Key != "home_ip" {
		t.Fatalf("suggestions %+v", s)
	}
}

func TestResolve(t *testing.T) {
	cfg := checks.ExpectedProfile{Profile: config.ProfileHome, Source: "config"}
	direct := checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "config"}
	auto := checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
	flag := checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "flag"}
	noGL := errors.New("no GL settings")
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
	running := func(exit ...netip.Addr) platform.TailscaleState {
		return platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running", ExitNode: exit}}
	}
	tests := []struct {
		name   string
		base   checks.ExpectedProfile
		in     Inputs
		want   config.Profile
		source string
	}{
		// GL intent on the router.
		{"intent home, in use", direct, Inputs{Router: true, Intent: home, SwitchOn: true, TS: running(exitNode)},
			config.ProfileHome, "router: exit node 100.64.0.20, switch on"},
		// The case this exists for: tailscaled dropped the exit node, so
		// home is still expected and egress fails.
		{"intent home, tailscaled lost it", direct, Inputs{Router: true, Intent: home, TS: running()},
			config.ProfileHome, "router: exit node 100.64.0.20, switch off; tailscaled is not using it"},
		{"intent home, other exit node", direct, Inputs{Router: true, Intent: home, TS: running(otherNode)},
			config.ProfileHome, "router: exit node 100.64.0.20, switch off; tailscaled uses 100.64.0.30"},
		{"intent home, logged out stays home", auto, Inputs{Router: true, Intent: home, SwitchErr: noGL, TS: tsLoggedOut},
			config.ProfileHome, "router: exit node 100.64.0.20; tailscale needslogin"},
		{"no exit node set", direct, Inputs{Router: true, Intent: platform.ExitNodeIntent{Enabled: true}, TS: running()},
			config.ProfileDirect, "router: no exit node set, switch off"},
		{"tailscale disabled, auto", auto, Inputs{Router: true, Intent: platform.ExitNodeIntent{ExitNode: exitNode}, TS: running()},
			config.ProfileNone, "router: tailscale disabled, switch off"},
		{"tailscale disabled, config expects a tunnel", cfg, Inputs{Router: true, Intent: platform.ExitNodeIntent{ExitNode: exitNode}},
			config.ProfileDirect, "router: tailscale disabled, switch off"},
		// No GL setting: tailscaled stands in.
		{"no GL, exit node in use", direct, Inputs{Router: true, IntentErr: noGL, TS: running(exitNode)},
			config.ProfileHome, "tailscale exit node 100.64.0.20"},
		{"no GL, no exit node", cfg, Inputs{Router: true, IntentErr: noGL, TS: running()},
			config.ProfileDirect, "tailscale, no exit node"},
		{"no GL, stopped keeps config", cfg, Inputs{Router: true, IntentErr: noGL, TS: platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Stopped"}}},
			config.ProfileHome, "config (tailscale stopped)"},
		{"no GL, unreadable keeps config", cfg, Inputs{Router: true, IntentErr: noGL, TS: platform.TailscaleState{Err: errors.New("refused")}},
			config.ProfileHome, "config (tailscale unreadable)"},
		{"no GL, auto, logged out", auto, Inputs{Router: true, IntentErr: noGL, TS: tsLoggedOut},
			config.ProfileNone, "auto: tailscale needslogin"},
		{"no GL, auto, no tailscaled", auto, Inputs{Router: true, IntentErr: noGL, TS: tsAbsent},
			config.ProfileNone, "auto: no tunnel found"},
		// Auto with a tunnel in config: off is direct (unprotected), not none.
		{"tailscale disabled, auto, tunnel configured", auto, Inputs{Router: true, Intent: platform.ExitNodeIntent{ExitNode: exitNode}, TunnelConfigured: true},
			config.ProfileDirect, "router: tailscale disabled, tunnel configured, switch off"},
		{"no GL, auto, no tailscaled, tunnel configured", auto, Inputs{Router: true, IntentErr: noGL, TS: tsAbsent, TunnelConfigured: true},
			config.ProfileDirect, "router: tailscale not installed, tunnel configured"},
		{"no GL, auto, stopped, tunnel configured", auto, Inputs{Router: true, IntentErr: noGL, TS: tsStopped, TunnelConfigured: true},
			config.ProfileDirect, "router: tailscale stopped, tunnel configured"},
		{"no GL, auto, unreadable, tunnel configured", auto, Inputs{Router: true, IntentErr: noGL, TS: platform.TailscaleState{Err: errors.New("refused")}, TunnelConfigured: true},
			config.ProfileDirect, "router: tailscale unreadable, tunnel configured"},
		// A laptop.
		{"laptop, config stands", cfg, Inputs{IntentErr: errNotRouter, TS: tsAbsent}, config.ProfileHome, "config"},
		{"laptop, auto, nothing set up", auto, Inputs{IntentErr: errNotRouter, TS: tsAbsent}, config.ProfileNone, "auto: no tunnel found"},
		{"laptop, auto, tunnel configured", auto, Inputs{IntentErr: errNotRouter, TS: tsAbsent, TunnelConfigured: true},
			config.ProfileUnset, "auto: the router's exit node setting is not readable from this device"},
		// Explicit choices.
		{"flag wins", flag, Inputs{Router: true, Intent: home, TS: running(exitNode)}, config.ProfileDirect, "flag"},
		{"config none wins", checks.ExpectedProfile{Profile: config.ProfileNone, Source: "config"}, Inputs{Router: true, Intent: home, TS: running(exitNode)},
			config.ProfileNone, "config"},
	}
	for _, tt := range tests {
		got := Resolve(tt.base, tt.in)
		if got.Profile != tt.want || got.Source != tt.source {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
}

// Every combination of base (flag, config profile, auto), place (router with
// GL, router without GL, laptop), GL intent, tailscaled state and tunnel in
// config, checked against the rules each must obey rather than against a
// listed answer: the rules are what the other tests and the docs promise.
func TestResolveMatrix(t *testing.T) {
	bases := map[string]checks.ExpectedProfile{
		"flag direct":   {Profile: config.ProfileDirect, Source: "flag"},
		"flag home":     {Profile: config.ProfileHome, Source: "flag"},
		"config home":   {Profile: config.ProfileHome, Source: "config"},
		"config direct": {Profile: config.ProfileDirect, Source: "config"},
		"config none":   {Profile: config.ProfileNone, Source: "config"},
		"auto":          {Profile: config.ProfileUnset, Source: "auto"},
	}
	intents := map[string]platform.ExitNodeIntent{
		"exit node set": {Enabled: true, ExitNode: exitNode},
		"no exit node":  {Enabled: true},
		"GL disabled":   {ExitNode: exitNode},
	}
	states := map[string]platform.TailscaleState{
		"absent": tsAbsent, "stopped": tsStopped, "logged out": tsLoggedOut, "exit node": tsExit, "no exit node": tsNoExit,
		"other exit node": {Status: platform.TailscaleStatus{BackendState: "Running", ExitNode: []netip.Addr{otherNode}}},
		"unreadable":      {Err: errors.New("refused")},
	}
	type place struct {
		router bool
		gl     bool
	}
	places := map[string]place{"router with GL": {true, true}, "router without GL": {true, false}, "laptop": {false, false}}

	n := 0
	for bn, base := range bases {
		for pn, pl := range places {
			for in_, intent := range intents {
				if !pl.gl && in_ != "exit node set" {
					continue // without GL the intent is unreadable, whatever it says
				}
				for sn, ts := range states {
					for _, tunnel := range []bool{true, false} {
						n++
						name := fmt.Sprintf("%s, %s, GL %s, tailscaled %s, tunnel configured %v", bn, pn, in_, sn, tunnel)
						in := Inputs{Router: pl.router, TS: ts, TunnelConfigured: tunnel, SwitchErr: errors.New("no switch")}
						if pl.gl {
							in.Intent = intent
						} else {
							in.IntentErr = errNotRouter
						}
						got := Resolve(base, in)
						if got.Source == "" {
							t.Errorf("%s: no source", name)
						}
						switch {
						case base.Source == "flag" || base.Profile == config.ProfileNone:
							if got != base {
								t.Errorf("%s: an explicit flag or none must stand, got %+v", name, got)
							}
							continue
						case pl.gl && intent.Enabled && intent.ExitNode.IsValid():
							if got.Profile != config.ProfileHome {
								t.Errorf("%s: GL's exit node means home, got %+v", name, got)
							}
						case pl.gl && intent.Enabled:
							if got.Profile != config.ProfileDirect {
								t.Errorf("%s: GL without an exit node means direct, got %+v", name, got)
							}
						case pl.gl && !intent.Enabled:
							wantNone := base.Profile == config.ProfileUnset && !tunnel
							if (got.Profile == config.ProfileNone) != wantNone || (got.Profile != config.ProfileNone && got.Profile != config.ProfileDirect) {
								t.Errorf("%s: GL disabled is none only with nothing configured, else direct, got %+v", name, got)
							}
						case !pl.router && base.Profile != config.ProfileUnset:
							if got != base {
								t.Errorf("%s: a laptop cannot see the router's setting, config stands, got %+v", name, got)
							}
						case ts.Running() && len(ts.Status.ExitNode) > 0:
							if got.Profile != config.ProfileHome {
								t.Errorf("%s: tailscaled with an exit node means home, got %+v", name, got)
							}
						case ts.Running():
							if got.Profile != config.ProfileDirect {
								t.Errorf("%s: tailscaled without an exit node means direct, got %+v", name, got)
							}
						case base.Profile != config.ProfileUnset:
							if got.Profile != base.Profile || !strings.HasPrefix(got.Source, "config (tailscale ") {
								t.Errorf("%s: tailscaled down keeps config, got %+v", name, got)
							}
						case pl.router && tunnel:
							if got.Profile != config.ProfileDirect {
								t.Errorf("%s: a configured tunnel that is off is direct on the router, got %+v", name, got)
							}
						case tunnel:
							if got.Profile != config.ProfileUnset {
								t.Errorf("%s: a laptop cannot resolve a configured tunnel that it cannot see, got %+v", name, got)
							}
						default:
							if got.Profile != config.ProfileNone {
								t.Errorf("%s: nothing configured, nothing running: none, got %+v", name, got)
							}
						}
						if got.Profile == config.ProfileHome && !(pl.gl && intent.Enabled && intent.ExitNode.IsValid()) &&
							!(ts.Running() && len(ts.Status.ExitNode) > 0) && base.Profile != config.ProfileHome {
							t.Errorf("%s: home without anything asking for it: %+v", name, got)
						}
					}
				}
			}
		}
	}
	if n < 300 {
		t.Fatalf("only %d combinations", n)
	}
}

// resolveInputs is every router and laptop situation the resolver can
// meet: GL intent (or none readable), each tailscaled state, the switch,
// and a tunnel in config or not.
func resolveInputs() map[string]Inputs {
	intents := map[string]Inputs{
		"GL exit node set":          {Intent: platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}},
		"GL no exit node":           {Intent: platform.ExitNodeIntent{Enabled: true}},
		"GL disabled":               {Intent: platform.ExitNodeIntent{ExitNode: exitNode}},
		"GL disabled, no exit node": {Intent: platform.ExitNodeIntent{}},
		"no GL":                     {IntentErr: errors.New("not GL firmware")},
	}
	states := map[string]platform.TailscaleState{
		"absent": tsAbsent, "stopped": tsStopped, "logged out": tsLoggedOut, "exit node": tsExit, "no exit node": tsNoExit,
		"other exit node": {Status: platform.TailscaleStatus{BackendState: "Running", ExitNode: []netip.Addr{otherNode}}},
		"unreadable":      {Err: errors.New("refused")},
		"starting":        {Status: platform.TailscaleStatus{BackendState: "Starting", ExitNode: []netip.Addr{exitNode}}},
		"empty answer":    {},
	}
	out := map[string]Inputs{}
	for iname, intent := range intents {
		for sname, ts := range states {
			for _, tunnel := range []bool{true, false} {
				for _, sw := range []string{"on", "off", "unreadable"} {
					for _, router := range []bool{true, false} {
						in := intent
						in.Router, in.TS, in.TunnelConfigured = router, ts, tunnel
						switch sw {
						case "on":
							in.SwitchOn = true
						case "unreadable":
							in.SwitchErr = errors.New("no switch")
						}
						if !router {
							in.IntentErr = errNotRouter
						}
						out[fmt.Sprintf("router %v, %s, tailscaled %s, tunnel %v, switch %s", router, iname, sname, tunnel, sw)] = in
					}
				}
			}
		}
	}
	return out
}

func resolveBases() map[string]checks.ExpectedProfile {
	return map[string]checks.ExpectedProfile{
		"flag home": {Profile: config.ProfileHome, Source: "flag"}, "flag direct": {Profile: config.ProfileDirect, Source: "flag"},
		"flag none":   {Profile: config.ProfileNone, Source: "flag"},
		"config home": {Profile: config.ProfileHome, Source: "config"}, "config direct": {Profile: config.ProfileDirect, Source: "config"},
		"config none": {Profile: config.ProfileNone, Source: "config"},
		"auto":        {Profile: config.ProfileUnset, Source: "auto"},
	}
}

// Standalone rule, not a restatement of Resolve: on the router, a tunnel
// in config means "none" only when the user said none. Whatever GL and
// tailscaled say, a configured tunnel that is off is unprotected, never
// "no tunnel".
func TestResolveConfiguredTunnelIsNeverNone(t *testing.T) {
	for bn, base := range resolveBases() {
		if base.Profile == config.ProfileNone {
			continue
		}
		for name, in := range resolveInputs() {
			if !in.Router || !in.TunnelConfigured {
				continue
			}
			if got := Resolve(base, in); got.Profile == config.ProfileNone {
				t.Errorf("%s, %s: resolved none (%s)", bn, name, got.Source)
			}
		}
	}
}

// Standalone rule: direct and none are never "Protected", even when every
// check passed. The report holds a pass for every check this tool has.
func TestDirectAndNoneAreNeverProtected(t *testing.T) {
	var all []checks.Result
	ids := map[string]bool{checks.SpeedID: true}
	for _, c := range (wiring{cfg: config.Default()}).checks() {
		ids[c.Info().ID] = true
	}
	for _, c := range preconditions(checks.ScopeRouter, checks.ExpectedProfile{}) {
		ids[c.Info().ID] = true
	}
	for id := range ids {
		all = append(all, checks.Result{ID: id, Status: checks.Pass, Value: "ok"})
	}
	n := 0
	for bn, base := range resolveBases() {
		for name, in := range resolveInputs() {
			got := Resolve(base, in)
			if got.Profile != config.ProfileDirect && got.Profile != config.ProfileNone {
				continue
			}
			for _, off := range []bool{false, true} {
				n++
				r := checks.Report{Scope: checks.ScopeRouter, ExpectedEgress: string(got.Profile), ExpectedSource: got.Source,
					OffRouter: off, Results: all}
				if v := r.Verdict(); v.Title == checks.TitleProtected || strings.HasPrefix(v.Title, "Protected") {
					t.Errorf("%s, %s, off router %v: %s is %q", bn, name, off, got.Profile, v.Title)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no direct or none profile resolved")
	}
}

// observers answers like three public IP observers run by different
// operators, all seeing *ip.
func observers(t *testing.T, ip *netip.Addr) []config.Observer {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, ip.String())
	}))
	t.Cleanup(srv.Close)
	var out []config.Observer
	for _, op := range []string{"a", "b", "c"} {
		out = append(out, config.Observer{URL: srv.URL + "/" + op, Operator: op, Format: "text"})
	}
	return out
}

// The headline for every profile, tailscaled state and GL intent on the
// router, with and without a tunnel in config: resolve the profile, run
// egress-ipv4 against where traffic really exits, and judge. "Protected"
// appears only when egress proved home, and "No tunnel" only when config
// describes no tunnel (or says none).
func TestVerdictMatrix(t *testing.T) {
	var exitsAt netip.Addr
	obs := observers(t, &exitsAt)

	type tsCase struct {
		name string
		ts   platform.TailscaleState
	}
	tsCases := []tsCase{{"absent", tsAbsent}, {"stopped", tsStopped}, {"logged out", tsLoggedOut}, {"exit node", tsExit}, {"no exit node", tsNoExit}}
	intents := map[string]Inputs{
		"exit node set": {Intent: platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}},
		"GL disabled":   {Intent: platform.ExitNodeIntent{ExitNode: exitNode}},
		"no GL":         {IntentErr: errors.New("not GL firmware")},
	}
	profiles := []config.Profile{config.ProfileHome, config.ProfileDirect, config.ProfileNone, config.ProfileUnset}

	const (
		prot    = checks.TitleProtected
		failing = checks.TitleFailing
		direct  = checks.TitleDirect
		none    = checks.TitleNoTunnel
		noHome  = checks.TitleNoHomeIP
	)
	// Rows by tailscaled state: absent, stopped, logged out, exit node, no exit node.
	row := func(t ...string) map[string]string {
		return map[string]string{"absent": t[0], "stopped": t[1], "logged out": t[2], "exit node": t[3], "no exit node": t[4]}
	}
	gl := row(failing, failing, failing, prot, failing) // GL's exit node set: home is expected
	// want[tunnel configured][profile][intent] is the expected title by
	// tailscaled state. GL disabled while tailscaled still uses its exit
	// node is judged by GL's setting: direct, never "Protected".
	want := map[bool]map[config.Profile]map[string]map[string]string{
		true: {
			config.ProfileHome: {
				"exit node set": gl,
				"GL disabled":   row(direct, direct, direct, direct, direct),
				"no GL":         row(failing, failing, failing, prot, direct),
			},
			config.ProfileDirect: {
				"exit node set": gl,
				"GL disabled":   row(direct, direct, direct, direct, direct),
				"no GL":         row(direct, direct, direct, prot, direct),
			},
			config.ProfileNone: {
				"exit node set": row(none, none, none, none, none),
				"GL disabled":   row(none, none, none, none, none),
				"no GL":         row(none, none, none, none, none),
			},
			// Auto with a tunnel in config: off is direct, never "No tunnel".
			config.ProfileUnset: {
				"exit node set": gl,
				"GL disabled":   row(direct, direct, direct, direct, direct),
				"no GL":         row(direct, direct, direct, prot, direct),
			},
		},
		// Auto with nothing in config (no home_ip either): off is no tunnel.
		false: {
			config.ProfileUnset: {
				"exit node set": row(noHome, noHome, noHome, noHome, noHome),
				"GL disabled":   row(none, none, none, none, none),
				"no GL":         row(none, none, none, noHome, direct),
			},
		},
	}
	wantStatus := map[string]checks.Status{prot: checks.Pass, failing: checks.Fail, direct: checks.Warn, none: checks.Pass, noHome: checks.Warn}

	for _, tunnel := range []bool{true, false} {
		for _, p := range profiles {
			for intentName, intent := range intents {
				for _, tc := range tsCases {
					w, ok := want[tunnel][p][intentName][tc.name]
					if !ok {
						continue // without a tunnel only auto is in question
					}
					name := fmt.Sprintf("tunnel %v, profile %q, %s, tailscaled %s", tunnel, p, intentName, tc.name)
					base := checks.ExpectedProfile{Profile: p, Source: "config"}
					if p == config.ProfileUnset {
						base.Source = "auto"
					}
					in := intent
					in.Router, in.TS, in.SwitchErr, in.TunnelConfigured = true, tc.ts, errors.New("no switch"), tunnel
					expect := Resolve(base, in)

					// Traffic exits at home only while tailscaled uses the exit node.
					exitsAt = hotelIP
					if tc.ts.Running() && len(tc.ts.Status.ExitNode) > 0 {
						exitsAt = homeIP
					}
					var home netip.Addr
					if tunnel {
						home = homeIP
					}
					egress := runCheck(checks.EgressV4{Client: http.DefaultClient, Observers: obs, Expect: expect, Home: home})
					r := checks.Report{Scope: checks.ScopeRouter, ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
						Results: []checks.Result{egress, {ID: "wifi-security", Status: checks.Pass}}}
					v := r.Verdict()

					if v.Title != w || v.Status != wantStatus[w] {
						t.Errorf("%s: resolved %s (%s), egress %s: got %q %s, want %q %s",
							name, expect.Profile, expect.Source, egress.Status, v.Title, v.Status, w, wantStatus[w])
					}
					if strings.HasPrefix(v.Title, "Protected") && (egress.Status != checks.Pass || exitsAt != homeIP) {
						t.Errorf("%s: %q without egress proven at home", name, v.Title)
					}
					if v.Sentence == "" {
						t.Errorf("%s: no sentence", name)
					}
				}
			}
		}
	}
}

// Home without a home_ip to compare with is never Protected.
func TestVerdictHomeWithoutHomeIP(t *testing.T) {
	exitsAt := homeIP
	expect := checks.ExpectedProfile{Profile: config.ProfileHome, Source: "config"}
	egress := runCheck(checks.EgressV4{Client: http.DefaultClient, Observers: observers(t, &exitsAt), Expect: expect})
	v := checks.Report{ExpectedEgress: "home", Results: []checks.Result{egress}}.Verdict()
	if v.Title != checks.TitleNoHomeIP || v.Status != checks.Warn {
		t.Fatalf("got %+v", v)
	}
}

func runCheck(c checks.Check) checks.Result {
	return checks.RunAll(context.Background(), checks.ScopeRouter, []checks.Check{c}, nil)[0]
}

// Another VPN changes no profile. Under none and direct it is named, so
// the headline cannot claim that traffic exits directly.
func TestResolveNamesAnotherVPN(t *testing.T) {
	auto := checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
	off := platform.ExitNodeIntent{}
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
	cases := []struct {
		name string
		base checks.ExpectedProfile
		in   Inputs
		want config.Profile
		kind string
	}{
		{"GL, Tailscale off", auto, Inputs{Router: true, Intent: off, OtherVPN: "wgclient1"}, config.ProfileNone, checks.TunnelOther},
		{"GL, Tailscale off, tunnel in config", auto, Inputs{Router: true, Intent: off, TunnelConfigured: true, OtherVPN: "wgclient1"},
			config.ProfileDirect, checks.TunnelOther},
		{"stock OpenWrt", auto, Inputs{Router: true, IntentErr: errors.New("no GL settings"), TS: platform.TailscaleState{Absent: true}, OtherVPN: "wg0"},
			config.ProfileNone, checks.TunnelOther},
		{"none by config", checks.ExpectedProfile{Profile: config.ProfileNone, Source: "config"}, Inputs{Router: true, Intent: off, OtherVPN: "wg0"},
			config.ProfileNone, checks.TunnelOther},
		{"home through Tailscale is judged as home", auto, Inputs{Router: true, Intent: home, OtherVPN: "wgclient1"}, config.ProfileHome, ""},
		{"no other VPN", auto, Inputs{Router: true, Intent: off}, config.ProfileNone, ""},
	}
	for _, c := range cases {
		got := Resolve(c.base, c.in)
		if got.Profile != c.want || got.Tunnel.Kind != c.kind {
			t.Errorf("%s: got %s with tunnel %+v", c.name, got, got.Tunnel)
		}
		if c.kind != "" && (got.Tunnel.Interface != c.in.OtherVPN || !strings.Contains(got.Source, c.in.OtherVPN)) {
			t.Errorf("%s: the VPN should be named: %+v, source %q", c.name, got.Tunnel, got.Source)
		}
	}
}

// A WireGuard client in the router's settings is the tunnel when Tailscale's
// exit node is not: on is home through it, off is direct, never none.
func TestResolveWireGuard(t *testing.T) {
	auto := checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}
	tsOff := platform.ExitNodeIntent{}
	tsHome := platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
	noGL := errors.New("no GL settings")
	absent := platform.TailscaleState{Absent: true}
	glOn := platform.VPNClient{Kind: platform.VPNWireGuard, Interface: "wgclient1", Enabled: true, GL: true, Mark: 0x1000, KillSwitch: true}
	glOff := glOn
	glOff.Enabled = false
	second := platform.VPNClient{Kind: platform.VPNWireGuard, Interface: "wgclient2", Enabled: true, GL: true, Mark: 0x2000}
	ovpn := platform.VPNClient{Kind: platform.VPNOpenVPN, Interface: "ovpnclient1", Enabled: true, GL: true, Mark: 0xa000}
	stock := platform.VPNClient{Kind: platform.VPNWireGuard, Interface: "wg0", Enabled: true}
	full := func(name string) []platform.WGDevice {
		return []platform.WGDevice{{Name: name, Peers: []platform.WGPeer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}}}
	}
	split := []platform.WGDevice{{Name: "wg0", Peers: []platform.WGPeer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")}}}}}
	vpn := func(c ...platform.VPNClient) []platform.VPNClient { return c }

	cases := []struct {
		name   string
		base   checks.ExpectedProfile
		in     Inputs
		want   config.Profile
		tunnel checks.Tunnel
		source string
	}{
		{"GL client on", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn), OtherVPN: "wgclient1"}, config.ProfileHome,
			checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}, "WireGuard client on (wgclient1)"},
		{"GL client on, tunnel not up yet", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn)}, config.ProfileHome,
			checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}, "WireGuard client on"},
		{"GL client on outranks direct in config", checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "config"},
			Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn)}, config.ProfileHome,
			checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}, "WireGuard client on"},
		{"GL client off is direct, not none", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOff)}, config.ProfileDirect,
			checks.Tunnel{}, "WireGuard client off"},
		{"GL client off, home_ip set", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOff), TunnelConfigured: true}, config.ProfileDirect,
			checks.Tunnel{}, "WireGuard client off"},
		// GL splits traffic between the clients that are on: no one tunnel.
		{"GL, two WireGuard clients on", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn, second), OtherVPN: "wgclient2"},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "wgclient2"}, "another VPN"},
		{"GL, WireGuard and OpenVPN clients on, both down", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn, ovpn)},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "wgclient1"}, "another VPN"},
		// The settings say on, the routing tables send the LAN elsewhere.
		{"GL client on, LAN routed into another tunnel", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn), OtherVPN: "tun0"},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "tun0"}, "another VPN"},
		{"stock client on, LAN routed into another tunnel", auto,
			Inputs{Router: true, IntentErr: noGL, TS: absent, VPN: vpn(stock), OtherVPN: "tun0", WireGuard: full("wg0")},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "tun0"}, "another VPN"},
		{"--expect home, LAN routed into another tunnel: not the client's to claim", checks.ExpectedProfile{Profile: config.ProfileHome, Source: "flag"},
			Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn), OtherVPN: "tun0"}, config.ProfileHome, checks.Tunnel{}, "flag"},
		{"GL client off, OpenVPN client on", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOff, ovpn)},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "ovpnclient1"}, "another VPN"},
		{"GL client off, another tunnel carries the LAN", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOff), OtherVPN: "tun0"},
			config.ProfileNone, checks.Tunnel{Kind: checks.TunnelOther, Interface: "tun0"}, "another VPN"},
		// A leftover client that is off changes nothing for a Tailscale setup.
		{"Tailscale on, exit node off, a WireGuard client that is off", auto,
			Inputs{Router: true, GL: true, Intent: platform.ExitNodeIntent{Enabled: true}, VPN: vpn(glOff)}, config.ProfileDirect,
			checks.Tunnel{}, "router: no exit node set"},
		{"stock, two clients on: the one the routing table chose", auto,
			Inputs{Router: true, IntentErr: noGL, TS: absent, VPN: vpn(stock, platform.VPNClient{Kind: platform.VPNWireGuard, Interface: "wg1", Enabled: true}),
				OtherVPN: "wg1", WireGuard: full("wg1")},
			config.ProfileHome, checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wg1"}, "WireGuard client on (wg1)"},
		{"Tailscale's exit node set: it is the tunnel", auto, Inputs{Router: true, GL: true, Intent: tsHome, VPN: vpn(glOn), OtherVPN: "wgclient1"},
			config.ProfileHome, checks.Tunnel{}, "exit node"},
		{"Tailscale on without an exit node: WireGuard is the tunnel", auto,
			Inputs{Router: true, GL: true, Intent: platform.ExitNodeIntent{Enabled: true}, VPN: vpn(glOn)}, config.ProfileHome,
			checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}, "WireGuard client on"},
		{"--expect none wins, and the VPN is named", checks.ExpectedProfile{Profile: config.ProfileNone, Source: "flag"},
			Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn), OtherVPN: "wgclient1"}, config.ProfileNone,
			checks.Tunnel{Kind: checks.TunnelOther, Interface: "wgclient1"}, "another VPN"},
		{"--expect home uses the tunnel", checks.ExpectedProfile{Profile: config.ProfileHome, Source: "flag"},
			Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(glOn)}, config.ProfileHome,
			checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}, "flag"},
		{"GL OpenVPN client on is named even while down", auto, Inputs{Router: true, GL: true, Intent: tsOff, VPN: vpn(ovpn)}, config.ProfileNone,
			checks.Tunnel{Kind: checks.TunnelOther, Interface: "ovpnclient1"}, "another VPN"},
		{"GL, a tunnel its settings do not explain stays another VPN", auto,
			Inputs{Router: true, GL: true, Intent: tsOff, OtherVPN: "wgclient1", WireGuard: full("wgclient1")}, config.ProfileNone,
			checks.Tunnel{Kind: checks.TunnelOther, Interface: "wgclient1"}, "another VPN"},
		{"stock OpenWrt client on", auto, Inputs{Router: true, IntentErr: noGL, TS: absent, VPN: vpn(stock), OtherVPN: "wg0", WireGuard: full("wg0")},
			config.ProfileHome, checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wg0"}, "WireGuard client on (wg0)"},
		{"stock OpenWrt, a tunnel set up by hand", auto, Inputs{Router: true, IntentErr: noGL, TS: absent, OtherVPN: "home", WireGuard: full("home")},
			config.ProfileHome, checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "home"}, "WireGuard client on (home)"},
		{"stock OpenWrt, WireGuard to one subnet is not the tunnel", auto, Inputs{Router: true, IntentErr: noGL, TS: absent, WireGuard: split},
			config.ProfileNone, checks.Tunnel{}, "no tunnel"},
		{"a laptop reads none of it", auto, Inputs{IntentErr: errNotRouter, TS: absent, VPN: vpn(stock)}, config.ProfileNone, checks.Tunnel{}, "no tunnel"},
	}
	for _, c := range cases {
		got := Resolve(c.base, c.in)
		if got.Profile != c.want || got.Tunnel != c.tunnel || !strings.Contains(got.Source, c.source) {
			t.Errorf("%s: got %s with tunnel %+v", c.name, got, got.Tunnel)
		}
		if c.tunnel.Kind != checks.TunnelWireGuard && c.want != config.ProfileDirect && strings.Contains(got.Source, "WireGuard client o") {
			t.Errorf("%s: the source must not credit the WireGuard client: %q", c.name, got.Source)
		}
	}
	ts := Resolve(auto, Inputs{Router: true, GL: true, Intent: platform.ExitNodeIntent{Enabled: true}, VPN: vpn(glOff)})
	if strings.Contains(ts.Source, "WireGuard") {
		t.Errorf("Tailscale's own reason stands: %q", ts.Source)
	}
}
