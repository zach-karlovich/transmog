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
