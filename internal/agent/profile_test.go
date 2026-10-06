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
// router: resolve the profile, run egress-ipv4 against where traffic
// really exits, and judge. "Protected" appears only when egress proved
// home.
func TestVerdictMatrix(t *testing.T) {
	var exitsAt netip.Addr
	obs := observers(t, &exitsAt)

	type tsCase struct {
		name string
		ts   platform.TailscaleState
	}
	tsCases := []tsCase{{"absent", tsAbsent}, {"logged out", tsLoggedOut}, {"exit node", tsExit}, {"no exit node", tsNoExit}}
	profiles := []config.Profile{config.ProfileHome, config.ProfileDirect, config.ProfileNone, config.ProfileUnset}

	// want[profile][intent present][ts] is the expected title.
	const (
		prot    = checks.TitleProtected
		failing = checks.TitleFailing
		direct  = checks.TitleDirect
		none    = checks.TitleNoTunnel
	)
	want := map[config.Profile]map[bool]map[string]string{
		config.ProfileHome: {
			true:  {"absent": failing, "logged out": failing, "exit node": prot, "no exit node": failing},
			false: {"absent": failing, "logged out": failing, "exit node": prot, "no exit node": direct},
		},
		config.ProfileDirect: {
			true:  {"absent": failing, "logged out": failing, "exit node": prot, "no exit node": failing},
			false: {"absent": direct, "logged out": direct, "exit node": prot, "no exit node": direct},
		},
		config.ProfileNone: {
			true:  {"absent": none, "logged out": none, "exit node": none, "no exit node": none},
			false: {"absent": none, "logged out": none, "exit node": none, "no exit node": none},
		},
		config.ProfileUnset: {
			true:  {"absent": failing, "logged out": failing, "exit node": prot, "no exit node": failing},
			false: {"absent": none, "logged out": none, "exit node": prot, "no exit node": direct},
		},
	}
	wantStatus := map[string]checks.Status{prot: checks.Pass, failing: checks.Fail, direct: checks.Warn, none: checks.Pass}

	for _, p := range profiles {
		for _, intent := range []bool{true, false} {
			for _, tc := range tsCases {
				name := fmt.Sprintf("profile %q, intent %v, tailscaled %s", p, intent, tc.name)
				base := checks.ExpectedProfile{Profile: p, Source: "config"}
				if p == config.ProfileUnset {
					base.Source = "auto"
				}
				in := Inputs{Router: true, TS: tc.ts, SwitchErr: errors.New("no switch"), TunnelConfigured: true}
				if intent {
					in.Intent = platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
				} else {
					in.IntentErr = errors.New("not GL firmware")
				}
				expect := Resolve(base, in)

				// Traffic exits at home only while tailscaled uses the exit node.
				exitsAt = hotelIP
				if tc.ts.Running() && len(tc.ts.Status.ExitNode) > 0 {
					exitsAt = homeIP
				}
				egress := runCheck(checks.EgressV4{Client: http.DefaultClient, Observers: obs, Expect: expect, Home: homeIP})
				r := checks.Report{Scope: checks.ScopeRouter, ExpectedEgress: string(expect.Profile), ExpectedSource: expect.Source,
					Results: []checks.Result{egress, {ID: "wifi-security", Status: checks.Pass}}}
				v := r.Verdict()

				if w := want[p][intent][tc.name]; v.Title != w || v.Status != wantStatus[w] {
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
