package main

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestExpectedProfilePrecedence(t *testing.T) {
	cfg := &config.Config{Profile: config.ProfileHome}
	tests := []struct {
		name   string
		cfg    *config.Config
		flag   string
		want   config.Profile
		source string
	}{
		{"flag wins over config", cfg, "direct", config.ProfileDirect, "flag"},
		{"config when no flag", cfg, "", config.ProfileHome, "config"},
		{"unset", &config.Config{}, "", config.ProfileUnset, "unset"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expectedProfile(tt.cfg, tt.flag)
			if err != nil || got.Profile != tt.want || got.Source != tt.source {
				t.Fatalf("got %+v %v", got, err)
			}
		})
	}
	if _, err := expectedProfile(cfg, "mullvad"); err == nil {
		t.Fatal("unknown --expect must be rejected")
	}
}

func TestLiveProfile(t *testing.T) {
	cfg := checks.ExpectedProfile{Profile: config.ProfileHome, Source: "config"}
	flag := checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "flag"}
	exitNode := []netip.Addr{netip.MustParseAddr("100.64.0.20")}
	tests := []struct {
		name   string
		base   checks.ExpectedProfile
		st     platform.TailscaleStatus
		err    error
		want   config.Profile
		source string
	}{
		{"exit node in use", cfg, platform.TailscaleStatus{BackendState: "Running", ExitNode: exitNode},
			nil, config.ProfileHome, "tailscale exit node 100.64.0.20"},
		{"no exit node", cfg, platform.TailscaleStatus{BackendState: "Running"},
			nil, config.ProfileDirect, "tailscale, no exit node"},
		{"tailscale stopped keeps config", cfg, platform.TailscaleStatus{BackendState: "Stopped"},
			nil, config.ProfileHome, "config (tailscale stopped)"},
		{"unreadable keeps config", cfg, platform.TailscaleStatus{},
			errors.New("no socket"), config.ProfileHome, "config (tailscale unreadable)"},
		{"flag wins", flag, platform.TailscaleStatus{BackendState: "Running", ExitNode: exitNode},
			nil, config.ProfileDirect, "flag"},
	}
	for _, tt := range tests {
		got := liveProfile(tt.base, tt.st, tt.err)
		if got.Profile != tt.want || got.Source != tt.source {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
}

func TestRouterProfile(t *testing.T) {
	cfg := checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "config"}
	exitNode := netip.MustParseAddr("100.64.0.20")
	other := netip.MustParseAddr("100.64.0.30")
	running := func(exit ...netip.Addr) platform.TailscaleStatus {
		return platform.TailscaleStatus{BackendState: "Running", ExitNode: exit}
	}
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: exitNode}
	tests := []struct {
		name   string
		base   checks.ExpectedProfile
		r      routerState
		want   config.Profile
		source string
	}{
		{"intent home, in use", cfg, routerState{intent: home, switchOn: true, ts: running(exitNode)},
			config.ProfileHome, "router: exit node 100.64.0.20, switch on"},
		// The case this exists for: tailscaled dropped the exit node, so
		// home is still expected and egress fails.
		{"intent home, tailscaled lost it", cfg, routerState{intent: home, ts: running()},
			config.ProfileHome, "router: exit node 100.64.0.20, switch off; tailscaled is not using it"},
		{"intent home, other exit node", cfg, routerState{intent: home, ts: running(other)},
			config.ProfileHome, "router: exit node 100.64.0.20, switch off; tailscaled uses 100.64.0.30"},
		{"intent home, tailscale stopped", cfg, routerState{intent: home, switchErr: errors.New("no gpio"), ts: platform.TailscaleStatus{BackendState: "Stopped"}},
			config.ProfileHome, "router: exit node 100.64.0.20; tailscale stopped"},
		{"no exit node set", cfg, routerState{intent: platform.ExitNodeIntent{Enabled: true}, ts: running()},
			config.ProfileDirect, "router: no exit node set, switch off"},
		{"tailscale disabled", cfg, routerState{intent: platform.ExitNodeIntent{ExitNode: exitNode}},
			config.ProfileDirect, "router: tailscale disabled, switch off"},
		{"no GL setting falls back to tailscaled", cfg, routerState{intentErr: errors.New("absent"), ts: running(exitNode)},
			config.ProfileHome, "tailscale exit node 100.64.0.20"},
		{"flag wins", checks.ExpectedProfile{Profile: config.ProfileDirect, Source: "flag"}, routerState{intent: home},
			config.ProfileDirect, "flag"},
	}
	for _, tt := range tests {
		got := routerProfile(tt.base, tt.r)
		if got.Profile != tt.want || got.Source != tt.source {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
}

func TestDetectScopeOverride(t *testing.T) {
	if s, err := detectScope("router"); err != nil || s != checks.ScopeRouter {
		t.Fatalf("got %v %v", s, err)
	}
	if _, err := detectScope("laptop"); err == nil {
		t.Fatal("invalid scope must be rejected")
	}
}

func TestDispatchExitCodes(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := dispatch(nil, &out, &errOut); code != exitUsage {
		t.Errorf("no args: %d", code)
	}
	if code := dispatch([]string{"serve", "--listen", "0.0.0.0:8088"}, &out, &errOut); code != exitUsage ||
		!strings.Contains(errOut.String(), "every interface") {
		t.Errorf("serve on a wildcard: %d %q", code, errOut.String())
	}
	errOut.Reset()
	if code := dispatch([]string{"serve", "--listen", "8.8.8.8:8088"}, &out, &errOut); code != exitUsage {
		t.Errorf("serve on a public address: %d", code)
	}
	if code := dispatch([]string{"version"}, &out, &errOut); code != exitOK || !strings.Contains(out.String(), version) {
		t.Errorf("version: %d %q", code, out.String())
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte(`{"nas": {"host": "8.8.8.8"}}`), 0o600)
	errOut.Reset()
	if code := dispatch([]string{"run", "--config", bad}, &out, &errOut); code != exitUsage ||
		!strings.Contains(errOut.String(), "not a tailnet address") {
		t.Errorf("bad config: %d %q", code, errOut.String())
	}
}

func TestACLTargets(t *testing.T) {
	cfg := &config.Config{
		NAS:        config.NAS{Addr: netip.MustParseAddr("100.64.0.10"), BlockedPorts: []int{22, 445}},
		ExitNode:   config.ExitNode{Addr: netip.MustParseAddr("100.64.0.20"), BlockedPorts: []int{22}},
		ACLBlocked: []netip.AddrPort{netip.MustParseAddrPort("100.64.0.30:80")},
	}
	var got []string
	for _, t := range aclTargets(cfg) {
		got = append(got, t.String())
	}
	want := "100.64.0.10:22 100.64.0.10:445 100.64.0.20:22 100.64.0.30:80"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
	if len(aclTargets(&config.Config{})) != 0 {
		t.Fatal("no config, no targets")
	}
}

func TestPlanKillSwitch(t *testing.T) {
	ks := func(iif string) platform.Rule {
		return platform.Rule{Priority: checks.KillSwitchPriority, Action: platform.ActBlackhole, IIF: iif}
	}
	bridges := []string{"br-guest", "br-lan"}

	p := planKillSwitch(true, bridges, platform.Policy{Rules: []platform.Rule{ks("br-lan"), ks("br-old")}})
	if strings.Join(p.add, ",") != "br-guest" || strings.Join(p.keep, ",") != "br-lan" || strings.Join(p.remove, ",") != "br-old" {
		t.Errorf("on: %+v", p)
	}
	p = planKillSwitch(false, bridges, platform.Policy{Rules: []platform.Rule{ks("br-lan"), {Priority: 9920, Action: platform.ActBlackhole, IIF: "br-lan"}}})
	if len(p.add) != 0 || strings.Join(p.remove, ",") != "br-lan" {
		t.Errorf("off must remove only our own rules: %+v", p)
	}
}

// Every check the page can show explains itself.
func TestEveryCheckHasAbout(t *testing.T) {
	cfg := &config.Config{}
	list := buildChecks(cfg, checks.ExpectedProfile{}, checks.Network{})
	list = append(list, preconditions(checks.ScopeClient)...)
	list = append(list, speedCheck(cfg, nil))
	for _, c := range list {
		id := c.Info().ID
		if checks.About[id] == "" {
			t.Errorf("%s has no entry in checks.About", id)
		}
		if _, ok := checks.SectionTitles[c.Info().Category]; !ok {
			t.Errorf("%s: category %q has no section title", id, c.Info().Category)
		}
	}
}

func TestSetupJSONHelpers(t *testing.T) {
	doc := map[string]any{"exit_node": map[string]any{"host": "100.64.0.20", "blocked_ports": []any{22.0, 6443.0}}}
	if str(doc, "exit_node", "host") != "100.64.0.20" || str(doc, "nas", "host") != "" {
		t.Fatal("str")
	}
	set(doc, "100.64.0.30", "nas", "host")
	set(doc, "100.64.0.21", "exit_node", "host")
	if str(doc, "nas", "host") != "100.64.0.30" || str(doc, "exit_node", "host") != "100.64.0.21" {
		t.Fatalf("set: %v", doc)
	}
	// Values setup does not manage survive.
	if ports := doc["exit_node"].(map[string]any)["blocked_ports"].([]any); len(ports) != 2 {
		t.Fatalf("blocked_ports lost: %v", doc)
	}
	if pick("kept", "found") != "kept" || pick("", "found") != "found" {
		t.Fatal("pick")
	}
}

// A port the user lists as an open service is not also required blocked.
func TestWithoutServicesDropsOpenPorts(t *testing.T) {
	server := netip.MustParseAddr("100.64.0.20")
	cfg := &config.Config{Services: []config.Service{
		{Name: "hass", Addr: server, Probe: config.ProbeHTTP, Port: 8123},
		{Name: "server", Addr: server, Probe: config.ProbePing},
		{Name: "server-ssh", Addr: server, Probe: config.ProbeBlocked, Port: 22},
	}}
	in := []netip.AddrPort{netip.AddrPortFrom(server, 22), netip.AddrPortFrom(server, 8123)}
	got := withoutServices(cfg, in)
	if len(got) != 1 || got[0].Port() != 22 {
		t.Fatalf("got %v", got)
	}
}

// On the router, `transmog run` over ssh starts in /root, where there is no
// config.local.json: it must use the installed config, not defaults.
func TestPickConfigPath(t *testing.T) {
	has := func(paths ...string) func(string) bool {
		return func(p string) bool {
			for _, x := range paths {
				if x == p {
					return true
				}
			}
			return false
		}
	}
	cases := []struct {
		name   string
		exists func(string) bool
		want   string
	}{
		{"laptop checkout", has(localConfig), localConfig},
		{"router over ssh", has(installedConfig), installedConfig},
		{"both: the local file wins", has(localConfig, installedConfig), localConfig},
		{"neither: local, so the not-found note names it", has(), localConfig},
	}
	for _, c := range cases {
		if got := pickConfigPath(c.exists); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}
