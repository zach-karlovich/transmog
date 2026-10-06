package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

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

// A port the user lists as an open service is not also required blocked,
// and each host's first open port is its control, the NAS by Plex.
func TestServicePorts(t *testing.T) {
	server := netip.MustParseAddr("100.64.0.20")
	nas := netip.MustParseAddr("100.64.0.10")
	cfg := &config.Config{
		NAS: config.NAS{Addr: nas, PlexPort: 32400},
		Services: []config.Service{
			{Name: "hass", Addr: server, Probe: config.ProbeHTTP, Port: 8123},
			{Name: "server", Addr: server, Probe: config.ProbePing},
			{Name: "server-ssh", Addr: server, Probe: config.ProbeBlocked, Port: 22},
			{Name: "web", Addr: server, Probe: config.ProbeTCP, Port: 80},
			{Name: "nas-web", Addr: nas, Probe: config.ProbeTCP, Port: 5000},
		}}
	in := []netip.AddrPort{netip.AddrPortFrom(server, 22), netip.AddrPortFrom(server, 8123)}
	if got := withoutServices(cfg, in); len(got) != 1 || got[0].Port() != 22 {
		t.Fatalf("withoutServices: %v", got)
	}
	hc := hostControls(cfg)
	if hc[server].Port() != 8123 || hc[nas].Port() != 32400 || len(hc) != 2 {
		t.Fatalf("hostControls: %v", hc)
	}
}

// Every check the page can show explains itself.
func TestEveryCheckHasAbout(t *testing.T) {
	cfg := config.Default()
	list := wiring{cfg: cfg}.checks()
	list = append(list, preconditions(checks.ScopeClient)...)
	list = append(list, speedCheck(cfg, nil))
	for _, c := range list {
		id := c.Info().ID
		if checks.About[id] == "" {
			t.Errorf("%s has no entry in checks.About", id)
		}
		if checks.Names[id] == "" {
			t.Errorf("%s has no entry in checks.Names", id)
		}
		if _, ok := checks.SectionTitles[c.Info().Category]; !ok {
			t.Errorf("%s: category %q has no section title", id, c.Info().Category)
		}
	}
}

// Under none the tunnel checks skip with the reason; the rest run.
func TestNoTunnelSkips(t *testing.T) {
	w := wiring{cfg: config.Default(), expect: checks.ExpectedProfile{Profile: config.ProfileNone}, ts: platform.TailscaleState{Absent: true}}
	skipped := map[string]bool{}
	for _, c := range w.checks() {
		if checks.IsTunnelCheck(c.Info().ID) {
			if o := c.Run(context.Background()); o.Status != checks.Skip || o.Detail != checks.NoTunnelReason {
				t.Errorf("%s: %+v", c.Info().ID, o)
			}
			skipped[c.Info().ID] = true
		}
	}
	for _, id := range []string{"fail-closed", "lan-leak", "leak-watch", "tailscale-key", "tailnet-routes", "acl-blocked", "plex-identity", "nas-ping"} {
		if !skipped[id] {
			t.Errorf("%s did not skip", id)
		}
	}
}

// TRANSMOG_SMOKE=1 runs the whole pipeline on this machine, as a stranger
// would without a config: it uses the network (public IP observers, STUN),
// so `make test` leaves it out. Without Tailscale here it must resolve none.
func TestSmokeRunWithoutConfig(t *testing.T) {
	if os.Getenv("TRANSMOG_SMOKE") == "" {
		t.Skip("set TRANSMOG_SMOKE=1 to run against the real network")
	}
	scope := checks.ScopeClient
	if platform.IsRouter() {
		scope = checks.ScopeRouter
	}
	config.SetRouterDetector(RouterDetector(scope))
	defer config.SetRouterDetector(nil)
	cfg := config.Default()
	base, _ := ExpectedProfile(cfg, "")
	r := New(scope, "smoke").Run(context.Background(), cfg, base, false, Hooks{})
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("profile %s (%s); verdict %+v; posture %+v", r.ExpectedEgress, r.ExpectedSource, r.Verdict(), r.Posture())
	ts := platform.ReadTailscale(context.Background(), platform.TailscaleSocket)
	if ts.Absent && r.ExpectedEgress != string(config.ProfileNone) {
		t.Errorf("no tailscaled and no config must resolve none, got %s (%s)", r.ExpectedEgress, r.ExpectedSource)
	}
	if !strings.Contains(string(b), `"verdict"`) || !strings.Contains(string(b), `"posture"`) {
		t.Errorf("report JSON lacks verdict or posture")
	}
}

// A laptop never guesses the router from its gateway: there is no detector,
// so config falls back to the GL.iNet factory address.
func TestRouterDetectorRouterOnly(t *testing.T) {
	if RouterDetector(checks.ScopeClient) != nil {
		t.Fatal("a laptop must not detect the router")
	}
	if RouterDetector(checks.ScopeRouter) == nil {
		t.Fatal("the router must detect its own LAN address")
	}
}
