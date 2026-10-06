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

// Without Plex, the http service that proves the path reaches home is
// also acl-blocked's positive control, so the ACL check runs for setups
// without a NAS. With a NAS, Plex's port is, as before.
func TestHomeProofControl(t *testing.T) {
	server := netip.MustParseAddr("100.64.0.20")
	hass := config.Service{Name: "hass", Addr: server, Probe: config.ProbeHTTP, Port: 8123, Contains: "Home Assistant"}
	net := checks.Network{}
	noNAS := &config.Config{Services: []config.Service{{Name: "web", Addr: server, Probe: config.ProbeTCP, Port: 80}, hass}}
	nas, _ := nasProof(noNAS)
	proof, control, anchor := homeProof(noNAS, net, nas)
	if anchor == nil || proof != checks.Prover(anchor) || control != netip.AddrPortFrom(server, 8123) {
		t.Fatalf("anchor: proof %T control %v anchor %v", proof, control, anchor)
	}
	withNAS := &config.Config{NAS: config.NAS{Addr: netip.MustParseAddr("100.64.0.10"), PlexPort: 32400}, Services: noNAS.Services}
	nas, _ = nasProof(withNAS)
	proof, control, anchor = homeProof(withNAS, net, nas)
	if anchor != nil || proof != checks.Prover(nas) || control.Port() != 32400 {
		t.Fatalf("nas: proof %T control %v anchor %v", proof, control, anchor)
	}
	nothing := &config.Config{Services: noNAS.Services[:1]}
	if _, control, _ := homeProof(nothing, net, nil); control.IsValid() {
		t.Fatalf("nothing proves home, yet control %v", control)
	}
}

// A pinned http service on the router cannot prove home: the router
// answers whether or not the tunnel is up. It is no anchor and no control,
// every probe that needs the proof skips with why, and so does acl-blocked.
func TestRouterAnchorProvesNothing(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"router_lan_ip": "192.168.8.1",
		"services": [{"name": "admin", "host": "192.168.8.1", "probe": "http", "port": 80, "contains": "router"}],
		"acl": {"blocked": ["100.64.0.40:22"]}}`))
	if err != nil {
		t.Fatalf("a router anchor is a note, not an error: %v", err)
	}
	if _, ok := cfg.ServiceAnchor(); ok {
		t.Fatal("a service on the router became the anchor")
	}
	nas, _ := nasProof(cfg)
	proof, control, anchor := homeProof(cfg, checks.Network{}, nas)
	if control.IsValid() || anchor != nil {
		t.Fatalf("control %v anchor %v", control, anchor)
	}
	if err := proof.Verify(context.Background()); err == nil || !strings.Contains(err.Error(), "on the router") {
		t.Fatalf("proof: %v", err)
	}
	for _, c := range (wiring{cfg: cfg}).checks() {
		if acl, ok := c.(checks.ACLBlocked); ok {
			got := acl.Run(context.Background())
			if got.Status != checks.Skip || !strings.Contains(got.Detail, "cannot prove the path reaches home") {
				t.Fatalf("acl-blocked: %s %q", got.Status, got.Detail)
			}
			return
		}
	}
	t.Fatal("no acl-blocked check")
}

// An anchor on the router's own tailnet address answers whether or not the
// path reaches home, so it proves nothing either; only the run can tell.
func TestOwnTailnetAnchorProvesNothing(t *testing.T) {
	cfg, err := config.Parse([]byte(`{"services": [{"name": "self", "host": "100.64.0.9", "probe": "http", "port": 8088, "contains": "transmog"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	network := checks.Network{Locals: []platform.LocalAddr{{Interface: "tailscale0", Addr: netip.MustParseAddr("100.64.0.9")}}}
	nas, _ := nasProof(cfg)
	proof, control, anchor := homeProof(cfg, network, nas)
	if control.IsValid() || anchor != nil {
		t.Fatalf("control %v anchor %v", control, anchor)
	}
	if err := proof.Verify(context.Background()); err == nil || !strings.Contains(err.Error(), "own address") {
		t.Fatalf("proof: %v", err)
	}
	if note := noControl(cfg, network); !strings.Contains(note, "own address") {
		t.Fatalf("noControl = %q", note)
	}
	// The same service on another tailnet device is a fine anchor.
	if _, control, _ := homeProof(cfg, checks.Network{}, nas); !control.IsValid() {
		t.Fatal("an anchor elsewhere on the tailnet lost its control")
	}
}

// The router probes SSH on the tailnet's other online devices, but only
// its own gear: not the NAS or exit node (they have their own targets),
// not a node shared in or out, not a Mullvad exit node, not another
// tailnet's name, not another member's device.
func TestPeerTargetsAreOurGear(t *testing.T) {
	nas, exit := netip.MustParseAddr("100.64.0.10"), netip.MustParseAddr("100.64.0.20")
	cfg := &config.Config{NAS: config.NAS{Addr: nas}, ExitNode: config.ExitNode{Addr: exit}}
	peer := func(name string, online bool, user int64, addr string) platform.TailscalePeer {
		return platform.TailscalePeer{HostName: name, DNSName: name + ".tail1234.ts.net", Online: online, UserID: user,
			Addrs: []netip.Addr{netip.MustParseAddr(addr)}}
	}
	sharee, altShared, mullvad, foreign := peer("sharee", true, 1, "100.64.0.34"), peer("alt", true, 1, "100.64.0.36"),
		peer("us-nyc-wg-301", true, 1, "100.64.0.37"), peer("visitor", true, 1, "100.64.0.38")
	sharee.ShareeNode, altShared.AltSharerUserID, mullvad.Location = true, 3, true
	foreign.DNSName = "visitor.tail5678.ts.net"
	server := peer("server", true, 9, "100.64.0.35")
	server.Tags = []string{"tag:server"}
	ts := platform.TailscaleState{
		Status: platform.TailscaleStatus{UserID: 1, DNSName: "router.tail1234.ts.net"},
		Peers: []platform.TailscalePeer{
			peer("nas", true, 1, nas.String()), peer("exit", true, 1, exit.String()),
			peer("phone", true, 1, "100.64.0.31"), peer("asleep", false, 1, "100.64.0.32"),
			peer("friend", true, 2, "100.64.0.33"), sharee, altShared, mullvad, foreign, server,
		},
	}
	w := wiring{cfg: cfg, ts: ts, net: checks.Network{OnRouter: true}}
	var got []string
	for _, t := range w.peerTargets() {
		got = append(got, t.String())
	}
	if want := "100.64.0.31:22 100.64.0.35:22"; strings.Join(got, " ") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
	w.net.OnRouter = false
	if w.peerTargets() != nil {
		t.Fatal("a laptop probes no peers")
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

// The kill switch vital is read from fail-closed, not copied from the
// setting: a setting that is on with its rules missing shows "off".
func TestKillSwitchState(t *testing.T) {
	fc := func(status checks.Status, value string) []checks.Result {
		return []checks.Result{{ID: "egress-ipv4", Status: checks.Pass, Value: "fail-closed"}, {ID: "fail-closed", Status: status, Value: value}}
	}
	for _, c := range []struct {
		setting bool
		results []checks.Result
		want    string
	}{
		{true, fc(checks.Pass, "fail-closed"), "on"},
		{false, fc(checks.Pass, "fail-closed"), "on"},
		{true, fc(checks.Warn, "fail-closed, unmodeled mark"), "on"},
		{true, fc(checks.Warn, "tunnel down, LAN held"), "on"},
		{false, fc(checks.Pass, "in tunnel"), "off"},
		{true, fc(checks.Fail, "fail-open"), "off"},
		{false, fc(checks.Warn, "tunnel down"), "off"},
		{true, fc(checks.Fail, "leaking now"), "on (setting)"},
		{false, fc(checks.Warn, "rules unreadable"), "off (setting)"},
		{true, fc(checks.Skip, "fail-closed"), "on (setting)"},
		{false, nil, "off (setting)"},
	} {
		if got := killSwitchState(c.setting, c.results); got != c.want {
			t.Errorf("setting %v, %v: got %q, want %q", c.setting, c.results, got, c.want)
		}
	}
}
