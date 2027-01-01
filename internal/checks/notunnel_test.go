package checks

// Behavior without a tunnel, without GL firmware, and without a configured
// router: a stranger's first run must report, not fail on what is missing.

import (
	"context"
	"io/fs"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

func TestPlainOpenWrtSkips(t *testing.T) {
	missing := func(string) ([]platform.UCISection, error) { return nil, fs.ErrNotExist }
	o := RemoteAccess{ReadUCI: missing, Processes: func() ([]string, error) { return nil, nil }}.Run(context.Background())
	if o.Status != Skip || !strings.Contains(o.Detail, "not GL firmware") {
		t.Errorf("remote-access without gl-cloud: %+v", o)
	}
	o = WiFiSecurity{ReadWireless: func() ([]platform.UCISection, error) { return nil, fs.ErrNotExist }}.Run(context.Background())
	if o.Status != Skip {
		t.Errorf("wifi-security without wireless config: %+v", o)
	}
}

// Under none, an ISP resolver is reported, not judged; with AdGuard
// upstreams configured the usual rules still apply.
func TestResolverWithoutTunnel(t *testing.T) {
	isp := fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.53"}}}
	o := ResolverIdentity{Resolver: isp, Profile: config.ProfileNone}.Run(context.Background())
	if o.Status != Pass || o.Value != "198.51.100.53" || o.Fix != nil {
		t.Errorf("none: %+v", o)
	}
	// An allowed resolver under none says nothing about AdGuard, which has
	// no upstream here (seen on a stock OpenWrt VM whose uplink forwards to
	// an allowed operator).
	allowed := ResolverIdentity{Resolver: isp, Profile: config.ProfileNone, AllowNets: prefixes("198.51.100.0/24")}
	if o := allowed.Run(context.Background()); o.Status != Pass || !strings.Contains(o.Detail, "matches 198.51.100.0/24") ||
		!strings.Contains(o.Detail, "not the path to it") || strings.Contains(o.Detail, "AdGuard") {
		t.Errorf("none, allowed range: %+v", o)
	}
	home := fakeResolver{hosts: map[string][]string{whoamiName: {"192.168.1.1"}}}
	if o := (ResolverIdentity{Resolver: home, Profile: config.ProfileNone}).Run(context.Background()); o.Status != Pass {
		t.Errorf("none, home router resolves: %+v", o)
	}
	withAdGuard := ResolverIdentity{Resolver: isp, Profile: config.ProfileNone, Upstreams: func() []string { return []string{"tls://dns.quad9.net"} }}
	if o := withAdGuard.Run(context.Background()); o.Status != Warn {
		t.Errorf("none with AdGuard upstreams: %+v", o)
	}
}

func TestEgressWithoutTunnel(t *testing.T) {
	cons := consensus{ok: true, addr: netip.MustParseAddr("198.51.100.7")}
	if o := judgeEgressV4(cons, config.ProfileNone, netip.Addr{}); o.Status != Pass || o.Value != "198.51.100.7" {
		t.Errorf("v4: %+v", o)
	}
	if o := judgeEgressV4(consensus{reason: "only one observer answered"}, config.ProfileNone, netip.Addr{}); o.Status != Warn {
		t.Errorf("v4 undetermined stays a warning: %+v", o)
	}
	if o := judgeEgressV6(consensus{ok: true, addr: netip.MustParseAddr("2001:db8::7")}, config.ProfileNone, netip.Prefix{}); o.Status != Pass {
		t.Errorf("v6: %+v", o)
	}
}

func TestSkipTunnelChecks(t *testing.T) {
	list := []Check{LeakWatchCheck{}, WiFiSecurity{}, TailscaleKey{}}
	SkipTunnelChecks(list, Tunnel{})
	if o := list[0].Run(context.Background()); o.Status != Skip || o.Detail != NoTunnelReason {
		t.Errorf("leak-watch: %+v", o)
	}
	if _, ok := list[1].(WiFiSecurity); !ok {
		t.Error("wifi-security is not a tunnel check")
	}
	if list[2].Info().ID != "tailscale-key" {
		t.Error("a skipped check keeps its identity")
	}
}

// An unconfigured laptop takes the router to be at the GL.iNet factory
// address, never at its own gateway. On any other network (here a home LAN
// at 192.168.50.1) the run is off the router: nothing is probed through
// that gateway, and a home exit at home cannot read as "Protected".
func TestUnconfiguredLaptopElsewhereIsOffRouter(t *testing.T) {
	homeGW := netip.MustParseAddr("192.168.50.1")
	laptop := netip.MustParseAddr("192.168.50.20")
	n := Network{
		Gateway:    platform.Gateway{IP: homeGW, Interface: "en0"},
		RouterAddr: netip.MustParseAddr(config.FallbackRouterLANIP),
		Locals:     []platform.LocalAddr{{Interface: "en0", Addr: laptop, Prefix: netip.MustParsePrefix("192.168.50.0/24")}},
		SourceAddr: routeAll(laptop),
	}
	if !n.OffRouter() || n.OnRouterLAN() {
		t.Fatal("a laptop behind another router must be off the router")
	}
	if g := n.guardOwnGear(homeGW); g.allowed {
		t.Errorf("the gateway was allowed: %+v", g)
	}
	if g := n.guardOwnGear(nasIP); g.allowed {
		t.Errorf("a tailnet address via another router was allowed: %+v", g)
	}
	if o := (OnRouterCheck{Net: n}).Run(context.Background()); o.Status != Warn || !strings.Contains(o.Detail, "not on the travel router") {
		t.Errorf("on-router: %+v", o)
	}
	if o := (DNSReliability{Net: n}).Run(context.Background()); o.Status != Skip {
		t.Errorf("dns-reliability: %+v", o)
	}

	r := Report{ExpectedEgress: string(config.ProfileHome), Results: []Result{
		{ID: "egress-ipv4", Status: Pass, Detail: "traffic exits through home"},
	}}
	r.OffRouter = QualifyOffRouter(n, r.Results)
	if v := r.Verdict(); v.Title != TitleOffRouter {
		t.Errorf("verdict %q, want %q", v.Title, TitleOffRouter)
	}

	// The same with nothing configured: no tunnel, and still off the router.
	r = Report{ExpectedEgress: string(config.ProfileNone), Results: []Result{
		{ID: "on-router", Status: Warn},
		{ID: "egress-ipv4", Status: Pass, Detail: "no tunnel configured: traffic exits at this public address"},
	}}
	r.OffRouter = QualifyOffRouter(n, r.Results)
	if v := r.Verdict(); v.Title != TitleOffRouter || v.Status != Warn {
		t.Errorf("none: verdict %q %s, want %q", v.Title, v.Status, TitleOffRouter)
	}
}

// Without a guess there is a router to compare DNS with: another server
// is a warning, as with a configured router_lan_ip.
func TestDNSPathDefaultRouter(t *testing.T) {
	c := DNSPath{Router: netip.MustParseAddr(config.FallbackRouterLANIP), ReadResolvConf: resolvConf("nameserver 192.168.50.1\n")}
	if o := c.Run(context.Background()); o.Status != Warn || o.Value != "192.168.50.1" {
		t.Fatalf("got %+v", o)
	}
}

func TestWANIdentityAdvice(t *testing.T) {
	n := leakNetwork()
	run := func(gl bool) Outcome {
		return WANIdentity{Net: n, GL: gl,
			InterfaceMAC: func(string) (net.HardwareAddr, error) {
				return net.HardwareAddr{0xa8, 0xbb, 0xcc, 0xdd, 0xee, 0xff}, nil
			},
			ReadNetwork: func() ([]platform.UCISection, error) { return nil, fs.ErrNotExist },
		}.Run(context.Background())
	}
	if o := run(true); !strings.Contains(o.Detail, "GL admin panel") {
		t.Errorf("GL: %q", o.Detail)
	}
	if o := run(false); strings.Contains(o.Detail, "GL") || !strings.Contains(o.Detail, "macaddr") {
		t.Errorf("plain OpenWrt: %q", o.Detail)
	}
}

func TestMaskReport(t *testing.T) {
	r := Report{
		ConfigErrors:   []string{`home_ip "203.0.113.10x": must be a public IPv4 address`, "home_ip 203.0.113.10 is wrong"},
		ExpectedSource: "router: exit node 100.64.0.20",
		Uplink:         &Uplink{Interface: "eth1", Gateway: "198.51.100.1"},
		Results:        []Result{{ID: "egress-ipv4", Status: Fail, Value: "198.51.100.4"}},
	}
	MaskReport(&r)
	if strings.Contains(r.ConfigErrors[1], "203.0.113.10") || r.Uplink.Gateway != "198.51.x.x" ||
		r.Results[0].Value != "198.51.x.x" || r.ExpectedSource != "router: exit node 100.64.0.20" {
		t.Fatalf("got %+v %+v", r, r.Uplink)
	}
	if strings.Contains(r.Verdict().Sentence, "198.51.100.4") {
		t.Errorf("sentence not masked: %q", r.Verdict().Sentence)
	}
}
