package checks

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

var (
	wgHome  = ExpectedProfile{Profile: config.ProfileHome, Tunnel: Tunnel{Kind: TunnelWireGuard, Interface: "wg0"}}
	glBlock = Tunnel{Kind: TunnelWireGuard, Interface: "wgclient1", GL: true, Mark: 0x1000, KillSwitch: true}
	allV4   = []netip.Prefix{anyV4}
)

func TestWireGuardCheck(t *testing.T) {
	now := time.Unix(1800000000, 0)
	peer := func(age time.Duration, keepalive time.Duration, allowed []netip.Prefix) platform.WGPeer {
		p := platform.WGPeer{Endpoint: netip.MustParseAddrPort("203.0.113.10:51820"), Keepalive: keepalive, AllowedIPs: allowed}
		if age >= 0 {
			p.LastHandshake = now.Add(-age)
		}
		return p
	}
	dev := func(name string, p platform.WGPeer) []platform.WGDevice {
		return []platform.WGDevice{{Name: "other", Peers: []platform.WGPeer{peer(time.Hour, 0, nil)}}, {Name: name, Peers: []platform.WGPeer{p}}}
	}
	cases := []struct {
		name    string
		expect  ExpectedProfile
		devices []platform.WGDevice
		err     error
		status  Status
		value   string
		detail  string
	}{
		{"fresh handshake", wgHome, dev("wg0", peer(40*time.Second, 25*time.Second, allV4)), nil, Pass, "handshake 40s ago", "203.0.113.10:51820"},
		{"at the limit", wgHome, dev("wg0", peer(180*time.Second, 25*time.Second, allV4)), nil, Pass, "handshake 3m0s ago", ""},
		{"stale with keepalive: dead", wgHome, dev("wg0", peer(6*time.Minute, 25*time.Second, allV4)), nil, Fail, "handshake 6m0s ago", "stopped answering"},
		{"stale without keepalive: idle or dead", wgHome, dev("wg0", peer(6*time.Minute, 0, allV4)), nil, Warn, "handshake 6m0s ago", "keepalive is off"},
		{"never", wgHome, dev("wg0", peer(-1, 25*time.Second, allV4)), nil, Fail, "no handshake", "has not completed a handshake"},
		{"one subnet only", wgHome, dev("wg0", peer(40*time.Second, 25*time.Second, []netip.Prefix{netip.MustParsePrefix("192.168.50.0/24")})), nil,
			Warn, "split tunnel", "192.168.50.0/24"},
		{"interface missing", wgHome, dev("wg9", peer(40*time.Second, 0, allV4)), nil, Fail, "no interface", "wg0"},
		{"client on, no interface assigned", ExpectedProfile{Profile: config.ProfileHome, Tunnel: Tunnel{Kind: TunnelWireGuard}}, nil, nil, Fail, "no interface", ""},
		{"unreadable", wgHome, nil, errors.New("operation not permitted"), Warn, "unreadable", "operation not permitted"},
		{"client off", ExpectedProfile{Profile: config.ProfileDirect, Tunnel: wgHome.Tunnel}, nil, nil, Skip, "", "off"},
		{"another tunnel", ExpectedProfile{Profile: config.ProfileHome}, nil, nil, Skip, "", "not WireGuard"},
	}
	for _, c := range cases {
		o := WireGuard{Expect: c.expect, Now: func() time.Time { return now },
			Read: func() ([]platform.WGDevice, error) { return c.devices, c.err }}.Run(context.Background())
		if o.Status != c.status || o.Value != c.value || !strings.Contains(o.Detail, c.detail) {
			t.Errorf("%s: got %s %q %q", c.name, o.Status, o.Value, o.Detail)
		}
	}
	if (WireGuard{}).Info().Impact != Health {
		t.Error("a dead tunnel is explained here and judged by the egress and leak checks: health, not protection")
	}
}

// stockWG is stock OpenWrt with a full-tunnel WireGuard interface, as read
// from a test VM (OpenWrt 25.12): the tunnel holds the main table's default
// route and the uplink keeps a host route to the tunnel's endpoint. behind
// adds an uplink default route at a higher metric.
func stockWG(dev string, up, behind bool) platform.Policy {
	p := platform.Policy{
		Rules: []platform.Rule{ruleLookup(32766, 254)},
		Routes: []platform.Route{
			{Table: 254, Dst: netip.MustParsePrefix("203.0.113.10/32"), Type: platform.RouteUnicast, Dev: "apclix0", Gateway: netip.MustParseAddr("172.20.10.1")},
		},
	}
	if up {
		p.Routes = append(p.Routes, platform.Route{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: dev})
	}
	if behind {
		p.Routes = append(p.Routes, platform.Route{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: "apclix0", Metric: 10})
	}
	return p
}

func TestFailClosedWireGuard(t *testing.T) {
	noBlock := glBlock
	noBlock.KillSwitch = false
	noBlackhole := glVPNPolicy("wgclient1", true)
	noBlackhole.Routes = noBlackhole.Routes[:1] // the uplink default only
	noBlackhole.Routes = append(noBlackhole.Routes, platform.Route{Table: 1001, Dst: anyV4, Type: platform.RouteUnicast, Dev: "wgclient1"})
	noBlackhole.Rules = append([]platform.Rule{}, noBlackhole.Rules...)
	noBlackhole.Rules[2] = ruleLookup(9000, 254) // and a rule that sends marked traffic on to main
	// GL with the tunnel's own rule gone: its mark falls through to main.
	ruleGone := glVPNPolicy("wgclient1", true)
	ruleGone.Rules = []platform.Rule{ruleGone.Rules[0], ruleLookup(9000, 254), ruleGone.Rules[3]}

	stock := func(dev string) Tunnel { return Tunnel{Kind: TunnelWireGuard, Interface: dev} }
	cases := []struct {
		name       string
		tunnel     Tunnel
		pol        platform.Policy
		killSwitch bool // transmog's own
		status     Status
		value      string
		detail     string
	}{
		{"GL, block on", glBlock, glVPNPolicy("wgclient1", true), false, Pass, "fail-closed", "blackhole route in table 1001"},
		{"GL, block off", noBlock, glVPNPolicy("wgclient1", true), false, Pass, "in tunnel", "\"Block Non-VPN Traffic\" is off"},
		{"GL, tunnel down, block on", glBlock, glVPNPolicy("wgclient1", false), false, Warn, "tunnel down, LAN held", "dropped instead of leaking"},
		{"GL, tunnel down, block off", noBlock, glVPNPolicy("wgclient1", false), false, Warn, "tunnel down", "sends its traffic out directly"},
		{"GL, block on but no blackhole route", glBlock, noBlackhole, false, Warn, "in tunnel, block not seen", "not confirmed"},
		{"GL, the tunnel's mark leaves by the uplink", glBlock, ruleGone, false, Fail, "leaking now", "mark 0x1000 leaves via apclix0"},
		{"GL, client on but no interface yet", Tunnel{Kind: TunnelWireGuard, GL: true, KillSwitch: true}, glVPNPolicy("wgclient1", false), false,
			Warn, "tunnel down", "has not created its interface"},
		{"stock, nothing behind the tunnel", stock("wg0"), stockWG("wg0", true, false), false, Pass, "fail-closed", "no route"},
		{"stock, an interface with any name", stock("home"), stockWG("home", true, false), false, Pass, "fail-closed", "(home)"},
		{"stock, uplink route behind the tunnel", stock("wg0"), stockWG("wg0", true, true), false, Pass, "in tunnel", "firewall is not modeled"},
		{"stock, tunnel route gone, nothing behind", stock("wg0"), stockWG("wg0", false, false), false, Warn, "tunnel down, LAN held", ""},
		{"stock, LAN routed out the uplink", stock("wg0"), stockWG("wg0", false, true), false, Fail, "leaking now", "leaves via apclix0"},
		// Another VPN's interface is not the tunnel being checked.
		{"stock, LAN routed into another VPN", stock("wg0"), stockWG("tun0", true, false), false, Fail, "leaking now", "leaves via tun0"},
		{"stock, a PPPoE uplink is not a tunnel", stock("wg0"), stockWG("pppoe-wan", true, false), false, Fail, "leaking now", "leaves via pppoe-wan"},
		{"GL, the claim is about the traffic GL marks", glBlock, glVPNPolicy("wgclient1", true), false, Pass, "fail-closed", "traffic GL marks for this tunnel (0x1000)"},
		{"transmog's kill switch is not for this tunnel", glBlock, glVPNPolicy("wgclient1", true), true, Pass, "fail-closed", "built for Tailscale"},
	}
	for _, c := range cases {
		o := FailClosed{
			Expect:     ExpectedProfile{Profile: config.ProfileHome, Tunnel: c.tunnel},
			KillSwitch: c.killSwitch,
			Net:        routerNetwork(),
			ReadPolicy: func() (platform.Policy, error) { return c.pol, nil },
		}.Run(context.Background())
		if o.Status != c.status || o.Value != c.value || !strings.Contains(o.Detail, c.detail) {
			t.Errorf("%s: got %s %q %q", c.name, o.Status, o.Value, o.Detail)
		}
	}

	// GL's own "keep out of the VPN" mark (0x8000) is policy, not a leak:
	// the same tables under Tailscale's model would call it one.
	if r := RouteLAN(glVPNPolicy("wgclient1", true), LANInterfaces(routerNetwork())); len(r.Leaks) == 0 {
		t.Fatal("fixture: the plain model sees the 0x8000 path")
	}
	// A pass still becomes a warning on a router that routes IPv6.
	o := FailClosed{Expect: ExpectedProfile{Profile: config.ProfileHome, Tunnel: glBlock}, Net: routerNetwork(),
		ReadPolicy: func() (platform.Policy, error) { return glVPNPolicy("wgclient1", true), nil },
		V6Route:    func() bool { return true }}.Run(context.Background())
	if o.Status != Warn || !strings.HasSuffix(o.Value, IPv4Only) {
		t.Errorf("IPv6 route: got %+v", o)
	}
}

// A WireGuard interface is a tunnel whatever it is called, when the kernel
// says it is one.
func TestForeignTunnelByKind(t *testing.T) {
	lans := LANInterfaces(routerNetwork())
	pol := stockWG("home", true, false)
	if got := ForeignTunnel(pol, lans); got != "" {
		t.Errorf("by name alone \"home\" is not a tunnel: got %q", got)
	}
	if got := ForeignTunnel(pol, lans, "home"); got != "home" {
		t.Errorf("got %q", got)
	}
}

func TestEgressThroughWireGuard(t *testing.T) {
	pass := Outcome{Status: Pass, Value: "203.0.113.10", Detail: "traffic exits through home (the exit node)"}
	fail := Outcome{Status: Fail, Value: "198.51.100.7", Detail: "traffic is NOT exiting through home: exit node off, down, or bypassed"}
	none := Outcome{Status: Warn, Value: egressUndetermined, Detail: "egress undetermined: no observer returned a usable answer"}
	unset := Outcome{Status: Warn, Value: "203.0.113.10", Detail: "expected home egress but home_ip is not configured, so it cannot be verified"}

	if o := viaWireGuard(pass, wgHome, "traffic", ""); o.Detail != "traffic sent into the WireGuard tunnel (wg0) exits at home" {
		t.Errorf("pass: %q", o.Detail)
	}
	if o := viaWireGuard(fail, wgHome, "UDP", " too"); !strings.Contains(o.Detail, "does NOT exit at home_ip") || strings.Contains(o.Detail, "exit node") {
		t.Errorf("fail: %q", o.Detail)
	}
	if o := viaWireGuard(none, wgHome, "traffic", ""); o.Status != Warn || !strings.Contains(o.Detail, "cannot leave any other way") {
		t.Errorf("no answer: %+v", o)
	}
	if o := viaWireGuard(unset, wgHome, "traffic", ""); o.Detail != unset.Detail {
		t.Errorf("home_ip unset is left alone: %q", o.Detail)
	}
	for name, e := range map[string]ExpectedProfile{
		"Tailscale":  {Profile: config.ProfileHome},
		"client off": {Profile: config.ProfileDirect, Tunnel: wgHome.Tunnel},
	} {
		if o := viaWireGuard(pass, e, "traffic", ""); o.Detail != pass.Detail {
			t.Errorf("%s is untouched: %q", name, o.Detail)
		}
	}

	// The home IP changed: traffic exits at the tunnel's own far end.
	cons := consensus{ok: true, addr: ipB}
	o := homeChanged(Outcome{Status: Fail, Value: ipB.String()}, cons, ipA, ipB, true)
	if o.Status != Warn || o.Fix == nil || o.Fix.Key != "home_ip" || !strings.Contains(o.Detail, "WireGuard peer's own address") || strings.Contains(o.Detail, "Tailscale") {
		t.Errorf("home IP changed: %+v", o)
	}
}

// IPv6 through a WireGuard tunnel: an answer is judged, silence falls back
// to the router's own routing table, and a route there is a warning.
func TestEgressV6ThroughWireGuard(t *testing.T) {
	noRoute := func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, errors.New("network is unreachable") }
	route := func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8:5::2"), nil }
	silent := []config.Observer{serve(t, "a", hang()), serve(t, "b", hang())}
	onTunnel := func(netip.Addr) string { return "wg0" }
	onUplink := func(netip.Addr) string { return "apclix0" }
	cases := []struct {
		name      string
		observers []config.Observer
		source    func(netip.Addr) (netip.Addr, error)
		iface     func(netip.Addr) string
		status    Status
		value     string
	}{
		{"home's prefix", []config.Observer{serve(t, "a", reply("2001:db8:0:1::5")), serve(t, "b", reply("2001:db8:0:1::5"))}, route, nil, Pass, "2001:db8:0:1::5"},
		{"another prefix", []config.Observer{serve(t, "a", reply("2001:db8:ffff::5")), serve(t, "b", reply("2001:db8:ffff::5"))}, noRoute, nil, Fail, "2001:db8:ffff::5"},
		{"no answer, no route", silent, noRoute, nil, Pass, "no IPv6 route"},
		{"no answer, the router's route is the tunnel's", silent, route, onTunnel, Pass, "dropped by tunnel"},
		{"no answer, a route on the uplink", silent, route, onUplink, Warn, "IPv6 outside the tunnel"},
		{"no answer, a route on an interface not known", silent, route, nil, Warn, "IPv6 outside the tunnel"},
		// One answer is not a quorum, and it is not silence either.
		{"one observer answers, no route", []config.Observer{serve(t, "a", reply("2001:db8:ffff::5")), serve(t, "b", hang())}, noRoute, nil, Warn, "undetermined"},
	}
	for _, c := range cases {
		o := EgressV6{Client: NewHTTPClient("tcp4", 200*time.Millisecond), Observers: c.observers, Expect: wgHome,
			HomePrefix: homeV6Net, SourceAddr: c.source, InterfaceOf: c.iface}.Run(context.Background())
		if o.Status != c.status || o.Value != c.value || !strings.Contains(o.Detail, "tunnel") {
			t.Errorf("%s: got %s %q %q", c.name, o.Status, o.Value, o.Detail)
		}
	}
}

// Where the router's own traffic rides the tunnel, silence is "the tunnel
// or the uplink", never "no internet on the uplink".
func TestPortalThroughTunnel(t *testing.T) {
	dead := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("timeout") })}
	o := CaptivePortal{Client: dead, Probes: DefaultPortalProbes, Tunnel: "the WireGuard tunnel (wg0)"}.Run(context.Background())
	if o.Status != Warn || o.Value != PortalTunnel || !strings.Contains(o.Detail, "the WireGuard tunnel (wg0)") {
		t.Fatalf("got %+v", o)
	}
	if o := (CaptivePortal{Client: dead, Probes: DefaultPortalProbes}).Run(context.Background()); o.Value != PortalOffline {
		t.Fatalf("without a tunnel in the way: %+v", o)
	}
	res := Result{ID: "captive-portal", Status: Warn, Value: PortalTunnel}
	if reason, blocked := PortalBlocks(res); !blocked || !strings.Contains(reason, "tunnel") {
		t.Errorf("blocks: %q %v", reason, blocked)
	}
	list := []Check{EgressV4{}, ResolverIdentity{}, WireGuard{}}
	SkipBlocked(list, res)
	_, egress := list[0].(Blocked)
	_, resolver := list[1].(Blocked)
	_, tunnel := list[2].(Blocked)
	if !egress || resolver || tunnel {
		t.Errorf("egress pauses; dns-resolver and wireguard still run: %v %v %v", egress, resolver, tunnel)
	}
	v := Report{ExpectedEgress: "home", Tunnel: TunnelWireGuard, Results: []Result{res}}.Verdict()
	if v.Title != TitleNoTunnelUp || v.Status != Warn || !strings.Contains(v.Sentence, "wireguard") {
		t.Errorf("verdict: %+v", v)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSkipTailscaleChecks(t *testing.T) {
	list := []Check{TailscaleKey{}, TailnetRoutes{}, ACLBlocked{}, LanLeak{}}
	SkipTailscaleChecks(list)
	for i, c := range list {
		_, blocked := c.(Blocked)
		if blocked != (i < 3) {
			t.Errorf("%s: blocked %v", c.Info().ID, blocked)
		}
	}
	if o := list[0].Run(context.Background()); o.Status != Skip || !strings.Contains(o.Detail, "WireGuard") {
		t.Errorf("got %+v", o)
	}
}

// The headline's words under a WireGuard tunnel.
func TestVerdictWireGuardWording(t *testing.T) {
	r := Report{Scope: ScopeRouter, ExpectedEgress: "home", Tunnel: TunnelWireGuard, TunnelInterface: "wg0",
		Results: []Result{homeEgress, {ID: "lan-leak", Status: Pass}}}
	v := r.Verdict()
	if v.Title != TitleProtected || !strings.Contains(v.Sentence, "sent into the WireGuard tunnel exits at home") {
		t.Errorf("protected: %+v", v)
	}
	off := Report{Scope: ScopeRouter, ExpectedEgress: "direct", ExpectedSource: "router: WireGuard client off"}.Verdict()
	if off.Title != TitleDirect || !strings.Contains(off.Sentence, "WireGuard client is turned off") || strings.Contains(off.Sentence, "Tailscale") {
		t.Errorf("client off: %+v", off)
	}
	portal := Report{ExpectedEgress: "home", Tunnel: TunnelWireGuard,
		Results: []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}}.Verdict()
	if !strings.Contains(portal.Sentence, "Turn the WireGuard client off") {
		t.Errorf("portal: %+v", portal)
	}
}
