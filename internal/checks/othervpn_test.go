package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// glVPNPolicy is GL firmware 4.8.1 with its own VPN client on and Tailscale
// off, as the firmware's scripts set it up: traffic for the first WireGuard
// client is marked 0x1000 and looked up in table 1001 (priority 6000),
// which holds the tunnel's default route and a blackhole default at metric
// 254 behind it. up false is the tunnel down: only the blackhole is left.
func glVPNPolicy(dev string, up bool) platform.Policy {
	mark := func(prio, table, mark uint32) platform.Rule {
		r := ruleLookup(prio, table)
		r.HasMark, r.Mark, r.Mask = true, mark, 0xf000
		return r
	}
	p := platform.Policy{
		Rules: []platform.Rule{
			mark(6000, 254, 0x8000), mark(6000, 1001, 0x1000),
			{Priority: 9920, Action: platform.ActBlackhole, IIF: "br-lan", SuppressPrefixLen: -1},
			ruleLookup(32766, 254),
		},
		Routes: []platform.Route{
			{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: "apclix0"},
			{Table: 1001, Dst: anyV4, Type: platform.RouteBlackhole, Metric: 254},
		},
	}
	if up {
		p.Routes = append(p.Routes, platform.Route{Table: 1001, Dst: anyV4, Type: platform.RouteUnicast, Dev: dev})
	}
	return p
}

func TestForeignTunnel(t *testing.T) {
	lans := LANInterfaces(routerNetwork())
	stock := platform.Policy{
		Rules:  []platform.Rule{ruleLookup(32766, 254)},
		Routes: []platform.Route{{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: "wg0"}},
	}
	plain := platform.Policy{
		Rules:  []platform.Rule{ruleLookup(32766, 254)},
		Routes: []platform.Route{{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: "eth1"}},
	}
	cases := []struct {
		name string
		pol  platform.Policy
		want string
	}{
		{"GL WireGuard client", glVPNPolicy("wgclient1", true), "wgclient1"},
		{"GL OpenVPN client", glVPNPolicy("ovpnclient1", true), "ovpnclient1"},
		{"GL client down: its blackhole is no tunnel", glVPNPolicy("wgclient1", false), ""},
		{"stock OpenWrt, default route into WireGuard", stock, "wg0"},
		{"no VPN", plain, ""},
		{"Tailscale exit node is not another VPN", glPolicy(false), ""},
	}
	for _, c := range cases {
		if got := ForeignTunnel(c.pol, lans); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// Another VPN is never "No tunnel: traffic exits directly" and never
// "Protected": no check looked at it.
func TestVerdictOtherVPN(t *testing.T) {
	cases := []struct {
		name    string
		expect  string
		tunnel  string
		results []Result
		off     bool
		status  Status
		title   string
		ids     string
	}{
		{"none", "none", TunnelOther, []Result{{ID: "egress-ipv4", Status: Pass}}, false, Warn, TitleOtherVPN, ""},
		{"none, a setting warns", "none", TunnelOther, []Result{{ID: "wifi-security", Status: Warn}}, false, Warn, TitleOtherVPN, "wifi-security"},
		{"none, a setting fails", "none", TunnelOther, []Result{{ID: "wan-exposure", Status: Fail}}, false, Fail, TitleOtherVPN, "wan-exposure"},
		{"direct", "direct", TunnelOther, []Result{{ID: "egress-ipv4", Status: Warn, Detail: directEgressPfx + "egress"}}, false, Warn, TitleOtherVPN, ""},
		{"portal first", "none", TunnelOther, []Result{{ID: "captive-portal", Status: Warn, Value: PortalPending}}, false, Warn, TitlePortal, "captive-portal"},
		{"a leak first", "none", TunnelOther, []Result{{ID: "lan-leak", Status: Fail}}, false, Fail, TitleLeak, "lan-leak"},
		{"off the router", "none", TunnelOther, []Result{{ID: "egress-ipv4", Status: Pass}}, true, Warn, TitleOffRouter, ""},
		{"home is judged as home", "home", TunnelOther, []Result{homeEgress}, false, Pass, TitleProtected, ""},
		{"without one, as before", "none", "", []Result{{ID: "egress-ipv4", Status: Pass}}, false, Pass, TitleNoTunnel, ""},
	}
	for _, c := range cases {
		r := Report{ExpectedEgress: c.expect, Tunnel: c.tunnel, TunnelInterface: "wgclient1", Results: c.results, OffRouter: c.off}
		v := r.Verdict()
		if v.Status != c.status || v.Title != c.title || strings.Join(v.IDs, ",") != c.ids {
			t.Errorf("%s: got %+v", c.name, v)
		}
		if c.title == TitleOtherVPN && !strings.Contains(v.Sentence, "wgclient1") {
			t.Errorf("%s: the sentence should name the VPN: %q", c.name, v.Sentence)
		}
	}
}

// The egress probe is the router's own connection: with another VPN in
// use, its result must not read as where the LAN's traffic exits.
func TestEgressNamesOtherVPN(t *testing.T) {
	other := Tunnel{Kind: TunnelOther, Interface: "wgclient1"}
	pass := Outcome{Status: Pass, Value: "198.51.100.7", Detail: "no tunnel configured: traffic exits at this public address, as independent observers agree"}
	o := otherVPN(pass, ExpectedProfile{Profile: config.ProfileNone, Tunnel: other})
	if strings.Contains(o.Detail, "no tunnel configured") || !strings.Contains(o.Detail, "another VPN (wgclient1)") {
		t.Errorf("none: %q", o.Detail)
	}
	direct := Outcome{Status: Warn, Detail: directEgressPfx + "egress: traffic is not tunneled"}
	o = otherVPN(direct, ExpectedProfile{Profile: config.ProfileDirect, Tunnel: other})
	if !DirectByDesign(Result{Status: o.Status, Detail: o.Detail}) || !strings.Contains(o.Detail, "another VPN (wgclient1)") {
		t.Errorf("direct keeps its prefix and gains the note: %q", o.Detail)
	}
	if o := otherVPN(pass, ExpectedProfile{Profile: config.ProfileHome, Tunnel: other}); o.Detail != pass.Detail {
		t.Errorf("home is untouched: %q", o.Detail)
	}
	if o := otherVPN(pass, ExpectedProfile{Profile: config.ProfileNone}); o.Detail != pass.Detail {
		t.Errorf("without another VPN nothing changes: %q", o.Detail)
	}
}

func TestSkipTunnelChecksNamesOtherVPN(t *testing.T) {
	list := []Check{LeakWatchCheck{}}
	SkipTunnelChecks(list, Tunnel{Kind: TunnelOther, Interface: "ovpnclient1"})
	o := list[0].Run(context.Background())
	if o.Status != Skip || !strings.HasPrefix(o.Detail, NoTunnelReason) || !strings.Contains(o.Detail, "ovpnclient1") {
		t.Errorf("got %+v", o)
	}
}
