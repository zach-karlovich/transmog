package checks

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

var anyV4 = netip.MustParsePrefix("0.0.0.0/0")

func ruleLookup(prio, table uint32) platform.Rule {
	return platform.Rule{Priority: prio, Action: platform.ActLookup, Table: table, SuppressPrefixLen: -1}
}

// glPolicy is the router's routing with the exit node on (GL fw 4.8.1),
// optionally with the transmog kill switch.
func glPolicy(killSwitch bool) platform.Policy {
	toWAN := ruleLookup(0, 254)
	toWAN.Dst = netip.MustParsePrefix("172.20.10.0/28")
	tsMark := ruleLookup(5210, 254)
	tsMark.HasMark, tsMark.Mark, tsMark.Mask = true, 0x80000, 0xff0000
	glMark := ruleLookup(6000, 254)
	glMark.HasMark, glMark.Mark, glMark.Mask = true, 0x8000, 0xf000
	rules := []platform.Rule{toWAN, tsMark, ruleLookup(5270, 52)}
	if killSwitch {
		rules = append(rules, platform.Rule{Priority: KillSwitchPriority, Action: platform.ActBlackhole, IIF: "br-lan", SuppressPrefixLen: -1})
	}
	rules = append(rules, glMark,
		platform.Rule{Priority: 9920, Action: platform.ActBlackhole, IIF: "br-lan", SuppressPrefixLen: -1},
		ruleLookup(32766, 254))
	return platform.Policy{
		Rules: rules,
		Routes: []platform.Route{
			{Table: 254, Dst: anyV4, Type: platform.RouteUnicast, Dev: "apclix0"},
			{Table: 52, Dst: anyV4, Type: platform.RouteUnicast, Dev: "tailscale0"},
		},
	}
}

func routerNetwork() Network {
	return Network{
		RouterAddr: routerIP,
		OnRouter:   true,
		Locals: []platform.LocalAddr{
			{Interface: "br-lan", Addr: routerIP, Prefix: netip.MustParsePrefix("192.168.8.0/24")},
			{Interface: "apclix0", Addr: netip.MustParseAddr("172.20.10.2"), Prefix: netip.MustParsePrefix("172.20.10.0/28")},
		},
	}
}

func runFailClosed(p platform.Policy, err error, profile config.Profile) Outcome {
	return FailClosed{
		Expect:     ExpectedProfile{Profile: profile},
		KillSwitch: true,
		Net:        routerNetwork(),
		ReadPolicy: func() (platform.Policy, error) { return p, err },
	}.Run(context.Background())
}

func TestFailClosedGLDefaultIsFailOpen(t *testing.T) {
	o := runFailClosed(glPolicy(false), nil, config.ProfileHome)
	if o.Status != Fail || o.Value != "fail-open" {
		t.Fatalf("got %+v", o)
	}
	if !strings.Contains(o.Detail, "br-lan mark 0x8000 leaves via apclix0 (rule 6000, table main)") {
		t.Errorf("detail should name the leaking mark and rule: %s", o.Detail)
	}
	if !strings.Contains(o.Detail, "172.20.10.0/28 outside the tunnel") {
		t.Errorf("detail should note the WAN subnet exception: %s", o.Detail)
	}
}

// The rules read and the kill switch are IPv4 only: a router that also
// routes IPv6 gets a warning where it would have passed, never a pass, and
// a failure stays a failure.
func TestFailClosedWarnsWhenIPv6IsRouted(t *testing.T) {
	run := func(killSwitch, v6 bool) Outcome {
		return FailClosed{
			Expect:     ExpectedProfile{Profile: config.ProfileHome},
			KillSwitch: killSwitch,
			Net:        routerNetwork(),
			ReadPolicy: func() (platform.Policy, error) { return glPolicy(killSwitch), nil },
			V6Route:    func() bool { return v6 },
		}.Run(context.Background())
	}
	for _, killSwitch := range []bool{true, false} {
		if o := run(killSwitch, false); o.Status != Pass {
			t.Fatalf("kill switch %v, no IPv6 route: %+v", killSwitch, o)
		}
		o := run(killSwitch, true)
		if o.Status != Warn || !strings.HasSuffix(o.Value, ", "+IPv4Only) || !strings.Contains(o.Detail, "would not be dropped") {
			t.Fatalf("kill switch %v, IPv6 route: %+v", killSwitch, o)
		}
	}
	failing := FailClosed{
		Expect:     ExpectedProfile{Profile: config.ProfileHome},
		KillSwitch: true,
		Net:        routerNetwork(),
		ReadPolicy: func() (platform.Policy, error) { return glPolicy(false), nil },
		V6Route:    func() bool { return true },
	}.Run(context.Background())
	if failing.Status != Fail || failing.Value != "fail-open" {
		t.Fatalf("a failure is not softened by the IPv6 note: %+v", failing)
	}
}

func TestFailClosedKillSwitchOffPassesWhileInTunnel(t *testing.T) {
	o := FailClosed{
		Expect:     ExpectedProfile{Profile: config.ProfileHome},
		Net:        routerNetwork(),
		ReadPolicy: func() (platform.Policy, error) { return glPolicy(false), nil },
	}.Run(context.Background())
	if o.Status != Pass || o.Value != "in tunnel" || !strings.Contains(o.Detail, "kill switch is off by choice") || !strings.Contains(o.Detail, "HTTPS content") {
		t.Fatalf("got %+v", o)
	}
}

func TestFailClosedWithKillSwitch(t *testing.T) {
	o := runFailClosed(glPolicy(true), nil, config.ProfileHome)
	if o.Status != Pass {
		t.Fatalf("got %+v", o)
	}
	if !strings.Contains(o.Detail, "dropped (rule 5299 blackhole)") {
		t.Errorf("detail: %s", o.Detail)
	}
}

// A rule with a selector the model does not read was applied as if it
// matched everything: the pass becomes a warning that names the rule. A
// failure stays a failure.
func TestFailClosedUnreadRuleWarns(t *testing.T) {
	p := glPolicy(true)
	p.Rules[2].Unread = true // 5270, Tailscale's lookup of table 52
	o := runFailClosed(p, nil, config.ProfileHome)
	if o.Status != Warn || !strings.HasSuffix(o.Value, ", unread rule") || !strings.Contains(o.Detail, "priority 5270") {
		t.Fatalf("got %+v", o)
	}
	open := glPolicy(false)
	open.Rules[2].Unread = true
	if o := runFailClosed(open, nil, config.ProfileHome); o.Status != Fail || o.Value != "fail-open" {
		t.Fatalf("a failure must stay one: %+v", o)
	}
}

// A rule for a mark LAN traffic is not known to carry (a GL VPN policy, for
// example) that leads out of the WAN ahead of the tunnel is a warning: the
// routing is modeled, but no LAN packet may ever carry that mark.
func TestFailClosedUnmodeledMarkWarns(t *testing.T) {
	p := glPolicy(true)
	vpn := ruleLookup(100, 254)
	vpn.HasMark, vpn.Mark, vpn.Mask = true, 0x1000, 0xf000
	p.Rules = append([]platform.Rule{vpn}, p.Rules...)
	o := runFailClosed(p, nil, config.ProfileHome)
	if o.Status != Warn || !strings.Contains(o.Value, "unmodeled mark") || !strings.Contains(o.Detail, "br-lan mark 0x1000") {
		t.Fatalf("got %+v", o)
	}
}

func TestFailClosedTunnelDownButHeld(t *testing.T) {
	p := glPolicy(true).Without(isTailscaleRule, tailscaleTable)
	if o := runFailClosed(p, nil, config.ProfileHome); o.Status != Warn || o.Value != "tunnel down, LAN held" {
		t.Fatalf("got %+v", o)
	}
}

func TestFailClosedLeakingNow(t *testing.T) {
	p := glPolicy(false).Without(isTailscaleRule, tailscaleTable)
	if o := runFailClosed(p, nil, config.ProfileHome); o.Status != Fail || o.Value != "leaking now" {
		t.Fatalf("got %+v", o)
	}
}

func TestFailClosedSkipsAndErrors(t *testing.T) {
	if o := runFailClosed(glPolicy(false), nil, config.ProfileDirect); o.Status != Skip {
		t.Errorf("direct: got %+v", o)
	}
	if o := runFailClosed(platform.Policy{}, errors.New("no netlink"), config.ProfileHome); o.Status != Warn {
		t.Errorf("unreadable: got %+v", o)
	}
}
