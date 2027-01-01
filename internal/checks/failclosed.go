package checks

// fail-closed: if the tunnel goes away, does LAN traffic stop, or does it
// leave through the hotel?
//
// Tailscale steers traffic with its own ip rules (priorities 5210 to 5270,
// table 52). tailscaled removes them whenever it stops cleanly, and GL
// restarts it on every WAN reconnect, so "Tailscale's rules are gone" is a
// routine state, not an exotic failure. The check reads the real rules and
// routes over netlink and resolves a LAN packet twice: as things are now, and
// with Tailscale's rules and table removed. Nothing is changed and no packet
// is sent. It tries every firewall mark the rules select on, because GL marks
// LAN traffic (0x8000 on fw 4.8.1) and marked packets take other rules.
//
// A pass proves: under the home profile, LAN traffic is routed into the
// tunnel now (positive control: the same resolver reproduces the live path),
// and, with the kill switch on, every mark is dropped when Tailscale's rules
// are removed. With the kill switch off (the default), fail-open while
// Tailscale restarts is the chosen trade: it is explained in the detail, not
// flagged on every run, and lan-leak catches traffic that actually leaves.
//
// A pass does NOT prove: what iptables does (the kernel's routing decision is
// modeled, not the firewall's), or behavior for rules that jump (goto). The
// opt-in `transmog failtest` stops Tailscale and watches real traffic.
//
// Only IPv4 rules and routes are read, and the kill switch is an IPv4 rule.
// On a router with an IPv6 route to the internet a pass becomes a warning.
//
// With a WireGuard tunnel the same two questions are asked of its routes
// (see runWireGuard): is a LAN packet routed into the tunnel's interface
// now, and where does it go with that interface's routes gone.

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// KillSwitchPriority is where the transmog kill switch rule lives
// (cmd/transmog/killswitch.go): after Tailscale's lookup 52 (5270), before GL's
// policy rules (6000).
const KillSwitchPriority = 5299

// glLANMark is the mark GL firmware puts on LAN traffic (0x8000/0xf000,
// fw 4.8.1). LAN packets carry it or no mark; any other mark a rule selects
// on is modeled, but whether LAN packets ever carry it cannot be seen from
// the routing rules alone.
const glLANMark = 0x8000

// IPv4Only marks the value of a result that would have passed, on a router
// that also routes IPv6. The page's kill switch vital shows it.
const IPv4Only = "IPv4 only"

// tailscaleTable is the routing table tailscaled installs its routes in.
const tailscaleTable = 52

// isTailscaleRule reports whether tailscaled (or GL on its behalf) owns r:
// the rules removed when Tailscale stops.
func isTailscaleRule(r platform.Rule) bool {
	return r.Table == tailscaleTable || (r.Priority >= 5200 && r.Priority <= 5270)
}

// FailClosed simulates the tunnel going away.
type FailClosed struct {
	Expect ExpectedProfile
	Net    Network
	// KillSwitch is config kill_switch. When it is off, fail-open is the
	// chosen trade (internet stays up while Tailscale restarts), so it is a
	// warning, not a failure; lan-leak still fails on real leaked traffic.
	KillSwitch bool
	// ReadPolicy is platform.ReadPolicy in production.
	ReadPolicy func() (platform.Policy, error)
	// V6Route reports whether the router has an IPv6 route to the internet.
	// The rules read here, and the kill switch, are IPv4 only, so with one a
	// pass would claim more than was modeled.
	V6Route func() bool
}

func (FailClosed) Info() Info {
	return Info{ID: "fail-closed", Category: "egress", Scope: ScopeRouter}
}

func (c FailClosed) Run(context.Context) (out Outcome) {
	const expected = "LAN in the tunnel now, dropped if it goes down"
	var unmodeled, unread []string
	defer func() {
		if out.Status != Pass {
			return
		}
		// A path out of the WAN seen only under a mark LAN traffic is not
		// known to carry is worth a look, not a failure.
		if len(unmodeled) > 0 {
			out.Status, out.Value = Warn, out.Value+", unmodeled mark"
			out.Detail = joinDetail(out.Detail, "under marks LAN traffic is not known to carry: "+strings.Join(unmodeled, ", ")+
				"; transmog cannot see whether any LAN packet is marked so (a GL VPN policy or guest rule may add one)")
		}
		// A rule with a selector the model does not read was applied to
		// all traffic: the answer may be wrong for traffic it leaves out.
		if len(unread) > 0 {
			out.Status, out.Value = Warn, out.Value+", unread rule"
			out.Detail = joinDetail(out.Detail, "routing rules at priority "+strings.Join(unread, ", ")+
				" also select by something this check does not read (output interface, protocol, ports, user, tunnel id or tos); "+
				"they were modeled as matching all traffic, so this result may be wrong for traffic they do not cover")
		}
		if c.V6Route != nil && c.V6Route() {
			out.Status, out.Value = Warn, out.Value+", "+IPv4Only
			out.Detail = joinDetail(out.Detail, "the router has an IPv6 route, and this check and the kill switch cover IPv4 only: "+
				"IPv6 from LAN devices is not modeled here and would not be dropped (egress-ipv6 checks where IPv6 exits)")
		}
	}()
	switch c.Expect.Profile {
	case config.ProfileDirect:
		return skipped("direct profile: LAN traffic is meant to leave via the WAN")
	case config.ProfileUnset:
		return skipped("no expected profile, so no tunnel to hold")
	}

	lans := LANInterfaces(c.Net)
	if len(lans) == 0 {
		return Outcome{Status: Warn, Value: "no LAN bridge", Expected: expected,
			Detail: "could not find the interface holding " + c.Net.RouterAddr.String()}
	}
	pol, err := c.ReadPolicy()
	if err != nil {
		return Outcome{Status: Warn, Value: "rules unreadable", Expected: expected, Detail: err.Error()}
	}
	for _, r := range pol.Rules {
		if r.Unread {
			unread = append(unread, strconv.FormatUint(uint64(r.Priority), 10))
		}
	}
	if c.Expect.Tunnel.Kind == TunnelWireGuard {
		var o Outcome
		o, unmodeled = c.runWireGuard(pol, lans, expected)
		return o
	}
	down := WithoutTailscale(pol)

	now := RouteLAN(pol, lans)
	gone := RouteLAN(down, lans)
	unmodeled = append(prefix0("now: ", now.Unmodeled), prefix0("if Tailscale's rules drop: ", gone.Unmodeled)...)
	leaksNow, leaksDown, heldDown := now.Leaks, gone.Leaks, gone.Held
	tunnelNow := len(now.Leaks) == 0 && len(now.Held) == 0
	notes := directSubnets(pol, lans)

	detail := func(parts ...[]string) string {
		var all []string
		for _, p := range parts {
			all = append(all, p...)
		}
		return strings.Join(all, "; ")
	}
	prefix := func(s string, xs []string) []string {
		out := make([]string, len(xs))
		for i, x := range xs {
			out[i] = s + x
		}
		return out
	}

	switch {
	case len(leaksNow) > 0:
		return Outcome{Status: Fail, Value: "leaking now", Expected: expected,
			Detail: detail(prefix("now: ", leaksNow), notes)}
	case len(leaksDown) > 0 && !c.KillSwitch && tunnelNow:
		return Outcome{Status: Pass, Value: "in tunnel", Expected: expected,
			Detail: detail([]string{"LAN traffic is in the tunnel now",
				"the kill switch is off by choice: while Tailscale restarts (GL does so on every WAN reconnect), LAN traffic uses the hotel network, which then sees the sites but not HTTPS content",
				"lan-leak fails if it catches traffic leaving that way; set kill_switch to true to drop it instead"},
				notes)}
	case len(leaksDown) > 0 && c.KillSwitch:
		return Outcome{Status: Fail, Value: "fail-open", Expected: expected,
			Detail: detail(prefix("if Tailscale's rules drop (every WAN reconnect restarts it): ", leaksDown),
				[]string{fmt.Sprintf("fix: the transmog kill switch (a LAN blackhole rule at priority %d, kept in sync by transmog serve)", KillSwitchPriority)},
				notes)}
	case !tunnelNow && len(leaksDown) > 0:
		return Outcome{Status: Warn, Value: "tunnel down", Expected: expected,
			Detail: detail([]string{"Tailscale is not routing LAN traffic now"}, prefix("now: ", now.Held), notes)}
	case !tunnelNow:
		return Outcome{Status: Warn, Value: "tunnel down, LAN held", Expected: expected,
			Detail: detail([]string{"Tailscale is not routing LAN traffic now, and it is dropped instead of leaking"}, prefix("now: ", now.Held), notes)}
	}
	return Outcome{Status: Pass, Value: "fail-closed", Expected: expected,
		Detail: detail([]string{"LAN traffic is in the tunnel now"}, prefix("if it goes down: ", heldDown), notes)}
}

// runWireGuard is the check for a WireGuard tunnel.
//
// Stock OpenWrt puts the tunnel's routes in the main table, so a LAN packet
// is resolved under every mark the rules select on, as for Tailscale. What
// holds LAN traffic when the interface goes away is usually the firewall
// (no forwarding from lan to wan), which is not modeled: a route out of
// the WAN behind the tunnel's is reported as the default kill-switch-off
// trade is, and lan-leak fails on traffic that really leaves.
//
// GL firmware marks the traffic it sends into the tunnel and routes that
// mark in the tunnel's own table, where a blackhole route waits behind the
// tunnel's. So the tunnel's mark is the one resolved. Other marks are GL's
// own policy (traffic it was told to keep out of the VPN), not a leak.
// Whether LAN traffic keeps the mark when the tunnel drops is GL's "Block
// Non-VPN Traffic" setting: with it off GL stops marking and the traffic
// leaves directly, which no routing table shows, so the setting is read.
func (c FailClosed) runWireGuard(pol platform.Policy, lans []LANSide, expected string) (out Outcome, unmodeled []string) {
	t := c.Expect.Tunnel
	route := func(p platform.Policy) LANRouting {
		if !t.GL {
			return routeLAN(p, lans, candidateMarks(p), t.Interface)
		}
		// The tunnel's mark is one LAN traffic is known to carry, so a
		// path out of another interface under it is a leak.
		r := routeLAN(p, lans, []uint32{t.Mark}, t.Interface)
		r.Leaks, r.Unmodeled = append(r.Leaks, r.Unmodeled...), nil
		return r
	}
	now := route(pol)
	gone := route(pol.WithoutDevice(t.Interface))
	if !t.GL {
		unmodeled = append(prefix0("now: ", now.Unmodeled), prefix0("if the tunnel's routes go: ", gone.Unmodeled)...)
	}
	tunnel := "the WireGuard tunnel (" + orDash(t.Interface) + ")"
	// What the routing tables show. GL's firewall decides which devices
	// get the tunnel's mark, and the firewall is not read: the claim is
	// about marked traffic, and lan-leak is what ties devices to it.
	inTunnel := "LAN traffic is routed into " + tunnel + " now"
	if t.GL {
		inTunnel = fmt.Sprintf("traffic GL marks for this tunnel (%#x) is routed into %s now; which devices GL marks is its VPN policy, "+
			"which is not read here: lan-leak and leak-watch fail on traffic that leaves outside it", t.Mark, tunnel)
	}
	var notes []string
	if c.KillSwitch {
		notes = append(notes, "transmog's own kill switch (kill_switch) is built for Tailscale and is not armed for a WireGuard tunnel")
	}
	detail := func(parts ...[]string) string {
		var all []string
		for _, p := range append(parts, notes) {
			all = append(all, p...)
		}
		return strings.Join(all, "; ")
	}
	glOff := "GL's \"Block Non-VPN Traffic\" is off for this tunnel: if it drops, GL sends its traffic out directly until it is back"
	switch {
	case t.Interface == "" || (t.GL && t.Mark == 0):
		return Outcome{Status: Warn, Value: "tunnel down", Expected: expected,
			Detail: detail([]string{"the WireGuard client is on but the router has not created its interface, so no LAN traffic is in a tunnel"})}, nil
	case len(now.Leaks) > 0:
		return Outcome{Status: Fail, Value: "leaking now", Expected: expected,
			Detail: detail([]string{"LAN traffic is not routed into " + tunnel}, prefix0("now: ", now.Leaks))}, unmodeled
	case len(now.Tunnel) == 0 || len(now.Held) > 0:
		if t.GL && !t.KillSwitch {
			return Outcome{Status: Warn, Value: "tunnel down", Expected: expected,
				Detail: detail([]string{tunnel + " is not routing LAN traffic now", glOff + "; lan-leak fails if it catches traffic leaving that way"}, prefix0("now: ", now.Held))}, unmodeled
		}
		return Outcome{Status: Warn, Value: "tunnel down, LAN held", Expected: expected,
			Detail: detail([]string{tunnel + " is not routing LAN traffic now, and it is dropped instead of leaking"}, prefix0("now: ", now.Held))}, unmodeled
	case t.GL && !t.KillSwitch:
		return Outcome{Status: Pass, Value: "in tunnel", Expected: expected,
			Detail: detail([]string{inTunnel, glOff,
				"lan-leak fails if it catches traffic leaving that way; turn the setting on in GL's VPN page to drop it instead"})}, unmodeled
	case t.GL && len(gone.Leaks) > 0:
		return Outcome{Status: Warn, Value: "in tunnel, block not seen", Expected: expected,
			Detail: detail([]string{inTunnel,
				"GL's \"Block Non-VPN Traffic\" is on, but the routing tables show no blackhole route behind the tunnel's, so that it would hold is not confirmed"},
				prefix0("with the tunnel's routes gone: ", gone.Leaks))}, unmodeled
	case len(gone.Leaks) > 0:
		return Outcome{Status: Pass, Value: "in tunnel", Expected: expected,
			Detail: detail([]string{inTunnel},
				prefix0("if the interface is taken down, by the routing tables: ", gone.Leaks),
				[]string{"only a firewall without forwarding from lan to wan would hold it then, and the firewall is not modeled here",
					"lan-leak fails if it catches traffic leaving that way"})}, unmodeled
	}
	held := "with the tunnel's routes gone: "
	if t.GL {
		held = "GL's \"Block Non-VPN Traffic\" is on; with the tunnel's routes gone: "
	}
	return Outcome{Status: Pass, Value: "fail-closed", Expected: expected,
		Detail: detail([]string{inTunnel}, prefix0(held, gone.Held))}, unmodeled
}

// LANRouting is where LAN traffic to the internet would go, per bridge and
// firewall mark.
type LANRouting struct {
	Tunnel []string // carried by a tunnel interface
	Leaks  []string // leaving via another interface, unmarked or with GL's LAN mark
	Held   []string // dropped, or no route
	// Unmodeled are paths leaving via another interface only under a mark
	// LAN traffic is not known to carry.
	Unmodeled []string
}

func prefix0(s string, xs []string) []string {
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = s + x
	}
	return out
}

// RouteLAN resolves a LAN packet to the internet from every bridge with
// every candidate mark. Only routing tables are consulted.
func RouteLAN(pol platform.Policy, lans []LANSide) LANRouting {
	return routeLAN(pol, lans, candidateMarks(pol), "")
}

// routeLAN is RouteLAN for the given marks. tunnel, when set, is the one
// interface that counts as the tunnel: a WireGuard interface can have any
// name, and traffic routed into some other VPN is not in the tunnel being
// checked, so it is listed with the leaks. With no tunnel named, any
// interface named like one counts.
func routeLAN(pol platform.Policy, lans []LANSide, marks []uint32, tunnel string) LANRouting {
	var out LANRouting
	for _, lan := range lans {
		for _, mark := range marks {
			label := lan.Interface
			if mark != 0 {
				label += fmt.Sprintf(" mark %#x", mark)
			}
			v := pol.Resolve(platform.Packet{IIF: lan.Interface, Mark: mark, Src: lan.Host, Dst: publicV4Probe})
			dev := v.Dev()
			inTunnel := platform.IsTunnelInterface(dev)
			if tunnel != "" {
				inTunnel = dev == tunnel
			}
			switch {
			case inTunnel:
				out.Tunnel = append(out.Tunnel, label+" "+v.String())
			case dev != "" && mark != 0 && mark != glLANMark:
				out.Unmodeled = append(out.Unmodeled, label+" "+v.String())
			case dev != "":
				out.Leaks = append(out.Leaks, label+" "+v.String())
			default:
				out.Held = append(out.Held, label+" "+v.String())
			}
		}
	}
	return out
}

// ForeignTunnel returns the interface of a VPN other than Tailscale that a
// LAN packet to the internet is routed into now, under any mark the rules
// select on, or "" when there is none. Only routing tables are consulted.
// wireguard names the interfaces the kernel says are WireGuard, which
// count whatever they are called; others are known by their names.
func ForeignTunnel(pol platform.Policy, lans []LANSide, wireguard ...string) string {
	for _, lan := range lans {
		for _, mark := range candidateMarks(pol) {
			dev := pol.Resolve(platform.Packet{IIF: lan.Interface, Mark: mark, Src: lan.Host, Dst: publicV4Probe}).Dev()
			if slices.Contains(wireguard, dev) || (platform.IsTunnelInterface(dev) && !platform.IsTailscaleInterface(dev)) {
				return dev
			}
		}
	}
	return ""
}

// WithoutTailscale is the policy after tailscaled removes its rules.
func WithoutTailscale(p platform.Policy) platform.Policy {
	return p.Without(isTailscaleRule, tailscaleTable)
}

// LANSide is one LAN bridge and a host address on it to route from.
type LANSide struct {
	Interface string
	Host      netip.Addr
	Prefix    netip.Prefix
}

// lanInterfaces finds the router's LAN bridges: the one holding the router's
// LAN address, plus any other br-* bridge with an IPv4 address (guest Wi-Fi).
func LANInterfaces(n Network) []LANSide {
	seen := map[string]bool{}
	var out []LANSide
	add := func(l platform.LocalAddr) {
		if seen[l.Interface] || !l.Addr.Is4() {
			return
		}
		seen[l.Interface] = true
		host := l.Prefix.Addr().Next()
		if host == l.Addr {
			host = host.Next()
		}
		out = append(out, LANSide{Interface: l.Interface, Host: host, Prefix: l.Prefix})
	}
	for _, l := range n.Locals {
		if l.Addr == n.RouterAddr {
			add(l)
		}
	}
	for _, l := range n.Locals {
		if strings.HasPrefix(l.Interface, "br-") {
			add(l)
		}
	}
	return out
}

// candidateMarks lists the marks a LAN packet could carry that change the
// routing decision: none, and every mark a non-Tailscale rule selects on.
// Tailscale's own mark (0x80000) is only set on tailscaled's sockets.
func candidateMarks(p platform.Policy) []uint32 {
	set := map[uint32]bool{0: true}
	for _, r := range p.Rules {
		if r.HasMark && !r.Invert && !isTailscaleRule(r) {
			set[r.Mark] = true
		}
	}
	out := make([]uint32, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// directSubnets notes destinations that bypass the tunnel by design: rules
// ahead of Tailscale's that send a subnet to the main table, other than the
// LAN itself (GL adds one for the WAN subnet, so captive portals load).
func directSubnets(p platform.Policy, lans []LANSide) []string {
	var out []string
	for _, r := range p.Rules {
		if r.Priority >= 5200 || !r.Dst.IsValid() || r.Action != platform.ActLookup || r.Table != 254 {
			continue
		}
		own := false
		for _, l := range lans {
			if r.Dst.Contains(l.Host) {
				own = true
			}
		}
		if !own {
			out = append(out, fmt.Sprintf("LAN reaches %s outside the tunnel (rule %d)", r.Dst, r.Priority))
		}
	}
	return out
}
