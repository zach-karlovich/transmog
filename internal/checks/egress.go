package checks

// Egress checks: where does our traffic appear to come from on the internet?
//
// A pass proves: at least two independent operators saw the same public IPv4
// address, and it matches the expected profile (home = the configured home
// IP, meaning traffic exits through the exit node). Under the none profile
// (no tunnel) the agreed address is reported as is: there is nothing to
// compare it with, and knowing it is still useful.
//
// A pass does NOT prove: that every protocol takes the same path (only HTTPS
// over TCP is measured; UDP/QUIC follow the same route at the router because
// the exit node carries all IP traffic). On a client the expected profile
// comes from config or --expect, since a client cannot see the switch; on the
// router it comes from GL's exit node setting, which the switch writes. The
// result says which.

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/zach-karlovich/transmog/internal/config"
)

// ExpectedProfile is the egress expectation plus where it came from, so the
// report never implies we observed the switch position.
type ExpectedProfile struct {
	Profile config.Profile
	Source  string // "config", "flag", "auto: ...", "router: ..." or "tailscale ..."
	// Tunnel is set when the router sends LAN traffic into a tunnel that
	// is not Tailscale's.
	Tunnel Tunnel
}

// Tunnel describes a tunnel other than Tailscale's.
type Tunnel struct {
	Kind string // TunnelWireGuard or TunnelOther; "" for Tailscale's tunnel or none
	// Interface is the tunnel's interface; "" when the router has not
	// created it.
	Interface string
	// GL is set for GL firmware's VPN client, which steers traffic by
	// firewall mark (platform.VPNClient): Mark is this tunnel's, and
	// KillSwitch is its "Block Non-VPN Traffic" setting.
	GL         bool
	Mark       uint32
	KillSwitch bool
}

// TunnelWireGuard is a kernel WireGuard interface on the router that
// carries all IPv4: the router's own VPN client pointed at home. Its state
// is read over netlink, and the egress probes are bound to it.
const TunnelWireGuard = "wireguard"

// ViaWireGuard reports whether this run's egress probes go through a
// WireGuard tunnel: the wiring binds them to its interface (router only).
// An answer then came back through the tunnel, and a probe that cannot use
// it fails instead of leaving another way.
func (e ExpectedProfile) ViaWireGuard() bool {
	return e.Tunnel.Kind == TunnelWireGuard && e.Profile == config.ProfileHome
}

// viaWireGuard words an egress result measured through a WireGuard tunnel:
// what is proven is where traffic sent into the tunnel exits. That LAN
// traffic is sent into it is fail-closed's and lan-leak's to show.
func viaWireGuard(out Outcome, e ExpectedProfile, what, also string) Outcome {
	if !e.ViaWireGuard() {
		return out
	}
	tunnel := "the WireGuard tunnel (" + orDash(e.Tunnel.Interface) + ")"
	switch {
	case out.Status == Pass:
		out.Detail = what + " sent into " + tunnel + " exits at home" + also
	case out.Status == Fail:
		out.Detail = what + " sent into " + tunnel + " does NOT exit at home_ip: its far end is somewhere else, or the home IP changed"
	case !out.egressKnown():
		out.Detail = joinDetail(out.Detail, "the probes are bound to the WireGuard interface and cannot leave any other way, "+
			"so no answer means "+tunnel+" is not carrying traffic (see wireguard)")
	}
	return out
}

// egressKnown reports whether observers agreed on an address.
func (o Outcome) egressKnown() bool { return o.Value != egressUndetermined }

const egressUndetermined = "undetermined"

// TunnelOther is a VPN transmog does not check (WireGuard, OpenVPN or the
// like, set up on the router outside Tailscale). Its egress, its leaks and
// what happens when it drops are not verified, and the headline says so.
const TunnelOther = "other"

// otherVPN qualifies an egress result measured while another VPN carries
// the LAN's traffic: the probe is the router's own connection, so under
// the none and direct profiles its address says nothing about the devices
// behind the router.
func otherVPN(out Outcome, e ExpectedProfile) Outcome {
	if e.Tunnel.Kind != TunnelOther || (e.Profile != config.ProfileNone && e.Profile != config.ProfileDirect) {
		return out
	}
	note := fmt.Sprintf("this is the router's own connection: devices behind it go through another VPN (%s), which transmog does not check, and may exit elsewhere",
		e.Tunnel.Interface)
	if out.Status == Pass && e.Profile == config.ProfileNone {
		out.Detail = note // replaces "no tunnel configured: ..."
		return out
	}
	out.Detail = joinDetail(out.Detail, note)
	return out
}

func (e ExpectedProfile) String() string {
	if e.Profile == config.ProfileUnset {
		return "unset"
	}
	return fmt.Sprintf("%s (from %s)", e.Profile, e.Source)
}

// ExpectHomeIPUnset is egress-ipv4's expected value under the home profile
// without a home_ip: the verdict then says egress is not verified.
const ExpectHomeIPUnset = "home (home_ip unset)"

// EgressV4 checks the public IPv4 address against the expected profile.
type EgressV4 struct {
	Client    *http.Client // must dial tcp4
	Observers []config.Observer
	// Round, when set, replaces Client and Observers so the clock check
	// can reuse the same answers.
	Round  *ObserverRound
	Expect ExpectedProfile
	Home   netip.Addr // zero when home_ip is not configured
	// ExitEndpoint returns the public address the exit node is reached at
	// over a direct Tailscale path (zero when relayed or unknown). Router
	// scope only; nil elsewhere.
	ExitEndpoint func(context.Context) netip.Addr
}

func (EgressV4) Info() Info {
	return Info{ID: "egress-ipv4", Category: "egress", Scope: ScopeBoth, Needs: NeedsInternet}
}

func (c EgressV4) Run(ctx context.Context) Outcome {
	var obs []Observation
	if c.Round != nil {
		obs = c.Round.Get(ctx)
	} else {
		obs = observe(ctx, c.Client, c.Observers, false)
	}
	cons := agree(obs)
	out := homeChanged(judgeEgressV4(cons, c.Expect.Profile, c.Home), cons, c.Home, endpoint(ctx, c.ExitEndpoint), c.Expect.ViaWireGuard())
	out = otherVPN(viaWireGuard(out, c.Expect, "traffic", ""), c.Expect)
	out.Detail = joinDetail(out.Detail, "observers: "+describeObservations(obs))
	return out
}

func endpoint(ctx context.Context, f func(context.Context) netip.Addr) netip.Addr {
	if f == nil {
		return netip.Addr{}
	}
	return f(ctx)
}

// homeChanged separates "the home IP changed" from "traffic is not going
// home". Home IPs are usually assigned by the ISP and change. When traffic
// under the home profile exits at the very address Tailscale reaches the
// exit node at, it is leaving through the exit node: protected, with the
// pinned home_ip out of date. Otherwise the failure stands, with a pointer
// to Settings in case the home IP changed while the path is relayed.
//
// Through a WireGuard tunnel (wireguard true) exitAt is the address of the
// peer all traffic is encrypted to, and the same reasoning holds: traffic
// that exits at the tunnel's own far end went through the tunnel.
func homeChanged(out Outcome, cons consensus, home, exitAt netip.Addr, wireguard bool) Outcome {
	if out.Status != Fail || !cons.ok || !home.IsValid() {
		return out
	}
	if exitAt.IsValid() && cons.addr == exitAt {
		fix := &Fix{Key: "home_ip", Value: cons.addr.String(), Why: "traffic exits at the exit node, which Tailscale now reaches at this address"}
		detail := fmt.Sprintf("home IP changed: traffic exits at the exit node (Tailscale reaches it at %s), but home_ip is still %s", cons.addr, home)
		if wireguard {
			fix.Why = "traffic sent into the WireGuard tunnel exits at the address the tunnel itself connects to"
			detail = fmt.Sprintf("home IP changed: traffic exits at the WireGuard peer's own address (%s), but home_ip is still %s", cons.addr, home)
		}
		return Outcome{Status: Warn, Value: cons.addr.String(), Expected: out.Expected, Fix: fix, Detail: detail}
	}
	out.Detail = joinDetail(out.Detail, "if your home IP changed, check that the exit node is online; Settings shows the detected address once it is proven")
	return out
}

// judgeEgressV4 turns a consensus into a verdict. It is pure so every branch
// is covered by table tests.
func judgeEgressV4(cons consensus, profile config.Profile, home netip.Addr) Outcome {
	expected := expectedV4(profile, home)
	if !cons.ok {
		return Outcome{Status: Warn, Value: egressUndetermined, Expected: expected,
			Detail: "egress undetermined: " + cons.reason}
	}

	ip := cons.addr.String()
	switch profile {
	case config.ProfileHome:
		switch {
		case !home.IsValid():
			return Outcome{Status: Warn, Value: ip, Expected: expected,
				Detail: "expected home egress but home_ip is not configured, so it cannot be verified"}
		case cons.addr == home:
			return Outcome{Status: Pass, Value: ip, Expected: expected,
				Detail: "traffic exits through home (the exit node)"}
		default:
			return Outcome{Status: Fail, Value: ip, Expected: expected,
				Detail: "traffic is NOT exiting through home: exit node off, down, or bypassed"}
		}

	case config.ProfileDirect:
		if home.IsValid() && cons.addr == home {
			return Outcome{Status: Warn, Value: ip, Expected: expected,
				Detail: "egress is the home IP but direct was expected: the exit node appears to be ON"}
		}
		return Outcome{Status: Warn, Value: ip, Expected: expected,
			Detail: "direct egress: traffic is not tunneled; the local network and its ISP see destinations"}

	case config.ProfileNone:
		return Outcome{Status: Pass, Value: ip, Expected: expected,
			Detail: "no tunnel configured: traffic exits at this public address, as independent observers agree"}

	default:
		return Outcome{Status: Warn, Value: ip, Expected: expected,
			Detail: "no expected profile: set expected_egress in config or pass --expect home|direct|none"}
	}
}

func expectedV4(profile config.Profile, home netip.Addr) string {
	switch {
	case profile == config.ProfileHome && home.IsValid():
		return "home " + home.String()
	case profile == config.ProfileHome:
		return ExpectHomeIPUnset
	case profile == config.ProfileDirect:
		return "direct (any public IP)"
	case profile == config.ProfileNone:
		return "any public IP (no tunnel)"
	}
	return "unset"
}

// v6RouteProbe is a public IPv6 address used only for a routing-table lookup
// (see platform.SourceAddr). No packet is ever sent to it.
var v6RouteProbe = netip.MustParseAddr("2606:4700:4700::1111")

// EgressV6 checks for public IPv6 egress, the classic tunnel bypass: a tunnel
// that only carries IPv4 while the network hands out working IPv6.
//
// A pass proves: either there is no IPv6 route at all (decided from the local
// routing table, not from observers, so a filtered AAAA lookup or a dead
// observer cannot fake it), or IPv6 egress matches home_ipv6_prefix, or IPv6
// is routed into the tailnet (Tailscale source address) and the exit node
// drops it, so it cannot reach the local network.
type EgressV6 struct {
	Client     *http.Client // must dial tcp6
	Observers  []config.Observer
	Expect     ExpectedProfile
	HomePrefix netip.Prefix // zero when home_ipv6_prefix is not configured
	// SourceAddr returns the local source address for a destination, or an
	// error when there is no route. platform.SourceAddr in production.
	SourceAddr func(netip.Addr) (netip.Addr, error)
	// InterfaceOf names the interface that holds a local address, to tell
	// whether the router's own IPv6 route goes into a WireGuard tunnel.
	// Optional.
	InterfaceOf func(netip.Addr) string
}

func (EgressV6) Info() Info {
	return Info{ID: "egress-ipv6", Category: "egress", Scope: ScopeBoth, Needs: NeedsInternet}
}

func (c EgressV6) Run(ctx context.Context) Outcome {
	if c.Expect.ViaWireGuard() {
		return c.runWireGuard(ctx)
	}
	src, err := c.SourceAddr(v6RouteProbe)
	if err != nil {
		return Outcome{Status: Pass, Value: "no IPv6 route", Expected: expectedV6(c.Expect.Profile, c.HomePrefix),
			Detail: "the routing table has no IPv6 route to the internet, so nothing can leak over IPv6"}
	}
	obs := observe(ctx, c.Client, c.Observers, true)
	cons := agree(obs)
	if !cons.ok && config.TailnetV6.Contains(src) && len(tally(obs)) == 0 {
		// IPv6 is routed into the tailnet (source is a Tailscale address) and
		// nothing answered: the exit node has no IPv6 and drops it. Traffic
		// cannot reach the local network's IPv6 by this route.
		return Outcome{Status: Pass, Value: "dropped by tunnel", Expected: expectedV6(c.Expect.Profile, c.HomePrefix),
			Detail: fmt.Sprintf("IPv6 is routed into the tailnet (source %s) and no observer was reachable: the tunnel "+
				"carries IPv6 and the exit node drops it, so it cannot leak; observers: %s", src, describeObservations(obs))}
	}
	out := otherVPN(judgeEgressV6(cons, c.Expect.Profile, c.HomePrefix), c.Expect)
	out.Detail = joinDetail(out.Detail, fmt.Sprintf("local IPv6 source %s; observers: %s", src, describeObservations(obs)))
	return out
}

// runWireGuard is the check when the tunnel is WireGuard and the probes are
// bound to its interface. An answer shows where IPv6 sent into the tunnel
// exits. No answer means the tunnel carries no IPv6, and then the router's
// own routing table decides: without an IPv6 route nothing can leak, and
// with one the firewall decides whether the LAN's IPv6 is dropped or
// leaves beside the tunnel, which is not read here, so it is a warning.
func (c EgressV6) runWireGuard(ctx context.Context) Outcome {
	expected := expectedV6(c.Expect.Profile, c.HomePrefix)
	tunnel := "the WireGuard tunnel (" + orDash(c.Expect.Tunnel.Interface) + ")"
	obs := observe(ctx, c.Client, c.Observers, true)
	cons := agree(obs)
	if cons.ok || len(tally(obs)) > 0 {
		// Something answered through the tunnel: judge it, or say that
		// too few agreed. Never "nothing answers".
		out := judgeEgressV6(cons, c.Expect.Profile, c.HomePrefix)
		switch {
		case cons.ok && out.Status == Pass:
			out.Detail = "IPv6 sent into " + tunnel + " exits at home"
		case cons.ok && out.Status == Fail:
			out.Detail = "IPv6 sent into " + tunnel + " exits outside home_ipv6_prefix: set the prefix if this is home's, otherwise the tunnel's far end is somewhere else"
		}
		out.Detail = joinDetail(out.Detail, "observers through the tunnel: "+describeObservations(obs))
		return out
	}
	src, err := c.SourceAddr(v6RouteProbe)
	if err != nil {
		return Outcome{Status: Pass, Value: "no IPv6 route", Expected: expected,
			Detail: "nothing answers over IPv6 through " + tunnel + ", and the routing table has no IPv6 route to the internet, so nothing can leak over IPv6"}
	}
	via := ""
	if c.InterfaceOf != nil {
		via = c.InterfaceOf(src)
	}
	if via != "" && via == c.Expect.Tunnel.Interface {
		// The router's own IPv6 route is the tunnel's, and the far end
		// has no IPv6: it is dropped there, as under Tailscale.
		return Outcome{Status: Pass, Value: "dropped by tunnel", Expected: expected,
			Detail: fmt.Sprintf("IPv6 is routed into %s (source %s) and no observer was reachable: the far end drops it, "+
				"so it cannot leak; observers: %s", tunnel, src, describeObservations(obs))}
	}
	return Outcome{Status: Warn, Value: "IPv6 outside the tunnel", Expected: expected,
		Detail: fmt.Sprintf("the router has an IPv6 route that does not go into the tunnel (source %s%s) and nothing answers over IPv6 "+
			"through %s: whether LAN devices' IPv6 is dropped or leaves beside the tunnel is the firewall's decision, which transmog "+
			"does not read; turn IPv6 off on the router, or carry it in the tunnel; observers through the tunnel: %s",
			src, onInterface(via), tunnel, describeObservations(obs))}
}

func onInterface(name string) string {
	if name == "" {
		return ""
	}
	return " on " + name
}

// judgeEgressV6 is only called when an IPv6 route exists.
func judgeEgressV6(cons consensus, profile config.Profile, homePrefix netip.Prefix) Outcome {
	expected := expectedV6(profile, homePrefix)
	if !cons.ok {
		return Outcome{Status: Warn, Value: "undetermined", Expected: expected,
			Detail: "an IPv6 route exists but IPv6 egress could not be confirmed (" + cons.reason + "); a leak cannot be ruled out"}
	}

	ip := cons.addr.String()
	switch profile {
	case config.ProfileHome:
		if homePrefix.IsValid() && homePrefix.Contains(cons.addr) {
			return Outcome{Status: Pass, Value: ip, Expected: expected, Detail: "IPv6 exits through home"}
		}
		return Outcome{Status: Fail, Value: ip, Expected: expected,
			Detail: "public IPv6 is bypassing the tunnel: IPv6 traffic does not exit through home"}
	case config.ProfileDirect:
		return Outcome{Status: Warn, Value: ip, Expected: expected,
			Detail: "direct IPv6 egress: traffic is not tunneled"}
	case config.ProfileNone:
		return Outcome{Status: Pass, Value: ip, Expected: expected,
			Detail: "no tunnel configured: IPv6 exits at this public address, like IPv4"}
	default:
		return Outcome{Status: Warn, Value: ip, Expected: expected,
			Detail: "public IPv6 present and no expected profile set"}
	}
}

func expectedV6(profile config.Profile, homePrefix netip.Prefix) string {
	switch {
	case profile == config.ProfileHome && homePrefix.IsValid():
		return "none, or inside " + homePrefix.String()
	case profile == config.ProfileHome:
		return "none (home_ipv6_prefix unset)"
	case profile == config.ProfileDirect, profile == config.ProfileNone:
		return "any"
	}
	return "unset"
}

// joinDetail joins non-empty detail fragments with "; ".
func joinDetail(parts ...string) string {
	out := ""
	for _, p := range parts {
		if p == "" {
			continue
		}
		if out != "" {
			out += "; "
		}
		out += p
	}
	return out
}
