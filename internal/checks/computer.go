package checks

// Computer mode: transmog judging the computer it runs on, with no travel
// router in the picture. It is a mode of its own, with its own checks and
// its own headlines (verdict_computer.go), so that nothing here can change
// what the router says.
//
// What a run can prove on a computer is narrower than on a router, which
// sees every device's traffic. Here it is: the default route leads into a
// tunnel (read from the routing table, nothing sent), and traffic that
// follows it comes out at an address the person approved (two services
// must agree, over TCP and over UDP). IPv6 has no route, or comes out at an
// approved address too.
//
// It cannot prove: what apps set to bypass the VPN do, what would happen if
// the tunnel dropped, or what happened between runs. The headline's
// sentence says so.
//
// An address that matches is not enough for a pass. At the exit's own
// network (at home, with the VPN off) traffic comes out at the approved
// address without any tunnel. Only the route tells the two apart, so every
// pass here needs the route to be a tunnel.

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// Here runs a check in computer mode: its result carries that scope, and
// the runner lets it run there. The checks shared with the router declare
// the router's scopes.
func Here(c Check) Check { return here{c} }

type here struct{ Check }

func (h here) Info() Info {
	info := h.Check.Info()
	info.Scope = ScopeComputer
	return info
}

// Route states: where the routing table sends traffic for the internet.
const (
	RouteTunnel  = "tunnel"  // into a VPN or overlay tunnel
	RouteDirect  = "direct"  // out through a real network: Wi-Fi, a cable
	RouteUnknown = "unknown" // through an interface that cannot be classified
	RouteSplit   = "split"   // part of the internet one way, part another
	RouteNone    = "none"    // no route to the internet
)

// Hop is the route for one address family.
type Hop struct {
	State     string `json:"state"`
	Interface string `json:"interface,omitempty"`
	// Link is the kind of network when State is direct: "wifi", "ethernet"
	// or "network".
	Link string `json:"link,omitempty"`
	// Also is the other interface when State is split.
	Also string `json:"also,omitempty"`
	// Software names what made the tunnel, when the interface's own address
	// says so ("Tailscale"). It is a label for a person, so that "utun4"
	// reads as something they know, and never a reason for a verdict.
	Software string `json:"software,omitempty"`
}

// Route is this computer's route to the internet, read once per run.
type Route struct {
	V4 Hop `json:"ipv4"`
	V6 Hop `json:"ipv6"`
	// Idle lists tunnels that are up but do not carry the default route: a
	// VPN that is connected for some networks only, or Tailscale without
	// an exit node.
	Idle []string `json:"idle_tunnels,omitempty"`
	// IdleSoftware is what made each of them, by interface, where known.
	IdleSoftware map[string]string `json:"idle_tunnel_software,omitempty"`
}

// Public addresses used only for routing-table lookups: no packet is ever
// sent to them (see platform.SourceAddr). Two for IPv4, one in each half of
// the address space, because a VPN often takes the default route as two
// half-routes, and one that took only one half is a split.
var (
	v4RouteProbes = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("208.67.222.222")}
	v6RouteProbes = []netip.Addr{v6RouteProbe}
)

// ReadRoute asks the routing table where traffic for the internet goes.
// source is platform.SourceAddr and kind platform.InterfaceKind in
// production.
func ReadRoute(source func(netip.Addr) (netip.Addr, error), locals []platform.LocalAddr, kind func(string) string) Route {
	r := Route{
		V4: readHop(v4RouteProbes, source, locals, kind),
		V6: readHop(v6RouteProbes, source, locals, kind),
	}
	for _, l := range locals {
		if l.Addr.IsLinkLocalUnicast() || l.Addr.IsLoopback() || kind(l.Interface) != platform.KindTunnel {
			continue
		}
		if l.Interface != r.V4.Interface && l.Interface != r.V6.Interface && !slices.Contains(r.Idle, l.Interface) {
			r.Idle = append(r.Idle, l.Interface)
		}
	}
	if r.V4.State == RouteTunnel {
		r.V4.Software = tunnelSoftware(r.V4.Interface, locals)
	}
	if r.V6.State == RouteTunnel {
		r.V6.Software = tunnelSoftware(r.V6.Interface, locals)
	}
	for _, name := range r.Idle {
		if made := tunnelSoftware(name, locals); made != "" {
			if r.IdleSoftware == nil {
				r.IdleSoftware = map[string]string{}
			}
			r.IdleSoftware[name] = made
		}
	}
	return r
}

// tailscaleRange is the IPv6 range Tailscale numbers every device from.
var tailscaleRange = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

// tunnelSoftware names what made a tunnel interface, when one of the
// interface's own addresses says so, or "". Only Tailscale can be told
// this way: it numbers every device from a range of its own. On a Mac,
// where every VPN's interface is called utun and a number, that is the
// difference between "utun4" and a name a person knows.
func tunnelSoftware(name string, locals []platform.LocalAddr) string {
	for _, l := range locals {
		if l.Interface == name && tailscaleRange.Contains(l.Addr) {
			return "Tailscale"
		}
	}
	return ""
}

// IdleNote is a sentence about tunnels that are up but not in use, or "".
func (r Route) IdleNote() string {
	if len(r.Idle) == 0 {
		return ""
	}
	names, tailscale := slices.Clone(r.Idle), true
	for i, name := range r.Idle {
		switch made := r.IdleSoftware[name]; {
		case made != "Tailscale":
			tailscale = false
		case !strings.Contains(name, "tailscale"):
			names[i] = "Tailscale's " + name
		}
	}
	if tailscale {
		// With Tailscale this state has a name people know.
		return "Tailscale is up (" + strings.Join(r.Idle, ", ") + "), but no exit node is in use, so it is not carrying your traffic to the internet."
	}
	return "A tunnel is up (" + strings.Join(names, ", ") + "), but the default route does not use it."
}

func readHop(probes []netip.Addr, source func(netip.Addr) (netip.Addr, error), locals []platform.LocalAddr, kind func(string) string) Hop {
	var via []string // distinct interfaces, in probe order
	routed := 0
	for _, p := range probes {
		src, err := source(p)
		if err != nil {
			continue
		}
		routed++
		if name := platform.InterfaceOf(src, locals); !slices.Contains(via, name) {
			via = append(via, name)
		}
	}
	switch {
	case routed == 0:
		return Hop{State: RouteNone}
	case len(via) > 1:
		return Hop{State: RouteSplit, Interface: via[0], Also: via[1]}
	case routed < len(probes):
		return Hop{State: RouteSplit, Interface: via[0]}
	case via[0] == "":
		// The positive control: the lookup must name an address that one
		// of this computer's interfaces really holds.
		return Hop{State: RouteUnknown}
	}
	switch k := kind(via[0]); k {
	case platform.KindTunnel:
		return Hop{State: RouteTunnel, Interface: via[0]}
	case platform.KindUnknown:
		return Hop{State: RouteUnknown, Interface: via[0]}
	default:
		return Hop{State: RouteDirect, Interface: via[0], Link: k}
	}
}

// Paths ties what the services said to the tunnel.
//
// The route is read from the routing table for a few sample addresses. A
// VPN that carries only some destinations could take exactly those and
// leave the rest on Wi-Fi, and at the exit's own network the address seen
// would still be the approved one. So an answer counts as having come
// through the tunnel only when its own connection left from an address of
// the tunnel's interface. One that did not makes the route a split, which
// is never a pass.
type Paths struct {
	// Interface names the interface that holds a local address, or "".
	Interface func(netip.Addr) string

	mu     sync.Mutex
	v4, v6 *Hop
}

// elsewhere stands for an interface that could not be named.
const elsewhere = "an interface transmog could not find"

// Confirm returns hop, or a split hop when an answer in obs left by
// another interface than hop's. Only a tunnel hop needs confirming: no
// other state is ever a pass.
func (p *Paths) Confirm(hop Hop, obs []Observation, v6 bool) Hop {
	if p == nil || hop.State != RouteTunnel {
		return hop
	}
	for _, o := range obs {
		if !o.Addr.IsValid() {
			continue
		}
		name := ""
		if o.Local.IsValid() {
			name = p.Interface(o.Local)
		}
		if name == hop.Interface {
			continue
		}
		if name == "" {
			name = elsewhere
		}
		split := Hop{State: RouteSplit, Interface: hop.Interface, Also: name}
		p.mu.Lock()
		if v6 {
			p.v6 = &split
		} else {
			p.v4 = &split
		}
		p.mu.Unlock()
		return split
	}
	return hop
}

// Route is r as the answers confirmed it. changed says that a hop read as
// a tunnel turned out to be a split.
func (p *Paths) Route(r Route) (confirmed Route, changed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.v4 != nil {
		r.V4, changed = *p.v4, true
	}
	if p.v6 != nil {
		r.V6, changed = *p.v6, true
	}
	return r, changed
}

// notTunnel says why a hop is not a tunnel, for a row's detail.
func notTunnel(hop Hop) string {
	switch hop.State {
	case RouteUnknown:
		return "transmog cannot tell whether " + hop.Via() + " is a tunnel"
	case RouteSplit:
		if hop.Also != "" {
			return "not all of this computer's traffic goes one way: part leaves through " + orInterface(hop.Interface) + ", part through " + hop.Also
		}
		return "only part of the internet has a route, through " + orInterface(hop.Interface)
	}
	return "traffic does not go into a tunnel"
}

// Via names what the hop leaves by, for a sentence: "a tunnel (utun4)",
// "a tunnel (utun4, Tailscale)", "Wi-Fi (en0)", "ppp0".
func (h Hop) Via() string {
	name := orInterface(h.Interface)
	switch {
	case h.State == RouteTunnel && h.Software != "" && !strings.Contains(strings.ToLower(name), strings.ToLower(h.Software)):
		return "a tunnel (" + name + ", " + h.Software + ")"
	case h.State == RouteTunnel:
		return "a tunnel (" + name + ")"
	case h.Link == platform.KindWiFi:
		return "Wi-Fi (" + name + ")"
	case h.Link == platform.KindEthernet:
		return "Ethernet (" + name + ")"
	}
	return name
}

// What is expected of the tunnel on a computer. The agent resolves it on
// every run (agent.ResolveComputer).
const (
	ExpectRequired = "required" // expected_egress or --expect says home: a tunnel must be up
	ExpectInUse    = "in-use"   // the default route leads into a tunnel, so it is judged
	ExpectOff      = "off"      // no tunnel on the default route, though an exit is approved
	ExpectNone     = "none"     // no tunnel is expected
	ExpectUnknown  = "unknown"  // the default route could not be classified
)

// Pins are the exits a person approved: exit_ips, home_ip and
// home_ipv6_prefix.
type Pins []netip.Prefix

// Contains reports whether a is an approved exit.
func (p Pins) Contains(a netip.Addr) bool {
	for _, pin := range p {
		if pin.Contains(a.Unmap()) {
			return true
		}
	}
	return false
}

// Family returns the pins of one address family.
func (p Pins) Family(v6 bool) Pins {
	var out Pins
	for _, pin := range p {
		if pin.Addr().Is6() == v6 {
			out = append(out, pin)
		}
	}
	return out
}

// Strings lists the pins as a person would write them: a single address
// without its prefix length.
func (p Pins) Strings() []string {
	out := make([]string, len(p))
	for i, pin := range p {
		out[i] = pin.String()
		if pin.IsSingleIP() {
			out[i] = pin.Addr().String()
		}
	}
	return out
}

// String names the pins in a row: at most two, then a count.
func (p Pins) String() string {
	s := p.Strings()
	if len(s) > 2 {
		return fmt.Sprintf("%s, %s and %d more", s[0], s[1], len(s)-2)
	}
	return strings.Join(s, " or ")
}

// Computer is what a report says about the computer itself. Set only in
// computer mode.
type Computer struct {
	Route  Route  `json:"route"`
	Expect string `json:"tunnel_expected"`
	// Approved are the approved exits as written, and Pinned says whether
	// one of them is an IPv4 address: without one nothing can be called
	// protected. Both are in the JSON, so a report read back gets the
	// headline it had.
	Approved []string `json:"approved_exits,omitempty"`
	Pinned   bool     `json:"ipv4_exit_approved"`
}

// TunnelRoute is the check that the default route leads into a tunnel.
//
// A pass proves: the routing table sends traffic for the internet into an
// interface the system itself describes as a tunnel, for IPv4, and IPv6
// goes the same way or has no route. Nothing is sent over the network.
//
// A pass does NOT prove: that every app follows the default route (an app
// can be set to bypass a VPN, or attach itself to the Wi-Fi interface), nor
// where the tunnel comes out. The public-address rows show that.
type TunnelRoute struct {
	Route  Route
	Expect string
}

// TunnelRouteID is the check's ID.
const TunnelRouteID = "tunnel-route"

func (TunnelRoute) Info() Info {
	return Info{ID: TunnelRouteID, Category: "egress", Scope: ScopeComputer}
}

func (c TunnelRoute) Run(context.Context) Outcome {
	v4, v6 := c.Route.V4, c.Route.V6
	out := Outcome{Expected: "into a tunnel", Detail: "read from this computer's routing table; nothing is sent over the network for it"}
	if c.Expect == ExpectNone {
		out.Expected = "no tunnel expected"
	}
	switch v4.State {
	case RouteNone:
		out.Status, out.Value = Warn, "no route to the internet"
	case RouteSplit:
		out.Status, out.Value = Warn, "split: part through "+orInterface(v4.Interface)
		if v4.Also != "" {
			out.Value += ", part through " + orInterface(v4.Also)
		} else {
			out.Value += ", part has no route"
		}
		out.Detail = joinDetail("the routing table sends some public addresses one way and some another, so not everything goes into one tunnel", out.Detail)
	case RouteUnknown:
		out.Status, out.Value = Warn, "through "+v4.Via()+", which transmog cannot classify"
		out.Detail = joinDetail("transmog calls an interface a tunnel only when the system itself says so; this one it cannot tell", out.Detail)
	case RouteDirect:
		switch c.Expect {
		case ExpectNone:
			out.Status, out.Value = Pass, "through "+v4.Via()+", no tunnel expected"
		case ExpectRequired:
			out.Status, out.Value = Fail, "through "+v4.Via()+", not into a tunnel"
		default:
			out.Status, out.Value = Warn, "through "+v4.Via()+", not into a tunnel"
		}
		if note := strings.TrimSuffix(c.Route.IdleNote(), "."); note != "" {
			if rest, ok := strings.CutPrefix(note, "A "); ok {
				note = "a " + rest // a detail starts small, unless with a name
			}
			out.Detail = joinDetail(note, out.Detail)
		}
	case RouteTunnel:
		switch {
		case c.Expect == ExpectNone:
			out.Status, out.Value = Warn, "into "+v4.Via()+", though none is expected"
		case v6.State == RouteNone || (v6.State == RouteTunnel && v6.Interface == v4.Interface):
			out.Status, out.Value = Pass, "into "+v4.Via()
		case v6.State == RouteTunnel:
			out.Status, out.Value = Pass, "into "+v4.Via()+", IPv6 into "+v6.Via()
		default:
			out.Status, out.Value = Warn, "IPv4 into "+v4.Via()+", IPv6 through "+v6.Via()
			out.Detail = joinDetail("IPv6 has a route that does not lead into the tunnel; the IPv6 row shows where it comes out", out.Detail)
		}
	}
	return out
}

func orInterface(name string) string {
	if name == "" {
		return elsewhere
	}
	return name
}

// ExitV4 is egress-ipv4 on a computer: where IPv4 traffic comes out, held
// against the approved exits and the route.
type ExitV4 struct {
	Round  *ObserverRound
	Pins   Pins
	Route  Route
	Paths  *Paths
	Expect string
}

func (ExitV4) Info() Info {
	return Info{ID: "egress-ipv4", Category: "egress", Scope: ScopeComputer, Needs: NeedsInternet}
}

func (c ExitV4) Run(ctx context.Context) Outcome {
	obs := c.Round.Get(ctx)
	out := judgeExit(agree(obs), c.Pins.Family(false), c.Paths.Confirm(c.Route.V4, obs, false), c.Expect)
	out.Detail = joinDetail(out.Detail, "asked: "+describeObservations(obs))
	return out
}

// ExitUDP is egress-udp on a computer: the same question over UDP, asked
// of STUN servers.
type ExitUDP struct {
	Servers []STUNServer
	Timeout time.Duration
	Pins    Pins
	Route   Route
	Paths   *Paths
	Expect  string
}

func (ExitUDP) Info() Info {
	return Info{ID: "egress-udp", Category: "egress", Scope: ScopeComputer, Needs: NeedsInternet}
}

func (c ExitUDP) Run(ctx context.Context) Outcome {
	obs := stunRound(ctx, c.Servers, c.Timeout, nil)
	cons := agree(obs)
	out := judgeExit(cons, c.Pins.Family(false), c.Paths.Confirm(c.Route.V4, obs, false), c.Expect)
	if out.Status == Pass && c.Expect != ExpectNone {
		// The row above says "approved"; this one only has to agree.
		out.Value, out.Detail = cons.addr.String(), "UDP comes out at an approved address too"
	}
	out.Detail = joinDetail(out.Detail, "asked over STUN: "+describeObservations(obs))
	return out
}

// judgeExit turns what the services said into a result. pins are the
// approved exits of the address family, hop its route. Pure, so every case
// is table-tested.
func judgeExit(cons consensus, pins Pins, hop Hop, expect string) Outcome {
	expected := "an address you approved, through a tunnel"
	switch {
	case expect == ExpectNone:
		expected = "any (no tunnel expected)"
	case len(pins) > 0:
		expected = pins.String() + ", through a tunnel"
	}
	if !cons.ok {
		return Outcome{Status: Warn, Value: egressUndetermined, Expected: expected,
			Detail: "the services did not settle on one address: " + cons.reason}
	}
	ip := cons.addr.String()
	tunneled := hop.State == RouteTunnel
	approved := pins.Contains(cons.addr)
	switch {
	case expect == ExpectNone && tunneled:
		return Outcome{Status: Warn, Value: ip + ", through a tunnel that is not expected", Expected: expected,
			Detail: "no tunnel should carry this computer's traffic, but one does, and this is where it comes out"}
	case expect == ExpectNone:
		return Outcome{Status: Pass, Value: ip, Expected: expected,
			Detail: "no tunnel is expected, so this address is reported, not judged"}
	case !tunneled && approved && hop.State != RouteDirect:
		return Outcome{Status: Warn, Value: ip + ", approved, but not proven to go through a tunnel", Expected: expected,
			Detail: "the address is one you approved, but " + notTunnel(hop) + ", so it is not called protected"}
	case !tunneled && approved:
		return Outcome{Status: Warn, Value: ip + ", approved, but not through a tunnel", Expected: expected,
			Detail: "the address is one you approved, but the default route does not lead into a tunnel; " +
				"that is what the exit's own network looks like (at home, with the VPN off), so it is not called protected"}
	case !tunneled && len(pins) == 0:
		return Outcome{Status: Warn, Value: ip + ", nothing approved yet", Expected: expected,
			Detail: notTunnel(hop) + ", and no exit address is approved to compare with"}
	case !tunneled:
		out := Outcome{Status: Warn, Value: ip + ", approved is " + pins.String(), Expected: expected,
			Detail: "traffic does not go into a tunnel, so it comes out at this network's own address"}
		if hop.State != RouteDirect {
			out.Detail = notTunnel(hop) + ", and it comes out at an address you did not approve"
		}
		if expect == ExpectRequired {
			out.Status = Fail
		}
		return out
	case len(pins) == 0:
		return Outcome{Status: Warn, Value: ip + ", nothing approved yet", Expected: expected,
			Fix:    &Fix{Key: "exit_ips", Value: ip, Why: "where traffic comes out now, through the tunnel"},
			Detail: "traffic goes into a tunnel and comes out here, but no exit address is approved, so it cannot be called protected"}
	case approved:
		return Outcome{Status: Pass, Value: ip + ", approved", Expected: expected,
			Detail: "traffic goes into a tunnel and comes out at an address you approved"}
	}
	return Outcome{Status: Fail, Value: ip + ", approved is " + pins.String(), Expected: expected,
		Fix: &Fix{Key: "exit_ips", Value: ip, Why: "where traffic comes out now, through the tunnel"},
		Detail: "traffic goes into a tunnel but comes out at an address you did not approve: " +
			"the VPN moved to another exit, or this is not your tunnel"}
}

// ExitV6 is egress-ipv6 on a computer. IPv6 is the classic way around a
// tunnel that only carries IPv4.
//
// A pass proves: there is no IPv6 route to the internet (from the routing
// table, so a dead service cannot fake it); or IPv6 comes out at an
// approved address through a tunnel; or IPv6 is routed into the tunnel and
// nothing answers over it, because the far end carries none.
type ExitV6 struct {
	Client    *http.Client // must dial tcp6
	Observers []config.Observer
	Pins      Pins // every approved exit, both families
	Route     Route
	Paths     *Paths
	Expect    string
}

func (ExitV6) Info() Info {
	return Info{ID: "egress-ipv6", Category: "egress", Scope: ScopeComputer, Needs: NeedsInternet}
}

func (c ExitV6) Run(ctx context.Context) Outcome {
	hop := c.Route.V6
	if hop.State == RouteNone {
		return Outcome{Status: Pass, Value: "no IPv6 route", Expected: "no route, or an approved address",
			Detail: "the routing table has no IPv6 route to the internet, so nothing can leave over IPv6"}
	}
	if len(c.Observers) == 0 {
		// Nobody to ask is not "nothing answers": silence proves that
		// the tunnel drops IPv6 only when somebody was asked.
		return Outcome{Status: Warn, Value: egressUndetermined, Expected: "no route, or an approved address",
			Detail: "an IPv6 route exists (through " + hop.Via() + "), but the settings name no service to ask over IPv6 " +
				"(egress.observers_v6 is empty), so where it comes out is not known"}
	}
	obs := observe(ctx, c.Client, c.Observers, true)
	route := c.Route
	route.V6 = c.Paths.Confirm(route.V6, obs, true)
	out := judgeExitV6(agree(obs), len(tally(obs)) > 0, c.Pins, route, c.Expect)
	out.Detail = joinDetail(out.Detail, "asked: "+describeObservations(obs))
	return out
}

// judgeExitV6 is only called when an IPv6 route exists. answered says
// whether any service answered at all.
func judgeExitV6(cons consensus, answered bool, pins Pins, route Route, expect string) Outcome {
	hop, v4Tunneled := route.V6, route.V4.State == RouteTunnel
	tunneled := hop.State == RouteTunnel
	pins6 := pins.Family(true)
	expected := "no route, or an approved address"
	switch {
	case expect == ExpectNone:
		expected = "any (no tunnel expected)"
	case len(pins6) > 0:
		expected = "no route, or " + pins6.String()
	}
	if !cons.ok {
		if tunneled && !answered && expect != ExpectNone {
			return Outcome{Status: Pass, Value: "dropped by the tunnel", Expected: expected,
				Detail: "IPv6 is routed into " + hop.Via() + " and nothing answers over it: the far end carries no IPv6, so none can leave"}
		}
		return Outcome{Status: Warn, Value: egressUndetermined, Expected: expected,
			Detail: "an IPv6 route exists (through " + hop.Via() + ") but where it comes out could not be confirmed (" + cons.reason +
				"); a way around the tunnel cannot be ruled out"}
	}
	ip := cons.addr.String()
	approved := pins6.Contains(cons.addr)
	switch {
	case expect == ExpectNone && (tunneled || v4Tunneled):
		return Outcome{Status: Warn, Value: ip, Expected: expected,
			Detail: "no tunnel should carry this computer's traffic, but one does"}
	case expect == ExpectNone:
		return Outcome{Status: Pass, Value: ip, Expected: expected,
			Detail: "no tunnel is expected, so this address is reported, not judged"}
	case approved && tunneled:
		return Outcome{Status: Pass, Value: ip + ", approved", Expected: expected,
			Detail: "IPv6 goes into a tunnel and comes out at an address you approved"}
	case approved:
		return Outcome{Status: Warn, Value: ip + ", approved, but not through a tunnel", Expected: expected,
			Detail: "the address is one you approved, but IPv6 is not proven to go into a tunnel: " + notTunnel(hop)}
	case !v4Tunneled:
		// The tunnel is off, or cannot be told: the other rows say so.
		out := Outcome{Status: Warn, Value: ip + ", not through a tunnel", Expected: expected,
			Detail: "IPv6 leaves through " + hop.Via() + " and comes out at this network's own address"}
		if expect == ExpectRequired {
			out.Status = Fail
		}
		return out
	case tunneled && len(pins) == 0:
		// Only an address that came out of a tunnel is ever offered.
		return Outcome{Status: Warn, Value: ip + ", nothing approved yet", Expected: expected,
			Fix:    &Fix{Key: "exit_ips", Value: ip, Why: "where IPv6 comes out now, through the tunnel"},
			Detail: "IPv6 goes into a tunnel and comes out here, but no exit address is approved to compare with"}
	case tunneled:
		return Outcome{Status: Fail, Value: ip + ", not an address you approved", Expected: expected,
			Fix:    &Fix{Key: "exit_ips", Value: ip, Why: "where IPv6 comes out now, through the tunnel"},
			Detail: "IPv6 goes into a tunnel but comes out at an address you did not approve; if it is your VPN's, approve it"}
	case hop.State == RouteDirect:
		return Outcome{Status: Fail, Value: ip + ", around the tunnel", Expected: expected,
			Detail: "IPv4 goes into the tunnel, but IPv6 leaves through " + hop.Via() + " and comes out at this network's own address: " +
				"turn IPv6 off for this network, or use a VPN that carries it"}
	}
	return Outcome{Status: Fail, Value: ip + ", not proven to go through the tunnel", Expected: expected,
		Detail: "IPv4 goes into the tunnel, but for IPv6 " + notTunnel(hop) + ", and it comes out at an address you did not approve"}
}

// ApprovedResolver is dns-resolver on a computer: who answers DNS on the
// far end, held against the resolvers a person approved
// (dns.resolver_cidrs in their own file; the defaults, which name the
// router's upstreams, do not count).
//
// It warns and never fails. The router can fail a resolver that belongs to
// the hotel's network, because it asks that network's resolver directly. A
// computer does not make that query.
//
// A pass does NOT prove: that lookups reach that resolver privately, nor
// what a browser with its own encrypted DNS does.
type ApprovedResolver struct {
	Resolver Resolver
	Approved []netip.Prefix
	Expect   string
}

func (ApprovedResolver) Info() Info {
	return Info{ID: "dns-resolver", Category: "dns", Scope: ScopeComputer, Needs: NeedsInternet}
}

func (c ApprovedResolver) Run(ctx context.Context) Outcome {
	expected := "a resolver you approved"
	if len(c.Approved) > 0 {
		expected = Pins(c.Approved).String()
	}
	addrs, err := lookup(ctx, c.Resolver, whoamiName)
	if err != nil || len(addrs) == 0 {
		return Outcome{Status: Warn, Value: "no answer", Expected: expected,
			Detail: fmt.Sprintf("could not find out who answers DNS (%s did not resolve: %v)", whoamiName, err)}
	}
	ips := resolversIn(addrs)
	if len(ips) == 0 {
		return Outcome{Status: Warn, Value: addrs[0], Expected: expected, Detail: "the answer is not an IP address"}
	}
	detail := "the resolver that asked for " + whoamiName + " on this computer's behalf"
	if len(ips) > 1 {
		detail += ", seen at one address for IPv4 and one for IPv6"
	}
	ptrCtx, cancel := context.WithTimeout(ctx, dnsTimeout)
	if names, _ := c.Resolver.LookupAddr(ptrCtx, ips[0].String()); len(names) > 0 {
		detail += ", which calls itself " + strings.TrimSuffix(names[0], ".")
	}
	cancel()
	// Every answer is judged: one approved address does not vouch for
	// another that answered the same lookup.
	var unapproved []netip.Addr
	for _, ip := range ips {
		if !Pins(c.Approved).Contains(ip) {
			unapproved = append(unapproved, ip)
		}
	}
	switch {
	case len(c.Approved) == 0 && c.Expect == ExpectNone:
		// As with the public address when no tunnel is expected: with
		// nothing to hold it against, it is shown and not judged, and
		// "No tunnel on this computer's default route" stays green.
		return Outcome{Status: Pass, Value: addrList(ips), Expected: "any (none approved, no tunnel expected)",
			Detail: joinDetail("no resolver is approved and no tunnel is expected, so this one is reported, not judged", detail)}
	case len(c.Approved) == 0:
		return Outcome{Status: Warn, Value: addrList(ips) + ", nothing approved yet", Expected: expected, Fix: resolverFix(ips[0]),
			Detail: joinDetail("no resolver is approved, so this one is reported, not judged", detail)}
	case len(unapproved) == 0:
		return Outcome{Status: Pass, Value: addrList(ips) + ", approved", Expected: expected, Detail: detail}
	}
	why := "a resolver you have not approved answers; resolvers answer from several addresses, so approve this one too if it is yours"
	if len(unapproved) < len(ips) {
		why = "the lookup was answered from an approved address and from this one, which is not; a resolver that uses IPv4 and IPv6 is seen at an address of each, so approve this one too if it is yours"
	}
	return Outcome{Status: Warn, Value: addrList(unapproved) + ", approved is " + Pins(c.Approved).String(), Expected: expected, Fix: resolverFix(unapproved[0]),
		Detail: joinDetail(why, detail)}
}

// resolversIn reads the answers to the whoami lookup: every address, each
// once, IPv4 first. The name answers in the family its asker used, so a
// resolver that uses IPv4 and IPv6 is seen at an address of either or of
// both, and which the system lists first says nothing about it.
func resolversIn(addrs []string) []netip.Addr {
	var ips []netip.Addr
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			continue
		}
		if ip = ip.Unmap().WithZone(""); !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	return ips
}

// addrList is "a" or "a and b".
func addrList(ips []netip.Addr) string {
	s := make([]string, len(ips))
	for i, ip := range ips {
		s[i] = ip.String()
	}
	return strings.Join(s, " and ")
}

// ResolverRange is the range approved for a resolver seen at ip: resolvers
// answer from several addresses near each other, so one address would go
// stale at once.
func ResolverRange(ip netip.Addr) netip.Prefix {
	p, _ := netip.ParsePrefix(resolverFix(ip).Value)
	return p
}

// WhoAnswers asks which resolver answers DNS on the far end, for setup:
// every address the lookup named, IPv4 first.
func WhoAnswers(ctx context.Context, r Resolver) ([]netip.Addr, error) {
	addrs, err := lookup(ctx, r, whoamiName)
	if err != nil {
		return nil, err
	}
	ips := resolversIn(addrs)
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s did not resolve", whoamiName)
	}
	return ips, nil
}

// Seen is what services said about where traffic comes out, for setup.
type Seen struct {
	Addr   netip.Addr // valid when two or more agree
	Agree  int        // how many services named Addr
	Asked  int
	Reason string // why there is no Addr
	// Answers are the answers themselves, for Paths.Confirm.
	Answers []Observation
}

// SeeExit asks the services where traffic comes out, over IPv4 or IPv6.
func SeeExit(ctx context.Context, client *http.Client, observers []config.Observer, v6 bool) Seen {
	obs := observe(ctx, client, observers, v6)
	cons := agree(obs)
	s := Seen{Asked: len(obs), Reason: cons.reason, Answers: obs}
	if cons.ok {
		s.Addr, s.Agree = cons.addr, len(tally(obs)[cons.addr])
	}
	return s
}
