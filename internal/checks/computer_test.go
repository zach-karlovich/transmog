package checks

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// This computer's own addresses in the tests: on a hotel's Wi-Fi, on a
// cable at home, on a link that cannot be classified, and inside a VPN's
// tunnel.
var (
	onWiFi    = netip.MustParseAddr("10.20.0.57")
	onWiFi6   = netip.MustParseAddr("2001:db8:20::57")
	onCable   = netip.MustParseAddr("192.168.50.20")
	onBridge  = netip.MustParseAddr("192.168.50.21")
	onPPP     = netip.MustParseAddr("10.20.0.99")
	onTunnel  = netip.MustParseAddr("100.64.0.2")
	onTunnel6 = netip.MustParseAddr("2001:db8:64::2")
	onTunnelB = netip.MustParseAddr("100.64.0.3")
	noAddr    netip.Addr // no route
)

// The route of one address family, as ReadRoute reports it.
var (
	hopTunnel  = Hop{State: RouteTunnel, Interface: "utun4"}
	hopWiFi    = Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}
	hopUnknown = Hop{State: RouteUnknown, Interface: "ppp0"}
	hopSplit   = Hop{State: RouteSplit, Interface: "utun4", Also: "en0"}
	hopNone    = Hop{State: RouteNone}
)

// everyExpect is every answer to "what is expected of the tunnel".
var everyExpect = []string{ExpectRequired, ExpectInUse, ExpectOff, ExpectNone, ExpectUnknown}

// Approved exits in the tests. pinA approves ipA alone, pinRange the range
// ipA is in, and pinBoth adds the IPv6 network ip6A is in.
var (
	pinA     = Pins(prefixes("203.0.113.7/32"))
	pinRange = Pins(prefixes("203.0.113.0/24"))
	pinBoth  = Pins(prefixes("203.0.113.7/32", "2001:db8::/48"))
	// agreed6Other is an IPv6 address outside every approved range.
	agreed6Other = consensus{addr: netip.MustParseAddr("2001:db8:ffff::9"), ok: true}
)

// kindOf stands in for platform.InterfaceKind: what the system says each
// interface is. A name it does not list cannot be classified.
func kindOf(name string) string {
	switch {
	case strings.HasPrefix(name, "utun"):
		return platform.KindTunnel
	case name == "en0":
		return platform.KindWiFi
	case name == "en7":
		return platform.KindEthernet
	case name == "bridge0":
		return platform.KindNetwork
	}
	return platform.KindUnknown
}

// routed stands in for platform.SourceAddr: the routing table's answer to
// each lookup ReadRoute makes. low and high are the two halves of the IPv4
// internet, v6 is IPv6. Each is the local address traffic would leave
// from, or noAddr when there is no route.
func routed(low, high, v6 netip.Addr) func(netip.Addr) (netip.Addr, error) {
	return func(dst netip.Addr) (netip.Addr, error) {
		src := v6
		switch {
		case dst == v4RouteProbes[0]:
			src = low
		case dst.Is4():
			src = high
		}
		if !src.IsValid() {
			return netip.Addr{}, errors.New("network is unreachable")
		}
		return src, nil
	}
}

// held lists local addresses: interface, address, interface, address.
func held(pairs ...any) []platform.LocalAddr {
	var out []platform.LocalAddr
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, platform.LocalAddr{Interface: pairs[i].(string), Addr: pairs[i+1].(netip.Addr)})
	}
	return out
}

// ReadRoute looks up two IPv4 addresses, one in each half of the address
// space. A VPN often takes the default route as two half-routes, so one
// that took only one half must show up as a split, which a single lookup
// would miss. Every lookup is for a public address, so a LAN or tailnet
// route never answers for "the internet".
func TestRouteProbesCoverBothHalvesOfIPv4(t *testing.T) {
	lowHalf := netip.MustParsePrefix("0.0.0.0/1")
	if len(v4RouteProbes) != 2 || lowHalf.Contains(v4RouteProbes[0]) == lowHalf.Contains(v4RouteProbes[1]) {
		t.Errorf("IPv4 lookups %v: want two, one in each half of the address space", v4RouteProbes)
	}
	if len(v6RouteProbes) == 0 {
		t.Error("no IPv6 lookup: an IPv6 route around the tunnel would go unseen")
	}
	for _, p := range v4RouteProbes {
		if !p.Is4() || !config.IsPublic(p) {
			t.Errorf("IPv4 lookup %v is not a public IPv4 address", p)
		}
	}
	for _, p := range v6RouteProbes {
		if !p.Is6() || !config.IsPublic(p) {
			t.Errorf("IPv6 lookup %v is not a public IPv6 address", p)
		}
	}
}

// ReadRoute says where the routing table sends traffic for the internet:
// into a tunnel, straight out through a real network, through something
// that cannot be classified, two ways at once, or nowhere. Everything
// computer mode says rests on this, and only "tunnel" can lead to
// "Protected".
func TestReadRoute(t *testing.T) {
	tunnelAndWiFi := held("en0", onWiFi, "en0", onWiFi6, "utun4", onTunnel, "utun4", onTunnel6)
	tests := []struct {
		name   string
		source func(netip.Addr) (netip.Addr, error)
		locals []platform.LocalAddr
		v4, v6 Hop
	}{
		{"everything into a VPN's tunnel, no IPv6 route", routed(onTunnel, onTunnel, noAddr), tunnelAndWiFi,
			Hop{State: RouteTunnel, Interface: "utun4"}, Hop{State: RouteNone}},
		{"IPv4 and IPv6 into the tunnel", routed(onTunnel, onTunnel, onTunnel6), tunnelAndWiFi,
			Hop{State: RouteTunnel, Interface: "utun4"}, Hop{State: RouteTunnel, Interface: "utun4"}},
		{"IPv4 into the tunnel, IPv6 straight out over Wi-Fi", routed(onTunnel, onTunnel, onWiFi6), tunnelAndWiFi,
			Hop{State: RouteTunnel, Interface: "utun4"}, Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}},
		{"straight out over Wi-Fi", routed(onWiFi, onWiFi, noAddr), held("en0", onWiFi),
			Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}, Hop{State: RouteNone}},
		{"straight out over Wi-Fi, IPv6 too", routed(onWiFi, onWiFi, onWiFi6), held("en0", onWiFi, "en0", onWiFi6),
			Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}, Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}},
		{"straight out over a cable", routed(onCable, onCable, noAddr), held("en7", onCable),
			Hop{State: RouteDirect, Interface: "en7", Link: platform.KindEthernet}, Hop{State: RouteNone}},
		{"out through a bridge: a real network of another sort", routed(onBridge, onBridge, noAddr), held("bridge0", onBridge),
			Hop{State: RouteDirect, Interface: "bridge0", Link: platform.KindNetwork}, Hop{State: RouteNone}},
		{"an interface that cannot be classified", routed(onPPP, onPPP, noAddr), held("ppp0", onPPP, "en0", onWiFi),
			Hop{State: RouteUnknown, Interface: "ppp0"}, Hop{State: RouteNone}},
		{"split: half into the tunnel, half over Wi-Fi", routed(onTunnel, onWiFi, noAddr), tunnelAndWiFi,
			Hop{State: RouteSplit, Interface: "utun4", Also: "en0"}, Hop{State: RouteNone}},
		{"split the other way round", routed(onWiFi, onTunnel, noAddr), tunnelAndWiFi,
			Hop{State: RouteSplit, Interface: "utun4", Also: "en0"}, Hop{State: RouteNone}},
		{"split over two tunnels", routed(onTunnel, onTunnelB, noAddr), held("utun4", onTunnel, "utun6", onTunnelB),
			Hop{State: RouteSplit, Interface: "utun4", Also: "utun6"}, Hop{State: RouteNone}},
		{"split: half into the tunnel, the other half has no route", routed(onTunnel, noAddr, noAddr), tunnelAndWiFi,
			Hop{State: RouteSplit, Interface: "utun4"}, Hop{State: RouteNone}},
		{"split: only the other half has a route", routed(noAddr, onTunnel, noAddr), tunnelAndWiFi,
			Hop{State: RouteSplit, Interface: "utun4"}, Hop{State: RouteNone}},
		{"no route at all", noRoute, tunnelAndWiFi,
			Hop{State: RouteNone}, Hop{State: RouteNone}},
		{"an IPv6 route only", routed(noAddr, noAddr, onWiFi6), tunnelAndWiFi,
			Hop{State: RouteNone}, Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}},
	}
	for _, tt := range tests {
		got := ReadRoute(tt.source, tt.locals, kindOf)
		if !sameHop(got.V4, tt.v4) {
			t.Errorf("%s: IPv4 route %+v, want %+v", tt.name, got.V4, tt.v4)
		}
		if !sameHop(got.V6, tt.v6) {
			t.Errorf("%s: IPv6 route %+v, want %+v", tt.name, got.V6, tt.v6)
		}
	}
}

// sameHop compares two hops. For a split, which interface is named first
// does not matter.
func sameHop(got, want Hop) bool {
	if got.State == RouteSplit && want.State == RouteSplit {
		a, b := []string{got.Interface, got.Also}, []string{want.Interface, want.Also}
		slices.Sort(a)
		slices.Sort(b)
		return slices.Equal(a, b) && got.Link == want.Link
	}
	return got == want
}

// The positive control. A lookup that names an address no local interface
// holds proves nothing about where traffic goes, so the route is "unknown"
// and never a tunnel. The test's classifier calls everything a tunnel, to
// show that the control does not lean on it.
func TestReadRouteNeedsAnAddressThisComputerHolds(t *testing.T) {
	everythingIsATunnel := func(string) string { return platform.KindTunnel }
	stranger, stranger6 := netip.MustParseAddr("100.64.0.99"), netip.MustParseAddr("2001:db8:64::99")
	cases := []struct {
		name   string
		source func(netip.Addr) (netip.Addr, error)
		locals []platform.LocalAddr
	}{
		{"the address is on no local interface", routed(stranger, stranger, stranger6), held("utun4", onTunnel, "en0", onWiFi)},
		{"the local addresses could not be read", routed(onTunnel, onTunnel, onTunnel6), nil},
	}
	for _, c := range cases {
		r := ReadRoute(c.source, c.locals, everythingIsATunnel)
		if r.V4.State != RouteUnknown || r.V4.Interface != "" {
			t.Errorf("%s: IPv4 route %+v, want unknown with no interface named", c.name, r.V4)
		}
		if r.V6.State != RouteUnknown || r.V6.Interface != "" {
			t.Errorf("%s: IPv6 route %+v, want unknown with no interface named", c.name, r.V6)
		}
		// And the row does not pass on it, whatever is expected.
		for _, expect := range everyExpect {
			if out := (TunnelRoute{Route: r, Expect: expect}).Run(context.Background()); out.Status != Warn {
				t.Errorf("%s, expecting %s: the row is %s %q, want a warning", c.name, expect, out.Status, out.Value)
			}
		}
	}
}

// A tunnel that is up but does not carry the default route (a VPN used for
// some networks only, Tailscale without an exit node) is listed, so "not
// tunneled" is not read as "no VPN running". The tunnel that does carry
// the route is not listed, and neither are the tunnel interfaces macOS
// keeps for itself, which hold link-local addresses only.
func TestReadRouteNamesIdleTunnels(t *testing.T) {
	linkLocal := netip.MustParseAddr("fe80::1")
	tests := []struct {
		name   string
		source func(netip.Addr) (netip.Addr, error)
		locals []platform.LocalAddr
		want   []string
	}{
		{"a tunnel is up, the default route goes over Wi-Fi", routed(onWiFi, onWiFi, noAddr),
			held("en0", onWiFi, "utun4", onTunnel), []string{"utun4"}},
		{"a tunnel with two addresses is named once", routed(onWiFi, onWiFi, noAddr),
			held("en0", onWiFi, "utun4", onTunnel, "utun4", onTunnel6), []string{"utun4"}},
		{"two tunnels up, neither used", routed(onWiFi, onWiFi, noAddr),
			held("en0", onWiFi, "utun4", onTunnel, "utun6", onTunnelB), []string{"utun4", "utun6"}},
		{"the tunnel that carries the route is not idle", routed(onTunnel, onTunnel, noAddr),
			held("en0", onWiFi, "utun4", onTunnel), nil},
		{"a second tunnel beside the one in use", routed(onTunnel, onTunnel, noAddr),
			held("en0", onWiFi, "utun4", onTunnel, "utun6", onTunnelB), []string{"utun6"}},
		{"a tunnel that carries IPv6 only is in use", routed(onWiFi, onWiFi, onTunnel6),
			held("en0", onWiFi, "utun4", onTunnel6), nil},
		{"tunnel interfaces with link-local addresses only", routed(onWiFi, onWiFi, noAddr),
			held("en0", onWiFi, "utun0", linkLocal, "utun1", linkLocal), nil},
		{"no tunnel at all", routed(onWiFi, onWiFi, noAddr),
			held("en0", onWiFi, "en7", onCable, "lo0", netip.MustParseAddr("127.0.0.1")), nil},
	}
	for _, tt := range tests {
		got := slices.Clone(ReadRoute(tt.source, tt.locals, kindOf).Idle)
		slices.Sort(got)
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: idle tunnels %v, want %v", tt.name, got, tt.want)
		}
	}
}

// Via is how a sentence names what traffic leaves by. It always names the
// interface, and says in words when there is none to name.
func TestHopVia(t *testing.T) {
	cases := []struct {
		hop  Hop
		want string
	}{
		{Hop{State: RouteTunnel, Interface: "utun4"}, "a tunnel (utun4)"},
		{Hop{State: RouteDirect, Interface: "en0", Link: platform.KindWiFi}, "Wi-Fi (en0)"},
		{Hop{State: RouteDirect, Interface: "en7", Link: platform.KindEthernet}, "Ethernet (en7)"},
		{Hop{State: RouteDirect, Interface: "bridge0", Link: platform.KindNetwork}, "bridge0"},
		{Hop{State: RouteUnknown, Interface: "ppp0"}, "ppp0"},
	}
	for _, c := range cases {
		if got := c.hop.Via(); got != c.want {
			t.Errorf("%+v: Via() = %q, want %q", c.hop, got, c.want)
		}
	}
	for _, hop := range []Hop{{State: RouteUnknown}, {State: RouteTunnel}, {State: RouteDirect, Link: platform.KindWiFi}} {
		if got := hop.Via(); got == "" || strings.Contains(got, "()") {
			t.Errorf("%+v: Via() = %q, want words for an interface that has no name", hop, got)
		}
	}
	// An interface that cannot be classified is never worded as a tunnel.
	if got := hopUnknown.Via(); strings.Contains(got, "tunnel") {
		t.Errorf("an unclassified interface reads %q", got)
	}
}

// Pins are the exits a person approved. Contains decides "Protected", so
// it must match exactly what was approved: the one address, or any address
// inside a range, in the same family.
func TestPins(t *testing.T) {
	pins := Pins(prefixes("203.0.113.7/32", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::7/128"))
	for addr, want := range map[string]bool{
		"203.0.113.7":     true,
		"203.0.113.8":     false, // next to an approved address is not approved
		"198.51.100.0":    true,
		"198.51.100.200":  true,
		"2001:db8:1::9":   true,
		"2001:db8:1:5::9": true,
		"2001:db8:2::7":   true,
		"2001:db8:2::8":   false,
		"2001:db8:3::1":   false,
		"192.168.50.7":    false,
		"100.64.0.2":      false,
		// The same IPv4 address written inside IPv6 is the same address.
		"::ffff:203.0.113.7": true,
		"::ffff:203.0.113.8": false,
	} {
		if got := pins.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Contains(%s) = %v, want %v", addr, got, want)
		}
	}
	if pins.Contains(netip.Addr{}) {
		t.Error("no address at all counts as approved")
	}
	if Pins(nil).Contains(ipA) {
		t.Error("with nothing approved, an address counts as approved")
	}

	if got := pins.Family(false).Strings(); !slices.Equal(got, []string{"203.0.113.7", "198.51.100.0/24"}) {
		t.Errorf("the IPv4 pins are %v", got)
	}
	if got := pins.Family(true).Strings(); !slices.Equal(got, []string{"2001:db8:1::/48", "2001:db8:2::7"}) {
		t.Errorf("the IPv6 pins are %v", got)
	}
	if got := Pins(prefixes("2001:db8:1::/48")).Family(false); len(got) != 0 {
		t.Errorf("an IPv6 pin is among the IPv4 pins: %v", got)
	}
	if got := Pins(nil).Family(true); len(got) != 0 {
		t.Errorf("nothing approved, yet the IPv6 pins are %v", got)
	}

	// As a person would write them: a single address without "/32".
	if got := pins.Strings(); !slices.Equal(got, []string{"203.0.113.7", "198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::7"}) {
		t.Errorf("Strings() = %v", got)
	}
	if got := Pins(nil).Strings(); len(got) != 0 {
		t.Errorf("nothing approved, yet Strings() = %v", got)
	}

	// In a row: every pin when there are one or two, else the first two
	// and how many more.
	if got := pinA.String(); got != "203.0.113.7" {
		t.Errorf("one pin reads %q", got)
	}
	if got := pins[:2].String(); !strings.Contains(got, "203.0.113.7") || !strings.Contains(got, "198.51.100.0/24") {
		t.Errorf("two pins read %q, want both named", got)
	}
	got := pins.String()
	if !strings.Contains(got, "203.0.113.7") || !strings.Contains(got, "198.51.100.0/24") || !strings.Contains(got, "2 more") ||
		strings.Contains(got, "2001:db8") {
		t.Errorf("four pins read %q, want the first two and a count of the rest", got)
	}
	if got := Pins(nil).String(); got != "" {
		t.Errorf("nothing approved reads %q", got)
	}
}

// What the "Default route" row reports, case by case: a pass when the
// default route leads into a tunnel, a pass marked "none expected" when
// there is no tunnel and none is expected, a warning when the route cannot
// be classified, when a tunnel is there that should not be, or when the
// tunnel is off, and a failure when a tunnel must be up and is not.
func TestTunnelRoute(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name   string
		v4, v6 Hop
		expect string
		want   Status
		names  string // the row names this interface
	}{
		// The default route leads into a tunnel.
		{"a tunnel in use, no IPv6 route", hopTunnel, hopNone, ExpectInUse, Pass, "utun4"},
		{"a tunnel that must be up, and is", hopTunnel, hopNone, ExpectRequired, Pass, "utun4"},
		{"IPv6 into the same tunnel", hopTunnel, hopTunnel, ExpectInUse, Pass, "utun4"},
		{"IPv6 into a second tunnel", hopTunnel, Hop{State: RouteTunnel, Interface: "utun6"}, ExpectInUse, Pass, "utun6"},
		// IPv6 with a route that is no tunnel is the classic way around one.
		{"IPv6 leaves over Wi-Fi", hopTunnel, hopWiFi, ExpectInUse, Warn, "en0"},
		{"IPv6 leaves over Wi-Fi, tunnel required", hopTunnel, hopWiFi, ExpectRequired, Warn, "en0"},
		{"IPv6 leaves by an interface that cannot be classified", hopTunnel, hopUnknown, ExpectInUse, Warn, "ppp0"},
		{"IPv6 is split", hopTunnel, hopSplit, ExpectInUse, Warn, ""},
		// No tunnel, and none expected.
		{"no tunnel and none expected", hopWiFi, hopNone, ExpectNone, Pass, "en0"},
		{"no tunnel and none expected, IPv6 too", hopWiFi, hopWiFi, ExpectNone, Pass, "en0"},
		// The route cannot be classified: never a pass, whatever is expected.
		{"an interface that cannot be classified", hopUnknown, hopNone, ExpectUnknown, Warn, "ppp0"},
		{"cannot be classified, though none is expected", hopUnknown, hopNone, ExpectNone, Warn, "ppp0"},
		{"cannot be classified, though a tunnel must be up", hopUnknown, hopNone, ExpectRequired, Warn, "ppp0"},
		{"split over two interfaces", hopSplit, hopNone, ExpectUnknown, Warn, "en0"},
		{"split, one half has no route", Hop{State: RouteSplit, Interface: "utun4"}, hopNone, ExpectUnknown, Warn, "utun4"},
		{"the lookup named no interface of this computer", Hop{State: RouteUnknown}, hopNone, ExpectUnknown, Warn, ""},
		// A tunnel carries the traffic, and none should.
		{"a tunnel, though none is expected", hopTunnel, hopNone, ExpectNone, Warn, "utun4"},
		// The tunnel is off.
		{"no tunnel, and an exit is approved", hopWiFi, hopNone, ExpectOff, Warn, "en0"},
		{"no tunnel, and one must be up", hopWiFi, hopNone, ExpectRequired, Fail, "en0"},
		// No route: nothing to judge, and nothing proven.
		{"no route to the internet", hopNone, hopNone, ExpectInUse, Warn, ""},
		{"no route to the internet, none expected", hopNone, hopNone, ExpectNone, Warn, ""},
	}
	for _, tt := range tests {
		out := TunnelRoute{Route: Route{V4: tt.v4, V6: tt.v6}, Expect: tt.expect}.Run(ctx)
		if out.Status != tt.want {
			t.Errorf("%s: %s %q, want %s", tt.name, out.Status, out.Value, tt.want)
		}
		if !strings.Contains(out.Value, tt.names) {
			t.Errorf("%s: the row reads %q, want it to name %s", tt.name, out.Value, tt.names)
		}
		if out.Value == "" || out.Expected == "" {
			t.Errorf("%s: the row must say what was seen (%q) and what was expected (%q)", tt.name, out.Value, out.Expected)
		}
	}

	// The pass with no tunnel is marked, so it is not read as "tunneled".
	none := TunnelRoute{Route: Route{V4: hopWiFi, V6: hopNone}, Expect: ExpectNone}.Run(ctx)
	if marked := none.Value + " " + none.Expected; !strings.Contains(marked, "none expected") && !strings.Contains(marked, "no tunnel expected") {
		t.Errorf("no tunnel and none expected: the row reads %q (expected %q), want it marked as none expected", none.Value, none.Expected)
	}
	// A tunnel that is up but not used is named in the row.
	idle := TunnelRoute{Route: Route{V4: hopWiFi, V6: hopNone, Idle: []string{"utun4"}}, Expect: ExpectOff}.Run(ctx)
	if !strings.Contains(idle.Value+" "+idle.Detail, "utun4") {
		t.Errorf("an idle tunnel is not named: %q, %q", idle.Value, idle.Detail)
	}
	// The row reads the routing table and sends nothing, so it is a row of
	// computer mode only and does not wait for the internet.
	if info := (TunnelRoute{}).Info(); info.ID != "tunnel-route" || info.Scope != ScopeComputer || info.Needs == NeedsInternet {
		t.Errorf("Info() = %+v", info)
	}
}

// Over every combination: the row passes only when the IPv4 default route
// leads into a tunnel that is expected (and IPv6 does too, or has no
// route), or when there is plainly no tunnel and none is expected. It
// always reports something, and a row that does not pass says what was
// seen and what was expected.
func TestTunnelRoutePassNeedsATunnelOrNoneExpected(t *testing.T) {
	hops := []Hop{hopTunnel, {State: RouteTunnel, Interface: "utun6"}, hopWiFi, hopUnknown, {State: RouteUnknown}, hopSplit, hopNone}
	for _, v4 := range hops {
		for _, v6 := range hops {
			for _, expect := range everyExpect {
				out := TunnelRoute{Route: Route{V4: v4, V6: v6}, Expect: expect}.Run(context.Background())
				tunneled := v4.State == RouteTunnel && expect != ExpectNone && (v6.State == RouteNone || v6.State == RouteTunnel)
				noneExpected := v4.State == RouteDirect && expect == ExpectNone
				switch {
				case out.Status != Pass && out.Status != Warn && out.Status != Fail:
					t.Errorf("IPv4 %+v, IPv6 %+v, expecting %s: status %q", v4, v6, expect, out.Status)
				case out.Status == Pass && !tunneled && !noneExpected:
					t.Errorf("IPv4 %+v, IPv6 %+v, expecting %s: passed with %q", v4, v6, expect, out.Value)
				case out.Status == Fail && (v4.State != RouteDirect || expect != ExpectRequired):
					t.Errorf("IPv4 %+v, IPv6 %+v, expecting %s: failed with %q; only a missing tunnel that must be up is a failure", v4, v6, expect, out.Value)
				case out.Value == "" || out.Expected == "":
					t.Errorf("IPv4 %+v, IPv6 %+v, expecting %s: seen %q, expected %q", v4, v6, expect, out.Value, out.Expected)
				}
			}
		}
	}
}

// What the "Public IP" row reports, from what the services said, the
// approved exits, the route and what is expected. An address that matches
// is not enough for a pass: at the exit's own network (at home, with the
// VPN off) traffic comes out at the approved address without any tunnel.
func TestJudgeExit(t *testing.T) {
	tests := []struct {
		name   string
		cons   consensus
		pins   Pins
		hop    Hop
		expect string
		want   Status
	}{
		// A tunnel is in use and an exit is approved.
		{"tunnel, out at the approved address", agreedA, pinA, hopTunnel, ExpectInUse, Pass},
		{"tunnel that must be up, out at the approved address", agreedA, pinA, hopTunnel, ExpectRequired, Pass},
		{"tunnel, out inside an approved range", agreedA, pinRange, hopTunnel, ExpectInUse, Pass},
		{"tunnel, out somewhere else", agreedB, pinA, hopTunnel, ExpectInUse, Fail},
		{"tunnel that must be up, out somewhere else", agreedB, pinRange, hopTunnel, ExpectRequired, Fail},
		// A tunnel is in use and nothing is approved: not a failure, or the
		// run could never say "no exit address approved yet".
		{"tunnel, nothing approved yet", agreedA, nil, hopTunnel, ExpectInUse, Warn},
		{"tunnel that must be up, nothing approved yet", agreedA, nil, hopTunnel, ExpectRequired, Warn},
		// Too few answers is "undetermined": never a pass, never a failure.
		{"tunnel, the services did not agree", noAgree, pinA, hopTunnel, ExpectInUse, Warn},
		{"tunnel that must be up, the services did not agree", noAgree, pinA, hopTunnel, ExpectRequired, Warn},
		{"no tunnel, none expected, the services did not agree", noAgree, nil, hopWiFi, ExpectNone, Warn},
		// The tunnel is off. A warning, not a failure: turning a VPN off is
		// allowed, and the headline for it is amber.
		{"at home with the VPN off: the approved address, no tunnel", agreedA, pinA, hopWiFi, ExpectOff, Warn},
		{"VPN off at a cafe: this network's own address", agreedB, pinA, hopWiFi, ExpectOff, Warn},
		// No tunnel and none expected: the address is reported, not judged.
		{"no tunnel and none expected", agreedB, nil, hopWiFi, ExpectNone, Pass},
		{"no tunnel and none expected, exits approved all the same", agreedB, pinA, hopWiFi, ExpectNone, Pass},
		// A tunnel carries the traffic and none should: a warning.
		{"none expected, but a tunnel carries it", agreedA, pinA, hopTunnel, ExpectNone, Warn},
		{"none expected, a tunnel, nothing approved", agreedA, nil, hopTunnel, ExpectNone, Warn},
		// The route cannot be classified: never a pass.
		{"route cannot be classified, out at the approved address", agreedA, pinA, hopUnknown, ExpectUnknown, Warn},
		{"route cannot be classified, nothing approved", agreedA, nil, hopUnknown, ExpectUnknown, Warn},
		{"route is split, out at the approved address", agreedA, pinA, hopSplit, ExpectUnknown, Warn},
	}
	for _, tt := range tests {
		out := judgeExit(tt.cons, tt.pins, tt.hop, tt.expect)
		if out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
		if out.Expected == "" || out.Detail == "" {
			t.Errorf("%s: the row must say what was expected (%q) and why (%q)", tt.name, out.Expected, out.Detail)
		}
		// The headline's sentence reads the address from the start of the
		// row, so it is always there when the services agreed.
		if tt.cons.ok && out.Value != tt.cons.addr.String() && !strings.HasPrefix(out.Value, tt.cons.addr.String()+",") {
			t.Errorf("%s: the row reads %q, want it to start with the address seen", tt.name, out.Value)
		}
		if !tt.cons.ok && out.Value != egressUndetermined {
			t.Errorf("%s: the row reads %q, want %q", tt.name, out.Value, egressUndetermined)
		}
	}

	// With a tunnel in use and nothing approved, the row offers the
	// address it just saw for exit_ips.
	out := judgeExit(agreedA, nil, hopTunnel, ExpectInUse)
	if out.Fix == nil || out.Fix.Key != "exit_ips" || out.Fix.Value != ipA.String() {
		t.Errorf("tunnel, nothing approved: fix %+v, want exit_ips = %s", out.Fix, ipA)
	}
}

// Over every combination, the rules the headline leans on:
//
//   - a pass needs two services to agree, and then either a tunnel that is
//     expected with the address approved, or no tunnel and none expected;
//   - a failure needs an agreed address that is not approved while
//     something is, and either a tunnel or the demand that one be up. So
//     "undetermined", "nothing approved yet" and "the VPN is off" can never
//     turn a headline red on their own.
func TestJudgeExitPassNeedsATunnelAndAnApprovedAddress(t *testing.T) {
	hops := []Hop{hopTunnel, hopWiFi, hopUnknown, {State: RouteUnknown}, hopSplit, hopNone}
	for _, cons := range []consensus{agreedA, agreedB, noAgree} {
		for _, pins := range []Pins{nil, pinA, pinRange} {
			for _, hop := range hops {
				for _, expect := range everyExpect {
					out := judgeExit(cons, pins, hop, expect)
					tunneled := hop.State == RouteTunnel
					approved := cons.ok && pins.Contains(cons.addr)
					where := "services agreed " + cons.addr.String() + ", approved " + pins.String() + ", route " + hop.State + ", expecting " + expect
					switch {
					case out.Status != Pass && out.Status != Warn && out.Status != Fail:
						t.Errorf("%s: status %q", where, out.Status)
					case out.Status == Pass && !cons.ok:
						t.Errorf("%s: passed without two services agreeing", where)
					case out.Status == Pass && expect == ExpectNone && tunneled:
						t.Errorf("%s: passed though a tunnel carries traffic and none is expected", where)
					case out.Status == Pass && expect != ExpectNone && !(tunneled && approved):
						t.Errorf("%s: passed with %q", where, out.Value)
					case out.Status == Fail && (!cons.ok || approved || len(pins) == 0):
						t.Errorf("%s: failed with %q", where, out.Value)
					case out.Status == Fail && !tunneled && expect != ExpectRequired:
						t.Errorf("%s: failed with %q, though no tunnel is required", where, out.Value)
					}
				}
			}
		}
	}
}

// What the "IPv6" row reports when an IPv6 route exists. IPv6 is the
// classic way around a tunnel that only carries IPv4, so with a tunnel in
// use and an exit approved, IPv6 that comes out anywhere else is a
// failure: at an address outside the approved ones, or around the tunnel.
func TestJudgeExitV6(t *testing.T) {
	var (
		intoTunnel = Route{V4: hopTunnel, V6: hopTunnel} // IPv6 goes into the tunnel too
		around     = Route{V4: hopTunnel, V6: hopWiFi}   // IPv4 tunneled, IPv6 straight out
		off        = Route{V4: hopWiFi, V6: hopWiFi}     // no tunnel at all
	)
	tests := []struct {
		name     string
		cons     consensus
		answered bool
		pins     Pins
		route    Route
		expect   string
		want     Status
	}{
		// IPv6 is approved too.
		{"into the tunnel, out at an approved address", agreed6, true, pinBoth, intoTunnel, ExpectInUse, Pass},
		{"tunnel must be up: into it, out at an approved address", agreed6, true, pinBoth, intoTunnel, ExpectRequired, Pass},
		// A tunnel in use, an exit approved, IPv6 out somewhere else.
		{"into the tunnel, out at an address that is not approved", agreed6Other, true, pinBoth, intoTunnel, ExpectInUse, Fail},
		{"into the tunnel, but only an IPv4 exit is approved", agreed6, true, pinA, intoTunnel, ExpectInUse, Fail},
		{"around the tunnel, only an IPv4 exit approved", agreed6, true, pinA, around, ExpectInUse, Fail},
		{"around the tunnel, out at an address that is not approved", agreed6Other, true, pinBoth, around, ExpectRequired, Fail},
		// Nothing approved, IPv6 into the tunnel: not a failure, or the run
		// could never say "no exit address approved yet".
		{"into the tunnel, nothing approved yet", agreed6, true, nil, intoTunnel, ExpectInUse, Warn},
		// The tunnel is off: IPv6 leaving by the network is what to expect.
		{"VPN off on a network with IPv6", agreed6Other, true, pinBoth, off, ExpectOff, Warn},
		{"VPN off at home: the approved network, no tunnel", agreed6, true, pinBoth, off, ExpectOff, Warn},
		// No tunnel and none expected: reported, not judged.
		{"no tunnel and none expected", agreed6, true, nil, off, ExpectNone, Pass},
		{"no tunnel and none expected, exits approved all the same", agreed6Other, true, pinBoth, off, ExpectNone, Pass},
		// A tunnel carries traffic and none should.
		{"none expected, but a tunnel carries IPv4 and IPv6", agreed6, true, nil, intoTunnel, ExpectNone, Warn},
		{"none expected, but a tunnel carries IPv4", agreed6, true, nil, around, ExpectNone, Warn},
		// No agreed address.
		{"into the tunnel and nothing answers: the far end carries no IPv6", noAgree, false, pinBoth, intoTunnel, ExpectInUse, Pass},
		{"into the tunnel, some answers but no agreement", noAgree, true, pinBoth, intoTunnel, ExpectInUse, Warn},
		{"a route around the tunnel and nothing answers", noAgree, false, pinBoth, around, ExpectInUse, Warn},
		{"a route around the tunnel, some answers but no agreement", noAgree, true, pinA, around, ExpectRequired, Warn},
		{"VPN off and nothing answers", noAgree, false, pinBoth, off, ExpectOff, Warn},
		{"no tunnel, none expected, nothing answers", noAgree, false, nil, off, ExpectNone, Warn},
	}
	for _, tt := range tests {
		out := judgeExitV6(tt.cons, tt.answered, tt.pins, tt.route, tt.expect)
		if out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
		if out.Value == "" || out.Expected == "" || out.Detail == "" {
			t.Errorf("%s: the row must say what was seen (%q), what was expected (%q) and why (%q)", tt.name, out.Value, out.Expected, out.Detail)
		}
		if tt.cons.ok && out.Value != tt.cons.addr.String() && !strings.HasPrefix(out.Value, tt.cons.addr.String()+",") {
			t.Errorf("%s: the row reads %q, want it to start with the address seen", tt.name, out.Value)
		}
	}

	// With a tunnel in use and nothing approved, the row offers the
	// address that came out of the tunnel for exit_ips.
	out := judgeExitV6(agreed6, true, nil, intoTunnel, ExpectInUse)
	if out.Fix == nil || out.Fix.Key != "exit_ips" || out.Fix.Value != ip6A.String() {
		t.Errorf("into the tunnel, nothing approved: fix %+v, want exit_ips = %s", out.Fix, ip6A)
	}
}

// Over every combination, the same rules as for IPv4:
//
//   - a pass needs an agreed address that is approved and came out of an
//     expected tunnel, or no tunnel anywhere and none expected, or IPv6
//     routed into an expected tunnel with no service answering at all;
//   - a failure needs an agreed address that is not approved. When no
//     tunnel carries IPv4 and none must be up, and when none is expected,
//     IPv6 leaving by the network is never a failure.
func TestJudgeExitV6PassNeedsATunnelAndAnApprovedAddress(t *testing.T) {
	hops := []Hop{hopTunnel, hopWiFi, hopUnknown, hopSplit}
	answers := []struct {
		cons     consensus
		answered bool
	}{{agreed6, true}, {agreed6Other, true}, {noAgree, true}, {noAgree, false}}
	for _, a := range answers {
		for _, pins := range []Pins{nil, pinA, pinBoth} {
			for _, v4 := range hops {
				for _, v6 := range hops {
					for _, expect := range everyExpect {
						out := judgeExitV6(a.cons, a.answered, pins, Route{V4: v4, V6: v6}, expect)
						tunneled := v6.State == RouteTunnel
						approved := a.cons.ok && pins.Family(true).Contains(a.cons.addr)
						where := "services agreed " + a.cons.addr.String() + ", approved " + pins.String() + ", IPv4 route " + v4.State +
							", IPv6 route " + v6.State + ", expecting " + expect
						passOK := false
						switch {
						case expect == ExpectNone:
							passOK = a.cons.ok && !tunneled && v4.State != RouteTunnel
						case a.cons.ok:
							passOK = tunneled && approved
						default:
							passOK = tunneled && !a.answered
						}
						switch {
						case out.Status != Pass && out.Status != Warn && out.Status != Fail:
							t.Errorf("%s: status %q", where, out.Status)
						case out.Status == Pass && !passOK:
							t.Errorf("%s: passed with %q", where, out.Value)
						case out.Status == Fail && (!a.cons.ok || approved || expect == ExpectNone):
							t.Errorf("%s: failed with %q", where, out.Value)
						case out.Status == Fail && v4.State != RouteTunnel && expect != ExpectRequired:
							t.Errorf("%s: failed with %q, though no tunnel carries IPv4 and none must be up", where, out.Value)
						}
					}
				}
			}
		}
	}
}

// A row offers an address for exit_ips only when that address came out of
// a tunnel. An address seen while traffic leaves by the network itself is
// that network's own: approving it would make every later "Protected"
// false.
func TestNoOfferToApproveAnAddressThatDidNotComeOutOfATunnel(t *testing.T) {
	for _, hop := range []Hop{hopWiFi, hopUnknown, hopSplit} {
		for _, pins := range []Pins{nil, pinA} {
			for _, expect := range everyExpect {
				if out := judgeExit(agreedB, pins, hop, expect); out.Fix != nil {
					t.Errorf("IPv4 route %s, approved %q, expecting %s: offers %+v", hop.State, pins.String(), expect, *out.Fix)
				}
			}
		}
	}
	var (
		around = Route{V4: hopTunnel, V6: hopWiFi} // IPv4 tunneled, IPv6 straight out
		off    = Route{V4: hopWiFi, V6: hopWiFi}   // no tunnel at all
	)
	v6 := []struct {
		name   string
		pins   Pins
		route  Route
		expect string
	}{
		{"IPv6 goes around the tunnel, nothing approved yet", nil, around, ExpectInUse},
		{"IPv6 goes around a tunnel that must be up, nothing approved yet", nil, around, ExpectRequired},
		{"IPv6 leaves by an interface that cannot be classified, nothing approved yet", nil, Route{V4: hopTunnel, V6: hopUnknown}, ExpectInUse},
		{"IPv6 goes around the tunnel, an IPv4 exit approved", pinA, around, ExpectInUse},
		{"the VPN is off, an exit approved", pinA, off, ExpectOff},
		{"the VPN is off, nothing approved", nil, off, ExpectNone},
	}
	for _, c := range v6 {
		if out := judgeExitV6(agreed6, true, c.pins, c.route, c.expect); out.Fix != nil {
			t.Errorf("%s: the IPv6 row offers %s = %s (%s)", c.name, out.Fix.Key, out.Fix.Value, out.Fix.Why)
		}
	}
}

// threeSay is three services that all answer with the same address.
func threeSay(t *testing.T, addr string) []config.Observer {
	return []config.Observer{serve(t, "a", reply(addr)), serve(t, "b", reply(addr+"\n")), serve(t, "c", reply(addr))}
}

// The "Public IP" row end to end, over real HTTP: the answers are judged
// against the IPv4 pins only, and every service's answer is in the detail.
func TestExitV4Run(t *testing.T) {
	tunnel, wifi := Route{V4: hopTunnel, V6: hopNone}, Route{V4: hopWiFi, V6: hopNone}
	tests := []struct {
		name      string
		observers []config.Observer
		pins      Pins
		route     Route
		expect    string
		want      Status
	}{
		{"the services name the approved exit", threeSay(t, "203.0.113.7"), pinBoth, tunnel, ExpectInUse, Pass},
		{"the services name another address", threeSay(t, "198.51.100.9"), pinBoth, tunnel, ExpectInUse, Fail},
		{"the services disagree", []config.Observer{serve(t, "a", reply("203.0.113.7")), serve(t, "b", reply("198.51.100.9"))},
			pinBoth, tunnel, ExpectInUse, Warn},
		{"only one service answers", []config.Observer{serve(t, "a", reply("203.0.113.7")), serve(t, "b", reply("nonsense"))},
			pinBoth, tunnel, ExpectInUse, Warn},
		{"an IPv6 pin approves no IPv4 exit", threeSay(t, "203.0.113.7"), Pins(prefixes("2001:db8::/48")), tunnel, ExpectInUse, Warn},
		{"at home with the VPN off", threeSay(t, "203.0.113.7"), pinBoth, wifi, ExpectOff, Warn},
	}
	for _, tt := range tests {
		round := &ObserverRound{Client: NewHTTPClient("tcp4", time.Second), Observers: tt.observers}
		c := ExitV4{Round: round, Pins: tt.pins, Route: tt.route, Expect: tt.expect}
		out := c.Run(context.Background())
		if out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
		for _, o := range tt.observers {
			if !strings.Contains(out.Detail, hostOf(o.URL)) {
				t.Errorf("%s: the detail does not show what %s answered: %q", tt.name, hostOf(o.URL), out.Detail)
			}
		}
	}
	if info := (ExitV4{}).Info(); info.ID != "egress-ipv4" || info.Scope != ScopeComputer || info.Needs != NeedsInternet {
		t.Errorf("Info() = %+v", info)
	}
}

// The "Public IP for UDP" row end to end, against STUN servers on this
// machine: UDP must come out at an approved address too.
func TestExitUDPRun(t *testing.T) {
	other := netip.MustParseAddr("198.51.100.9")
	tunnel, wifi := Route{V4: hopTunnel, V6: hopNone}, Route{V4: hopWiFi, V6: hopNone}
	tests := []struct {
		name   string
		a, b   netip.Addr
		route  Route
		expect string
		want   Status
	}{
		{"UDP comes out at the approved exit", ipA, ipA, tunnel, ExpectInUse, Pass},
		{"UDP comes out somewhere else", other, other, tunnel, ExpectInUse, Fail},
		{"the servers disagree", ipA, other, tunnel, ExpectInUse, Warn},
		{"at home with the VPN off", ipA, ipA, wifi, ExpectOff, Warn},
		{"no tunnel and none expected", other, other, wifi, ExpectNone, Pass},
	}
	for _, tt := range tests {
		c := ExitUDP{
			Servers: []STUNServer{{"one", fakeSTUN(t, tt.a)}, {"two", fakeSTUN(t, tt.b)}},
			Timeout: time.Second, Pins: pinBoth, Route: tt.route, Expect: tt.expect,
		}
		out := c.Run(context.Background())
		if out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
		if out.Status == Pass && !strings.HasPrefix(out.Value, tt.a.String()) {
			t.Errorf("%s: the row reads %q, want the address seen", tt.name, out.Value)
		}
	}
	if info := (ExitUDP{}).Info(); info.ID != "egress-udp" || info.Scope != ScopeComputer || info.Needs != NeedsInternet {
		t.Errorf("Info() = %+v", info)
	}
}

// IPv6 is decided from the routing table first. With no IPv6 route nothing
// can leave over IPv6, so the row passes without asking any service: a
// dead or filtered service can then neither fake the pass nor spoil it.
func TestExitV6NoRouteAsksNobody(t *testing.T) {
	for _, expect := range everyExpect {
		c := ExitV6{
			Client:    &http.Client{Transport: failingTransport{t}},
			Observers: []config.Observer{{URL: "https://example.invalid", Operator: "x", Format: "text"}},
			Pins:      pinBoth,
			Route:     Route{V4: hopTunnel, V6: hopNone},
			Expect:    expect,
		}
		if out := c.Run(context.Background()); out.Status != Pass || !strings.Contains(out.Value, "no IPv6 route") {
			t.Errorf("expecting %s: %s %q, want a pass for no IPv6 route", expect, out.Status, out.Value)
		}
	}
	if info := (ExitV6{}).Info(); info.ID != "egress-ipv6" || info.Scope != ScopeComputer || info.Needs != NeedsInternet {
		t.Errorf("Info() = %+v", info)
	}
}

// With an IPv6 route, the row asks the services, over real HTTP here.
func TestExitV6Run(t *testing.T) {
	var (
		intoTunnel = Route{V4: hopTunnel, V6: hopTunnel}
		around     = Route{V4: hopTunnel, V6: hopWiFi}
		silent     = func() []config.Observer { return []config.Observer{serve(t, "a", hang()), serve(t, "b", hang())} }
	)
	tests := []struct {
		name      string
		observers []config.Observer
		route     Route
		want      Status
	}{
		{"into the tunnel, out at an approved address", threeSay(t, "2001:db8::7"), intoTunnel, Pass},
		{"into the tunnel, out at another address", threeSay(t, "2001:db8:ffff::9"), intoTunnel, Fail},
		{"around the tunnel", threeSay(t, "2001:db8:ffff::9"), around, Fail},
		{"into the tunnel and nothing answers: dropped at the far end", silent(), intoTunnel, Pass},
		// The blind spot this guards: services out of reach while IPv6
		// still has a way out beside the tunnel.
		{"a route around the tunnel and nothing answers", silent(), around, Warn},
	}
	for _, tt := range tests {
		c := ExitV6{Client: NewHTTPClient("tcp4", 200*time.Millisecond), Observers: tt.observers, Pins: pinBoth, Route: tt.route, Expect: ExpectInUse}
		if out := c.Run(context.Background()); out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
	}
}

// The "DNS resolver" row on a computer: a resolver a person approved
// passes. Any other is a warning with the range that would approve it, and
// never a failure: unlike the router, a computer cannot ask the local
// network's resolver who it is, so it has no proof that an unknown
// resolver is the wrong one. Without an answer there is nothing to pass.
func TestApprovedResolver(t *testing.T) {
	answers := func(addrs ...string) fakeResolver {
		return fakeResolver{hosts: map[string][]string{whoamiName: addrs}}
	}
	approved := prefixes("198.51.100.0/24", "2001:db8:53::/48")
	tests := []struct {
		name     string
		r        fakeResolver
		approved []netip.Prefix
		want     Status
		offers   string // the range offered for dns.resolver_cidrs
	}{
		{"an approved resolver answers", answers("198.51.100.20"), approved, Pass, ""},
		{"an approved IPv6 resolver answers", answers("2001:db8:53::1"), approved, Pass, ""},
		{"another resolver answers", answers("203.0.113.9"), approved, Warn, "203.0.113.0/24"},
		{"another IPv6 resolver answers", answers("2001:db8:54::1"), approved, Warn, "2001:db8:54::/48"},
		{"the local network's own resolver answers", answers("10.20.0.1"), approved, Warn, "10.20.0.0/24"},
		{"nothing approved yet", answers("203.0.113.9"), nil, Warn, "203.0.113.0/24"},
		// A resolver that uses IPv4 and IPv6 answers with an address of
		// each. Every one is judged, whichever the system lists first.
		{"both addresses of an approved resolver", answers("2001:db8:53::1", "198.51.100.20"), approved, Pass, ""},
		{"an approved address and another", answers("198.51.100.20", "2001:db8:54::1"), approved, Warn, "2001:db8:54::/48"},
		{"another address listed first", answers("2001:db8:54::1", "198.51.100.20"), approved, Warn, "2001:db8:54::/48"},
		{"the same address twice", answers("198.51.100.20", "198.51.100.20"), approved, Pass, ""},
		{"the lookup fails", fakeResolver{errs: map[string]error{whoamiName: servfail}}, approved, Warn, ""},
		{"the name does not resolve", fakeResolver{}, approved, Warn, ""},
		{"an empty answer", answers(), approved, Warn, ""},
		{"the answer is not an address", answers("nonsense"), approved, Warn, ""},
	}
	for _, tt := range tests {
		out := ApprovedResolver{Resolver: tt.r, Approved: tt.approved}.Run(context.Background())
		if out.Status != tt.want {
			t.Errorf("%s: %s %q (%s), want %s", tt.name, out.Status, out.Value, out.Detail, tt.want)
		}
		if out.Value == "" || out.Expected == "" {
			t.Errorf("%s: the row must say what was seen (%q) and what was expected (%q)", tt.name, out.Value, out.Expected)
		}
		switch {
		case tt.offers == "" && out.Fix != nil:
			t.Errorf("%s: offers %+v, want no offer", tt.name, *out.Fix)
		case tt.offers != "" && (out.Fix == nil || out.Fix.Key != "dns.resolver_cidrs" || out.Fix.Value != tt.offers):
			t.Errorf("%s: offers %+v, want dns.resolver_cidrs = %s", tt.name, out.Fix, tt.offers)
		}
	}
	if info := (ApprovedResolver{}).Info(); info.ID != "dns-resolver" || info.Scope != ScopeComputer || info.Needs != NeedsInternet {
		t.Errorf("Info() = %+v", info)
	}
}

// A resolver answers from several addresses near each other, so approving
// the one address seen would go stale at once. The range approved for it
// is its /24 for IPv4 and its /48 for IPv6, and approving that range makes
// the resolver, and its neighbors, pass.
func TestResolverRange(t *testing.T) {
	cases := []struct{ seen, want, neighbor string }{
		{"198.51.100.20", "198.51.100.0/24", "198.51.100.200"},
		{"203.0.113.255", "203.0.113.0/24", "203.0.113.1"},
		{"2001:db8:53:1::9", "2001:db8:53::/48", "2001:db8:53:ffff::1"},
	}
	for _, c := range cases {
		seen := netip.MustParseAddr(c.seen)
		got := ResolverRange(seen)
		if got.String() != c.want || !got.Contains(seen) {
			t.Errorf("ResolverRange(%s) = %v, want %s", c.seen, got, c.want)
		}
		for _, answer := range []string{c.seen, c.neighbor} {
			r := fakeResolver{hosts: map[string][]string{whoamiName: {answer}}}
			if out := (ApprovedResolver{Resolver: r, Approved: []netip.Prefix{got}}).Run(context.Background()); out.Status != Pass {
				t.Errorf("with %v approved, an answer from %s is %s %q", got, answer, out.Status, out.Value)
			}
		}
	}
}

// Where a check may run. A computer judged on its own is a place of its
// own: the checks shared by the router and the laptops behind it
// (ScopeBoth) say things about the travel setup, so they do not run there.
// Nothing changes for the router or its LAN.
func TestScopeAllowsOnAComputer(t *testing.T) {
	cases := []struct {
		check, here Scope
		want        bool
	}{
		{ScopeComputer, ScopeComputer, true},
		{ScopeBoth, ScopeComputer, false},
		{ScopeRouter, ScopeComputer, false},
		{ScopeClient, ScopeComputer, false},
		{ScopeComputer, ScopeRouter, false},
		{ScopeComputer, ScopeClient, false},
		// The router and a laptop on its LAN, as before.
		{ScopeBoth, ScopeRouter, true},
		{ScopeBoth, ScopeClient, true},
		{ScopeRouter, ScopeRouter, true},
		{ScopeClient, ScopeClient, true},
		{ScopeRouter, ScopeClient, false},
		{ScopeClient, ScopeRouter, false},
	}
	for _, c := range cases {
		if got := c.check.Allows(c.here); got != c.want {
			t.Errorf("a %s check running as %s: allowed %v, want %v", c.check, c.here, got, c.want)
		}
	}
}

// Here is the one way a shared check gets to run on a computer: unwrapped
// it is skipped without running, wrapped it runs and its row carries the
// computer scope. A wrapped check is a computer's, so it does not run on
// the router or on a laptop behind it. Here changes nothing else about the
// check: its ID, its section, whether it waits for the internet and
// whether it is a health check stay as declared.
func TestHereLetsASharedCheckRunOnAComputer(t *testing.T) {
	var ranBare, ranWrapped, ranRouterOnly bool
	list := []Check{
		fakeCheck{id: "shared", scope: ScopeBoth, out: Outcome{Status: Pass}, ran: &ranBare},
		Here(fakeCheck{id: "shared-here", scope: ScopeBoth, out: Outcome{Status: Pass, Value: "v"}, ran: &ranWrapped}),
		fakeCheck{id: "router-only", scope: ScopeRouter, out: Outcome{Status: Pass}, ran: &ranRouterOnly},
	}
	res := RunAll(context.Background(), ScopeComputer, list, nil)
	if res[0].Status != Skip || ranBare {
		t.Errorf("a shared check that is not wrapped ran on a computer: %+v", res[0])
	}
	if res[1].Status != Pass || res[1].Value != "v" || !ranWrapped || res[1].Scope != ScopeComputer || res[1].ID != "shared-here" {
		t.Errorf("a wrapped check: %+v (ran: %v)", res[1], ranWrapped)
	}
	if res[2].Status != Skip || ranRouterOnly {
		t.Errorf("a router check ran on a computer: %+v", res[2])
	}

	for _, here := range []Scope{ScopeRouter, ScopeClient} {
		ran := false
		res := RunAll(context.Background(), here, []Check{Here(fakeCheck{id: "computer", scope: ScopeBoth, out: Outcome{Status: Pass}, ran: &ran})}, nil)
		if res[0].Status != Skip || ran {
			t.Errorf("a computer's check ran as %s: %+v", here, res[0])
		}
	}

	want := Clock{}.Info()
	want.Scope = ScopeComputer
	if got := Here(Clock{}).Info(); got != want {
		t.Errorf("Here(Clock{}).Info() = %+v, want %+v", got, want)
	}
	if want.Impact != Health || want.Needs != NeedsInternet {
		t.Fatalf("the clock check no longer declares health and the internet, so this test shows nothing: %+v", want)
	}
}
