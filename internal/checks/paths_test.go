package checks

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/config"
)

// The route is read for a few sample addresses, so a tunnel that carries
// only some destinations could carry exactly those. These tests hold the
// second half of the proof: an answer counts as having come through the
// tunnel only when its own connection left from the tunnel's interface.

// on names the interface of each local address a test uses.
func on(held map[netip.Addr]string) *Paths {
	return &Paths{Interface: func(a netip.Addr) string { return held[a] }}
}

func answer(operator string, addr, local netip.Addr) Observation {
	return Observation{Operator: operator, Host: operator, Addr: addr, Local: local}
}

func TestPathsConfirm(t *testing.T) {
	held := map[netip.Addr]string{onTunnel: "utun4", onWiFi: "en0", onTunnel6: "utun4", onWiFi6: "en0"}
	failed := Observation{Operator: "c", Host: "c", Local: onWiFi} // no answer, so it proves nothing either way
	tests := []struct {
		name string
		hop  Hop
		obs  []Observation
		want Hop
	}{
		{"every answer left by the tunnel", hopTunnel, []Observation{answer("a", ipA, onTunnel), answer("b", ipA, onTunnel)}, hopTunnel},
		{"one answer left by Wi-Fi", hopTunnel, []Observation{answer("a", ipA, onTunnel), answer("b", ipA, onWiFi)},
			Hop{State: RouteSplit, Interface: "utun4", Also: "en0"}},
		{"every answer left by Wi-Fi", hopTunnel, []Observation{answer("a", ipA, onWiFi), answer("b", ipA, onWiFi)},
			Hop{State: RouteSplit, Interface: "utun4", Also: "en0"}},
		{"an answer from an address no interface holds", hopTunnel, []Observation{answer("a", ipA, netip.MustParseAddr("10.20.0.200"))},
			Hop{State: RouteSplit, Interface: "utun4", Also: elsewhere}},
		{"an answer that does not say where it left from", hopTunnel, []Observation{answer("a", ipA, netip.Addr{})},
			Hop{State: RouteSplit, Interface: "utun4", Also: elsewhere}},
		{"a request that failed is not an answer", hopTunnel, []Observation{answer("a", ipA, onTunnel), failed}, hopTunnel},
		{"nobody answered", hopTunnel, []Observation{failed}, hopTunnel},
		{"no tunnel to confirm", hopWiFi, []Observation{answer("a", ipA, onWiFi)}, hopWiFi},
		{"a route that cannot be classified stays so", hopUnknown, []Observation{answer("a", ipA, onWiFi)}, hopUnknown},
	}
	for _, tt := range tests {
		p := on(held)
		got := p.Confirm(tt.hop, tt.obs, false)
		if !sameHop(got, tt.want) {
			t.Errorf("%s: %+v, want %+v", tt.name, got, tt.want)
		}
		route, changed := p.Route(Route{V4: tt.hop, V6: hopNone})
		if changed != (got.State != tt.hop.State) || !sameHop(route.V4, tt.want) || route.V6.State != RouteNone {
			t.Errorf("%s: the run's route is %+v (changed %v), want IPv4 %+v", tt.name, route, changed, tt.want)
		}
	}

	// Each family is confirmed on its own.
	p := on(held)
	p.Confirm(hopTunnel, []Observation{answer("a", ipA, onTunnel)}, false)
	p.Confirm(hopTunnel, []Observation{answer("a", netip.MustParseAddr("2001:db8::7"), onWiFi6)}, true)
	route, changed := p.Route(Route{V4: hopTunnel, V6: hopTunnel})
	if !changed || route.V4.State != RouteTunnel || route.V6.State != RouteSplit || route.V6.Also != "en0" {
		t.Errorf("IPv6 alone left by Wi-Fi: %+v (changed %v)", route, changed)
	}

	// Without Paths a check judges by the routing table alone (the unit
	// tests of the rows); the run always sets one.
	var none *Paths
	if got := none.Confirm(hopTunnel, []Observation{answer("a", ipA, onWiFi)}, false); got.State != RouteTunnel {
		t.Errorf("a nil Paths changed the hop: %+v", got)
	}
}

// A split tunnel that carries the sample addresses and nothing else, at
// the exit's own network: the routing table says "tunnel", the services
// name the approved address, and still nothing may pass, because the
// requests themselves left by Wi-Fi. End to end over real HTTP and STUN,
// where every request leaves from this machine's loopback address.
func TestAnApprovedAddressReachedOutsideTheTunnelNeverPasses(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	tunnel := Route{V4: hopTunnel, V6: hopNone}
	for _, c := range []struct {
		name  string
		iface string // the interface the requests left by
		want  Status
	}{
		{"the requests left by the tunnel", "utun4", Pass},
		{"the requests left by Wi-Fi", "en0", Warn},
		{"the requests left by an interface that cannot be named", "", Warn},
	} {
		paths := on(map[netip.Addr]string{loopback: c.iface})
		round := &ObserverRound{Client: NewHTTPClient("tcp4", time.Second), Observers: threeSay(t, "203.0.113.7")}
		v4 := ExitV4{Round: round, Pins: pinA, Route: tunnel, Paths: paths, Expect: ExpectInUse}.Run(context.Background())
		if v4.Status != c.want || v4.Fix != nil {
			t.Errorf("%s: Public IP is %s %q (%s), offer %v; want %s and no offer", c.name, v4.Status, v4.Value, v4.Detail, v4.Fix, c.want)
		}
		udp := ExitUDP{
			Servers: []STUNServer{{"one", fakeSTUN(t, ipA)}, {"two", fakeSTUN(t, ipA)}},
			Timeout: time.Second, Pins: pinA, Route: tunnel, Paths: paths, Expect: ExpectInUse,
		}.Run(context.Background())
		if udp.Status != c.want {
			t.Errorf("%s: Public IP for UDP is %s %q (%s), want %s", c.name, udp.Status, udp.Value, udp.Detail, c.want)
		}
		route, changed := paths.Route(tunnel)
		if split := c.want != Pass; changed != split || (split && route.V4.State != RouteSplit) {
			t.Errorf("%s: the run's route is %+v (changed %v)", c.name, route.V4, changed)
		}
		if c.want == Pass {
			continue
		}
		// With the route corrected, the headline is "Not verified", and
		// with nothing approved no address is offered for approval.
		rows := but(greenRows(), asRow(TunnelRouteID, TunnelRoute{Route: route, Expect: ExpectInUse}.Run(context.Background())),
			asRow("egress-ipv4", v4), asRow("egress-udp", udp))
		if v := verdictOf(t, c.name, computerRun(route, ExpectInUse, true, rows)); v.Code != "route-unknown" || v.Status != Warn {
			t.Errorf("%s: the headline is %s %q (%s), want warn (route-unknown)", c.name, v.Status, v.Title, v.Code)
		}
		fresh := &ObserverRound{Client: NewHTTPClient("tcp4", time.Second), Observers: threeSay(t, "203.0.113.7")}
		if out := (ExitV4{Round: fresh, Route: tunnel, Paths: on(map[netip.Addr]string{loopback: c.iface}), Expect: ExpectInUse}).Run(context.Background()); out.Fix != nil {
			t.Errorf("%s, nothing approved: the row offers %s for approval", c.name, out.Fix.Value)
		}
	}
}

// Every answer says which local address its request left from, over HTTP
// and over STUN: without it nothing could be tied to the tunnel.
func TestAnswersSayWhereTheyLeftFrom(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	for _, o := range observe(context.Background(), NewHTTPClient("tcp4", time.Second), threeSay(t, "203.0.113.7"), false) {
		if o.Err != nil || o.Local != loopback {
			t.Errorf("HTTP answer from %s: left from %v (err %v), want %v", o.Host, o.Local, o.Err, loopback)
		}
	}
	for _, o := range stunRound(context.Background(), []STUNServer{{"one", fakeSTUN(t, ipA)}}, time.Second, nil) {
		if o.Err != nil || o.Local != loopback {
			t.Errorf("STUN answer: left from %v (err %v), want %v", o.Local, o.Err, loopback)
		}
	}
}

// Setup gets the answers themselves, so it can hold them to the same rule
// before it offers an address.
func TestSeeExitKeepsTheAnswers(t *testing.T) {
	seen := SeeExit(context.Background(), NewHTTPClient("tcp4", time.Second), threeSay(t, "203.0.113.7"), false)
	if !seen.Addr.IsValid() || len(seen.Answers) != 3 {
		t.Fatalf("seen %+v", seen)
	}
	p := on(map[netip.Addr]string{netip.MustParseAddr("127.0.0.1"): "en0"})
	if hop := p.Confirm(hopTunnel, seen.Answers, false); hop.State != RouteSplit {
		t.Errorf("answers that left by en0 confirm the tunnel: %+v", hop)
	}
}

// "Dropped by the tunnel" is a pass drawn from silence, so somebody must
// have been asked. With no IPv6 service in the settings there is no
// silence to read.
func TestExitV6WithNobodyToAskIsNotAPass(t *testing.T) {
	c := ExitV6{Client: NewHTTPClient("tcp6", time.Second), Observers: []config.Observer{}, Pins: pinBoth,
		Route: Route{V4: hopTunnel, V6: hopTunnel}, Expect: ExpectInUse}
	out := c.Run(context.Background())
	if out.Status != Warn || !strings.Contains(out.Detail, "observers_v6") {
		t.Errorf("IPv6 routed into the tunnel, nobody asked: %s %q (%s), want a warning that names the setting", out.Status, out.Value, out.Detail)
	}
}

// IPv6 that leaves around a tunnel that carries IPv4 is a failure whether
// or not anything is approved, and the headline is red before setup too:
// it is a way out, not a question of what was approved.
func TestIPv6AroundTheTunnelIsRedBeforeSetup(t *testing.T) {
	around := Route{V4: hopTunnel, V6: hopWiFi}
	for _, pins := range []Pins{nil, pinA} {
		out := judgeExitV6(agreed6, true, pins, around, ExpectInUse)
		if out.Status != Fail || out.Fix != nil || !strings.Contains(out.Value, "around the tunnel") {
			t.Errorf("approved %q: %s %q, offer %v; want a failure with no offer", pins.String(), out.Status, out.Value, out.Fix)
		}
		rows := but(greenRows(), asRow("egress-ipv6", out))
		if len(pins) == 0 {
			rows = but(rows, asRow("egress-ipv4", judgeExit(agreedA, nil, hopTunnel, ExpectInUse)))
		}
		v := verdictOf(t, "IPv6 around the tunnel", computerRun(around, ExpectInUse, len(pins) > 0, rows))
		if v.Code != "ipv6-unapproved" || v.Status != Fail || !strings.Contains(v.Sentence, "goes around the tunnel") {
			t.Errorf("approved %q: the headline is %s %q (%s): %q", pins.String(), v.Status, v.Title, v.Code, v.Sentence)
		}
	}
	// An interface that cannot be classified is not called "around": the
	// row fails on the address, and says what it cannot tell.
	out := judgeExitV6(agreed6, true, pinA, Route{V4: hopTunnel, V6: hopUnknown}, ExpectInUse)
	if out.Status != Fail || out.Fix != nil || strings.Contains(out.Value, "around") {
		t.Errorf("IPv6 through ppp0: %s %q, offer %v", out.Status, out.Value, out.Fix)
	}
}

// With no VPN, nothing approved and nothing expected, the headline is the
// green "No tunnel on this computer's default route": the resolver that
// answers is shown and not judged, as the public address is. Once a
// resolver is approved, another one answering is a warning again.
func TestNoTunnelHereIsGreenWithNothingApproved(t *testing.T) {
	resolver := fakeResolver{hosts: map[string][]string{whoamiName: {"198.51.100.53"}}}
	shown := ApprovedResolver{Resolver: resolver, Expect: ExpectNone}.Run(context.Background())
	if shown.Status != Pass || shown.Fix != nil || !strings.Contains(shown.Detail, "reported, not judged") {
		t.Fatalf("nothing approved, no tunnel expected: %s %q (%s), offer %v", shown.Status, shown.Value, shown.Detail, shown.Fix)
	}
	wifi := Route{V4: hopWiFi, V6: hopNone}
	plain := []Result{
		row("captive-portal", Pass, "none"),
		asRow(TunnelRouteID, TunnelRoute{Route: wifi, Expect: ExpectNone}.Run(context.Background())),
		asRow("egress-ipv4", judgeExit(agreedB, nil, hopWiFi, ExpectNone)),
		asRow("egress-udp", judgeExit(agreedB, nil, hopWiFi, ExpectNone)),
		row("egress-ipv6", Pass, "no IPv6 route"),
	}
	green := computerRun(wifi, ExpectNone, false, append(plain[:len(plain):len(plain)], asRow("dns-resolver", shown)))
	if v := verdictOf(t, "no VPN, nothing set up", green); v.Code != "no-tunnel-here" || v.Status != Pass {
		t.Errorf("no VPN, nothing set up: %s %q (%s), want pass (no-tunnel-here)", v.Status, v.Title, v.Code)
	}

	// While a tunnel is in use or expected, an unapproved resolver warns.
	for _, expect := range []string{ExpectInUse, ExpectRequired, ExpectOff} {
		if out := (ApprovedResolver{Resolver: resolver, Expect: expect}).Run(context.Background()); out.Status != Warn || out.Fix == nil {
			t.Errorf("nothing approved, expecting %s: %s, offer %v; want a warning with an offer", expect, out.Status, out.Fix)
		}
	}

	// An approved resolver that is not the one answering: amber, and the
	// sentence and the next step say which row.
	other := ApprovedResolver{Resolver: resolver, Approved: prefixes("203.0.113.0/24"), Expect: ExpectNone}.Run(context.Background())
	amber := computerRun(wifi, ExpectNone, false, append(plain[:len(plain):len(plain)], asRow("dns-resolver", other)))
	v := verdictOf(t, "no VPN, another resolver answers", amber)
	if v.Code != "no-tunnel-here" || v.Status != Warn || !strings.Contains(v.Sentence, "Needs a look: DNS resolver.") {
		t.Errorf("another resolver answers: %s (%s): %q", v.Status, v.Code, v.Sentence)
	}
	if len(v.Todo) != 2 || !strings.Contains(v.Todo[0], "transmog setup") {
		t.Errorf("another resolver answers: what to do is %q", v.Todo)
	}
}
