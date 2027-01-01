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
)

var (
	agreedA   = consensus{addr: ipA, ok: true}
	agreedB   = consensus{addr: ipB, ok: true}
	agreed6   = consensus{addr: ip6A, ok: true}
	noAgree   = consensus{reason: "observers disagree"}
	homeV6Net = netip.MustParsePrefix("2001:db8::/48")
	otherV6   = consensus{addr: netip.MustParseAddr("2001:db9::1"), ok: true}
)

func TestJudgeEgressV4(t *testing.T) {
	tests := []struct {
		name    string
		cons    consensus
		profile config.Profile
		home    netip.Addr
		want    Status
		detail  string
	}{
		{"home match", agreedA, config.ProfileHome, ipA, Pass, "exits through home"},
		{"home mismatch", agreedB, config.ProfileHome, ipA, Fail, "NOT exiting through home"},
		{"home without home_ip", agreedA, config.ProfileHome, netip.Addr{}, Warn, "home_ip is not configured"},
		{"home no consensus", noAgree, config.ProfileHome, ipA, Warn, "undetermined"},
		{"direct", agreedB, config.ProfileDirect, ipA, Warn, "not tunneled"},
		{"direct but home IP seen", agreedA, config.ProfileDirect, ipA, Warn, "exit node appears to be ON"},
		{"direct without home_ip", agreedA, config.ProfileDirect, netip.Addr{}, Warn, "not tunneled"},
		{"direct no consensus", noAgree, config.ProfileDirect, ipA, Warn, "undetermined"},
		{"unset profile", agreedA, config.ProfileUnset, ipA, Warn, "no expected profile"},
		{"unset no consensus", noAgree, config.ProfileUnset, ipA, Warn, "undetermined"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := judgeEgressV4(tt.cons, tt.profile, tt.home)
			if got.Status != tt.want || !strings.Contains(got.Detail, tt.detail) {
				t.Fatalf("got %s %q, want %s containing %q", got.Status, got.Detail, tt.want, tt.detail)
			}
		})
	}
}

// A home IP that changed is told apart from traffic not going home by the
// address Tailscale reaches the exit node at.
func TestHomeChanged(t *testing.T) {
	fail := judgeEgressV4(agreedB, config.ProfileHome, ipA)
	got := homeChanged(fail, agreedB, ipA, ipB, false)
	if got.Status != Warn || got.Fix == nil || got.Fix.Key != "home_ip" || !strings.Contains(got.Detail, "home IP changed") {
		t.Errorf("exit node at the egress IP: %+v", got)
	}
	for name, exitAt := range map[string]netip.Addr{"relayed": {}, "exit node elsewhere": ipA} {
		if got := homeChanged(fail, agreedB, ipA, exitAt, false); got.Status != Fail || got.Fix != nil {
			t.Errorf("%s: %+v", name, got)
		}
	}
	pass := judgeEgressV4(agreedA, config.ProfileHome, ipA)
	if got := homeChanged(pass, agreedA, ipA, ipB, false); got.Status != Pass {
		t.Errorf("pass untouched: %+v", got)
	}
}

// Without consensus the verdict must never be pass, whatever the profile.
func TestJudgeEgressNeverPassesWithoutConsensus(t *testing.T) {
	for _, p := range []config.Profile{config.ProfileHome, config.ProfileDirect, config.ProfileUnset} {
		if got := judgeEgressV4(noAgree, p, ipA); got.Status == Pass {
			t.Errorf("v4 profile %q passed without consensus", p)
		}
		if got := judgeEgressV6(noAgree, p, homeV6Net); got.Status == Pass {
			t.Errorf("v6 profile %q passed without consensus", p)
		}
	}
}

func TestJudgeEgressV6(t *testing.T) {
	tests := []struct {
		name    string
		cons    consensus
		profile config.Profile
		prefix  netip.Prefix
		want    Status
	}{
		{"home inside prefix", agreed6, config.ProfileHome, homeV6Net, Pass},
		{"home outside prefix", otherV6, config.ProfileHome, homeV6Net, Fail},
		{"home without prefix is a leak", agreed6, config.ProfileHome, netip.Prefix{}, Fail},
		{"direct", agreed6, config.ProfileDirect, netip.Prefix{}, Warn},
		{"unset", agreed6, config.ProfileUnset, netip.Prefix{}, Warn},
		{"route but no consensus", noAgree, config.ProfileHome, homeV6Net, Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := judgeEgressV6(tt.cons, tt.profile, tt.prefix); got.Status != tt.want {
				t.Fatalf("got %s (%s), want %s", got.Status, got.Detail, tt.want)
			}
		})
	}
}

// failingTransport fails the test if any request is made.
type failingTransport struct{ t *testing.T }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Error("no request expected")
	return nil, errors.New("unexpected request")
}

func TestEgressV6NoRouteSkipsObservers(t *testing.T) {
	c := EgressV6{
		Client:     &http.Client{Transport: failingTransport{t}},
		Observers:  []config.Observer{{URL: "https://example.invalid", Operator: "x", Format: "text"}},
		Expect:     ExpectedProfile{Profile: config.ProfileHome, Source: "config"},
		SourceAddr: func(netip.Addr) (netip.Addr, error) { return netip.Addr{}, errors.New("network is unreachable") },
	}
	if got := c.Run(context.Background()); got.Status != Pass || got.Value != "no IPv6 route" {
		t.Fatalf("got %+v", got)
	}
}

// With a route present, observers that cannot be reached must not produce a
// pass: that is exactly the "AAAA filtered, v6 still leaks" blind spot.
func TestEgressV6RouteButObserversDown(t *testing.T) {
	c := EgressV6{
		Client:     NewHTTPClient("tcp4", 200*time.Millisecond),
		Observers:  []config.Observer{serve(t, "a", hang()), serve(t, "b", hang())},
		Expect:     ExpectedProfile{Profile: config.ProfileHome, Source: "config"},
		HomePrefix: homeV6Net,
		SourceAddr: func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("2001:db8:5::2"), nil },
	}
	got := c.Run(context.Background())
	if got.Status != Warn || !strings.Contains(got.Detail, "cannot be ruled out") {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}

// End to end over real HTTP: three operators, profile home.
func TestEgressV4Run(t *testing.T) {
	observers := []config.Observer{
		serve(t, "a", reply("203.0.113.7")),
		serve(t, "b", reply("203.0.113.7\n")),
		{URL: serve(t, "c", reply("fl=1\nip=203.0.113.7\n")).URL, Operator: "c", Format: "trace"},
	}
	c := EgressV4{
		Client:    NewHTTPClient("tcp4", time.Second),
		Observers: observers,
		Expect:    ExpectedProfile{Profile: config.ProfileHome, Source: "flag"},
		Home:      ipA,
	}
	got := c.Run(context.Background())
	if got.Status != Pass || got.Value != ipA.String() {
		t.Fatalf("got %+v", got)
	}
	if strings.Count(got.Detail, "203.0.113.7") != 3 {
		t.Fatalf("detail should list every observer answer: %q", got.Detail)
	}
}

// IPv6 routed into the tailnet with no answers is contained, not a leak.
func TestEgressV6TunnelDropsIPv6(t *testing.T) {
	c := EgressV6{
		Client:     NewHTTPClient("tcp4", 200*time.Millisecond),
		Observers:  []config.Observer{serve(t, "a", hang()), serve(t, "b", hang())},
		Expect:     ExpectedProfile{Profile: config.ProfileHome, Source: "flag"},
		SourceAddr: func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("fd7a:115c:a1e0::4439:1633"), nil },
	}
	if got := c.Run(context.Background()); got.Status != Pass || got.Value != "dropped by tunnel" {
		t.Fatalf("got %s %q %q", got.Status, got.Value, got.Detail)
	}
}

// But if a tunneled IPv6 route yields a public answer outside the home
// prefix, that is still judged normally (a fail under home).
func TestEgressV6TunnelWithPublicAnswerIsJudged(t *testing.T) {
	c := EgressV6{
		Client:     NewHTTPClient("tcp4", time.Second),
		Observers:  []config.Observer{serve(t, "a", reply("2001:db9::5")), serve(t, "b", reply("2001:db9::5"))},
		Expect:     ExpectedProfile{Profile: config.ProfileHome, Source: "flag"},
		HomePrefix: homeV6Net,
		SourceAddr: func(netip.Addr) (netip.Addr, error) { return netip.MustParseAddr("fd7a:115c:a1e0::1"), nil },
	}
	if got := c.Run(context.Background()); got.Status != Fail {
		t.Fatalf("got %s %q", got.Status, got.Detail)
	}
}
