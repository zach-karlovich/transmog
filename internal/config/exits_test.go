package config

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// An exit_ips entry is a public address or a range of them, IPv4 or IPv6,
// written as numbers. A computer is called "Protected" when its traffic
// comes out inside one of these, so an entry that approves too much (a
// range wider than /16 for IPv4 or /32 for IPv6) or something that is no
// exit at all (a LAN, tailnet or reserved address, a name) is refused.
func TestParseExit(t *testing.T) {
	accepted := []struct {
		name, in string
		bits     int
		holds    string // an address the approved range must contain
	}{
		{"one IPv4 address", "203.0.113.7", 32, "203.0.113.7"},
		{"an IPv4 range", "203.0.113.0/24", 24, "203.0.113.200"},
		{"a small IPv4 range", "198.51.100.8/30", 30, "198.51.100.9"},
		{"the widest IPv4 range allowed", "203.0.113.0/16", 16, "203.0.113.7"},
		{"one IPv6 address", "2001:db8:1::7", 128, "2001:db8:1::7"},
		{"an IPv6 range", "2001:db8:1::/48", 48, "2001:db8:1:ffff::1"},
		{"the widest IPv6 range allowed", "2001:db8::/32", 32, "2001:db8:ffff::1"},
	}
	for _, c := range accepted {
		got, err := ParseExit(c.in)
		if err != nil {
			t.Errorf("%s: ParseExit(%q) refused it: %v", c.name, c.in, err)
			continue
		}
		holds := netip.MustParseAddr(c.holds)
		if got.Bits() != c.bits || !got.Contains(holds) || got.Addr().Is4() != holds.Is4() {
			t.Errorf("%s: ParseExit(%q) = %v, want a /%d that holds %s", c.name, c.in, got, c.bits, c.holds)
		}
		if got != got.Masked() {
			t.Errorf("%s: ParseExit(%q) = %v, want the range written as its network", c.name, c.in, got)
		}
	}

	refused := []struct {
		name, in string
		says     string // what the message must name, when it matters
	}{
		// Too wide to mean anything.
		{"IPv4 one bit wider than /16", "203.0.113.0/15", "/16"},
		{"an IPv4 /8", "203.0.113.0/8", "/16"},
		{"the whole IPv4 internet", "0.0.0.0/0", ""},
		{"IPv6 one bit wider than /32", "2001:db8::/31", "/32"},
		{"the whole IPv6 internet", "::/0", ""},
		// Not where traffic can come out on the internet.
		{"a home LAN address", "192.168.50.7", ""},
		{"a home LAN range", "192.168.50.0/24", ""},
		{"an upstream network's address", "10.20.0.7", ""},
		{"a tailnet address", "100.64.0.7", ""},
		{"a tailnet range", "100.64.0.0/24", ""},
		{"the whole tailnet range", "100.64.0.0/10", ""},
		{"a reserved address", "192.0.2.7", ""},
		{"loopback", "127.0.0.1", ""},
		{"IPv6 loopback", "::1", ""},
		{"an IPv6 link-local address", "fe80::1", ""},
		{"a private IPv6 address", "fd00::1", ""},
		{"a tailnet IPv6 address", "fd7a:115c:a1e0::7", ""},
		// Numbers only, one per entry.
		{"a name", "vpn.example.com", ""},
		{"nothing", "", ""},
		{"an address with a port", "203.0.113.7:443", ""},
		{"a prefix length that does not exist", "203.0.113.0/33", ""},
		{"a span written with a dash", "203.0.113.7-203.0.113.9", ""},
		{"two addresses in one entry", "203.0.113.7, 203.0.113.8", ""},
	}
	for _, c := range refused {
		got, err := ParseExit(c.in)
		if err == nil {
			t.Errorf("%s: ParseExit(%q) = %v, want it refused", c.name, c.in, got)
			continue
		}
		// The message goes to a person, on one line.
		if msg := err.Error(); msg == "" || strings.Contains(msg, "\n") || !strings.Contains(msg, c.says) {
			t.Errorf("%s: ParseExit(%q) says %q, want one line naming %q", c.name, c.in, msg, c.says)
		}
	}
}

// An IPv4 address written inside IPv6 (::ffff:a.b.c.d) is compared as the
// IPv4 address it carries everywhere else. As an exit it may be refused or
// read as that IPv4 address, but it must never become an approved range
// that matches nothing.
func TestParseExitMappedAddress(t *testing.T) {
	for _, in := range []string{"::ffff:203.0.113.7", "::ffff:203.0.113.0/120"} {
		got, err := ParseExit(in)
		if err == nil && !got.Contains(netip.MustParseAddr("203.0.113.7")) {
			t.Errorf("ParseExit(%q) = %v, which does not hold the IPv4 address it names", in, got)
		}
	}
}

// exits lists cfg.Exits as sorted text, so a test does not depend on the
// order the settings are read in.
func exits(cfg *Config) []string {
	out := make([]string, len(cfg.Exits))
	for i, p := range cfg.Exits {
		out[i] = p.String()
	}
	slices.Sort(out)
	return out
}

// Everything a person approved as an exit counts, wherever it is written:
// the exit_ips list, and home_ip and home_ipv6_prefix, so one settings file
// serves the router and a computer. With none of them nothing is approved,
// and a computer is then never called "Protected".
func TestExitsComeFromEverySetting(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
	}{
		{"nothing approved", `{}`, nil},
		{"an empty list approves nothing", `{"exit_ips": []}`, nil},
		{"exit_ips alone", `{"exit_ips": ["203.0.113.0/24", "2001:db8:1::/48"]}`,
			[]string{"2001:db8:1::/48", "203.0.113.0/24"}},
		{"a single address is one exit", `{"exit_ips": ["203.0.113.7"]}`, []string{"203.0.113.7/32"}},
		{"home_ip counts as one approved exit", `{"home_ip": "203.0.113.10"}`, []string{"203.0.113.10/32"}},
		{"home_ipv6_prefix counts too", `{"home_ipv6_prefix": "2001:db8:1::/48"}`, []string{"2001:db8:1::/48"}},
		{"a file shared with the router: all three", `{"home_ip": "203.0.113.10", "home_ipv6_prefix": "2001:db8:1::/48",
			"exit_ips": ["198.51.100.0/24", "2001:db8:2::7"]}`,
			[]string{"198.51.100.0/24", "2001:db8:1::/48", "2001:db8:2::7/128", "203.0.113.10/32"}},
		{"other settings approve nothing", `{"expected_egress": "home", "dns": {"resolver_cidrs": ["198.51.100.0/24"]}}`, nil},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := exits(cfg); !slices.Equal(got, c.want) {
			t.Errorf("%s: approved exits %v, want %v", c.name, got, c.want)
		}
	}
	if got := exits(Default()); len(got) != 0 {
		t.Errorf("the defaults approve %v, want nothing", got)
	}
}

// A bad exit_ips entry is an error that names the setting and the entry,
// so a person can find it, and it approves nothing. The good entries next
// to it still count.
func TestBadExitIPsAreNamedAndApproveNothing(t *testing.T) {
	cases := []struct {
		name, body, bad string
		want            []string
	}{
		{"a home LAN address", `{"exit_ips": ["192.168.50.7"]}`, "192.168.50.7", nil},
		{"a tailnet address", `{"exit_ips": ["100.64.0.7"]}`, "100.64.0.7", nil},
		{"a name", `{"exit_ips": ["vpn.example.com"]}`, "vpn.example.com", nil},
		{"a range that is too wide", `{"exit_ips": ["203.0.113.0/8"]}`, "203.0.113.0/8", nil},
		{"a bad entry between good ones", `{"exit_ips": ["203.0.113.7", "10.20.0.7", "2001:db8:1::/48"]}`, "10.20.0.7",
			[]string{"2001:db8:1::/48", "203.0.113.7/32"}},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err == nil || !strings.Contains(err.Error(), "exit_ips") || !strings.Contains(err.Error(), c.bad) {
			t.Errorf("%s: error %v, want it to name exit_ips and %q", c.name, err, c.bad)
		}
		if cfg == nil {
			t.Errorf("%s: no settings returned with the error", c.name)
			continue
		}
		if got := exits(cfg); !slices.Equal(got, c.want) {
			t.Errorf("%s: approved exits %v, want %v", c.name, got, c.want)
		}
	}
	// Two bad entries are both reported, not only the first.
	_, err := Parse([]byte(`{"exit_ips": ["192.168.50.7", "vpn.example.com"]}`))
	if err == nil || !strings.Contains(err.Error(), "192.168.50.7") || !strings.Contains(err.Error(), "vpn.example.com") {
		t.Errorf("two bad entries: error %v, want both named", err)
	}
	// exit_ips is a list. A bare string is a mistake, not one exit.
	if _, err := Parse([]byte(`{"exit_ips": "203.0.113.7"}`)); err == nil {
		t.Error("exit_ips written as a string, not a list, loaded without an error")
	}
}

// A home_ip or home_ipv6_prefix that validation refuses approves nothing
// either. Approved exits decide whether a computer can be called
// "Protected", so a value that was turned down must not reach the list
// through the side door.
func TestRefusedHomeSettingsApproveNothing(t *testing.T) {
	cases := []struct{ name, body string }{
		{"a private home_ip", `{"home_ip": "192.168.50.5"}`},
		{"a tailnet home_ip", `{"home_ip": "100.64.0.1"}`},
		{"an IPv6 home_ip", `{"home_ip": "2001:db8::1"}`},
		{"an IPv4 range where an IPv6 prefix belongs", `{"home_ipv6_prefix": "203.0.113.0/24"}`},
		{"a private IPv4 range where an IPv6 prefix belongs", `{"home_ipv6_prefix": "192.168.50.0/24"}`},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err == nil {
			t.Errorf("%s: loaded without an error", c.name)
		}
		if cfg == nil {
			continue
		}
		if got := exits(cfg); len(got) != 0 {
			t.Errorf("%s: the refused value is an approved exit: %v", c.name, got)
		}
	}
}

// resolvers lists cfg.ApprovedResolvers as text.
func resolvers(cfg *Config) []string {
	out := make([]string, len(cfg.ApprovedResolvers))
	for i, p := range cfg.ApprovedResolvers {
		out[i] = p.String()
	}
	return out
}

// On a computer only the resolvers a person wrote in dns.resolver_cidrs
// are approved. The built-in defaults name the travel router's upstream
// resolvers; counting them would pass a resolver nobody at this computer
// chose. The router's own list (ResolverNet) keeps its defaults.
func TestApprovedResolversAreOnlyTheFilesOwn(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
		defaults   bool // whether the router's list still holds the built-in defaults
	}{
		{"no settings", `{}`, nil, true},
		{"a dns block without resolver_cidrs", `{"dns": {"expect_filtered": true}}`, nil, true},
		{"resolver_cidrs set to null", `{"dns": {"resolver_cidrs": null}}`, nil, true},
		{"an empty list", `{"dns": {"resolver_cidrs": []}}`, nil, false},
		{"one range", `{"dns": {"resolver_cidrs": ["198.51.100.0/24"]}}`, []string{"198.51.100.0/24"}, false},
		{"IPv4 and IPv6 ranges", `{"dns": {"resolver_cidrs": ["198.51.100.0/24", "2001:db8:53::/48"]}}`,
			[]string{"198.51.100.0/24", "2001:db8:53::/48"}, false},
	}
	builtIn := Default().ResolverNet
	if len(builtIn) == 0 {
		t.Fatal("the router's resolver list has no defaults, so this test shows nothing")
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := resolvers(cfg); !slices.Equal(got, c.want) {
			t.Errorf("%s: approved resolvers %v, want %v", c.name, got, c.want)
		}
		if got := slices.Equal(cfg.ResolverNet, builtIn); got != c.defaults {
			t.Errorf("%s: the router's list is the built-in defaults: %v, want %v", c.name, got, c.defaults)
		}
	}
	if got := resolvers(Default()); len(got) != 0 {
		t.Errorf("the defaults approve resolvers %v, want none", got)
	}
	// A bad range is an error and approves nothing.
	cfg, err := Parse([]byte(`{"dns": {"resolver_cidrs": ["nope", "198.51.100.0/24"]}}`))
	if err == nil || cfg == nil || !slices.Equal(resolvers(cfg), []string{"198.51.100.0/24"}) {
		t.Errorf("a bad range: error %v, approved %v", err, cfg)
	}
}

// Off the router, a settings file that names a travel router
// (router_lan_ip or router_mac) means "this is a laptop behind that
// router". One that names none means a computer judged on its own. The
// router address transmog fills in by itself is not the file naming one:
// otherwise no computer could ever be judged on its own.
func TestNamesRouter(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"no settings", `{}`, false},
		{"router_lan_ip", `{"router_lan_ip": "192.168.50.1"}`, true},
		{"router_mac", `{"router_mac": "aa:bb:cc:dd:ee:ff"}`, true},
		{"both", `{"router_lan_ip": "192.168.50.1", "router_mac": "aa:bb:cc:dd:ee:ff"}`, true},
		{"a computer's own settings", `{"exit_ips": ["203.0.113.0/24"], "dns": {"resolver_cidrs": ["198.51.100.0/24"]}}`, false},
		{"home_ip alone names no router", `{"home_ip": "203.0.113.10", "expected_egress": "home"}`, false},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := cfg.NamesRouter(); got != c.want {
			t.Errorf("%s: NamesRouter() = %v, want %v", c.name, got, c.want)
		}
	}
	if Default().NamesRouter() {
		t.Error("the defaults name a router: the factory address was filled in, not written by anyone")
	}

	// On the router the address is detected. That is not the file naming it.
	defer SetRouterDetector(nil)
	SetRouterDetector(func() (netip.Addr, string) { return netip.MustParseAddr("192.168.50.1"), "br-lan" })
	cfg, err := Parse([]byte(`{}`))
	if err != nil || !cfg.RouterAddr.IsValid() {
		t.Fatalf("detected router: %v %v", cfg, err)
	}
	if cfg.NamesRouter() {
		t.Error("a detected router address counts as the file naming a router")
	}
}

// dns.expect_filtered turns the ad-blocking and Private Relay rows on for
// a computer. It is off unless a person sets it: most computers have no
// DNS filtering to check, and a row that fails for them teaches people to
// ignore the report.
func TestExpectFiltered(t *testing.T) {
	cases := []struct {
		name, body string
		want       bool
	}{
		{"no settings", `{}`, false},
		{"a dns block without it", `{"dns": {"resolver_cidrs": ["198.51.100.0/24"]}}`, false},
		{"set to false", `{"dns": {"expect_filtered": false}}`, false},
		{"set to true", `{"dns": {"expect_filtered": true}}`, true},
	}
	for _, c := range cases {
		cfg, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if cfg.DNS.ExpectFiltered != c.want {
			t.Errorf("%s: expect_filtered = %v, want %v", c.name, cfg.DNS.ExpectFiltered, c.want)
		}
	}
	if Default().DNS.ExpectFiltered {
		t.Error("the defaults expect filtered DNS")
	}
	// A misspelled or misplaced key must not pass for "off".
	for _, body := range []string{
		`{"dns": {"expect_filter": true}}`,
		`{"expect_filtered": true}`,
		`{"dns": {"expect_filtered": "yes"}}`,
	} {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s loaded without an error", body)
		}
	}
}

// home_ipv6_prefix is held to the same width as an exit_ips range before
// it counts as an approved exit: "::/0" would approve every IPv6 address.
// The setting itself still loads as written, because the router reads it,
// and a note says that it approves nothing on a computer.
func TestHomeIPv6PrefixTooWideApprovesNothing(t *testing.T) {
	for prefix, approves := range map[string]bool{
		"2001:db8:1::/48": true,
		"2001:db8::/32":   true,
		"2001:db8::/31":   false,
		"2000::/3":        false,
		"::/0":            false,
	} {
		cfg, err := Parse([]byte(`{"home_ipv6_prefix": "` + prefix + `"}`))
		if err != nil {
			t.Errorf("%s: does not load: %v", prefix, err)
			continue
		}
		if got := len(cfg.Exits) == 1; got != approves {
			t.Errorf("%s: approved exits %v, want approved %v", prefix, cfg.Exits, approves)
		}
		noted := false
		for _, n := range cfg.Notes() {
			noted = noted || strings.Contains(n, "home_ipv6_prefix is wider than /32")
		}
		if noted == approves {
			t.Errorf("%s: note about the width shown: %v", prefix, noted)
		}
	}
}
