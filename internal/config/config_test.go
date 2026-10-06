package config

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeConfig writes body to a 0600 file and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.local.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The shipped example must always load cleanly.
func TestExampleConfigLoads(t *testing.T) {
	cfg, found, warnings, err := Load("../../config.local.json.example")
	if err != nil || !found {
		t.Fatalf("example config: found=%v err=%v", found, err)
	}
	_ = warnings // the repo copy's mode depends on the checkout
	if cfg.Profile != ProfileHome || !cfg.NAS.Addr.IsValid() || !cfg.ExitNode.Addr.IsValid() {
		t.Fatalf("example not parsed: %+v", cfg)
	}
}

func TestMissingFileGivesDefaults(t *testing.T) {
	cfg, found, _, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if cfg.RouterAddr.String() != "192.168.8.1" || cfg.NAS.PlexPort != 32400 || len(cfg.Egress.ObserversV4) < minDefaultObservers {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if len(cfg.ResolverNet) == 0 || cfg.ResolverNet[0].String() != "74.63.16.0/20" {
		t.Fatalf("Quad9 resolver range not defaulted: %v", cfg.ResolverNet)
	}
	// Cloudflare, the second upstream, answers from its published ranges.
	cloudflare := netip.MustParseAddr("104.16.0.1")
	if !slices.ContainsFunc(cfg.ResolverNet, func(p netip.Prefix) bool { return p.Contains(cloudflare) }) {
		t.Fatalf("Cloudflare resolver range not defaulted: %v", cfg.ResolverNet)
	}
	if cfg.Profile != ProfileUnset || cfg.NAS.Addr.IsValid() {
		t.Fatal("site-specific values must stay unset without a config file")
	}
}

// minDefaultObservers keeps the quorum meaningful: fewer than three
// operators means a single outage leaves no quorum.
const minDefaultObservers = 3

func TestDefaultObserversHaveDistinctOperators(t *testing.T) {
	for _, list := range [][]Observer{defaultObserversV4, defaultObserversV6} {
		seen := map[string]bool{}
		for _, o := range list {
			if seen[o.Operator] {
				t.Errorf("operator %q appears twice; quorum would double-count it", o.Operator)
			}
			seen[o.Operator] = true
		}
		if len(seen) < minDefaultObservers {
			t.Errorf("only %d distinct operators", len(seen))
		}
	}
}

func TestExplicitEmptyListOverridesDefault(t *testing.T) {
	cfg, _, _, err := Load(writeConfig(t, `{"nas": {"host": "100.64.0.10", "plex_machine_id": "abc", "blocked_ports": []}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.NAS.BlockedPorts) != 0 {
		t.Fatalf("[] must mean none, got %v", cfg.NAS.BlockedPorts)
	}
}

func TestValidation(t *testing.T) {
	tests := []struct {
		name, body, errHas string
	}{
		{"unknown profile", `{"expected_egress": "mullvad"}`, "unknown egress profile"},
		{"private home ip", `{"home_ip": "192.168.50.5"}`, "home_ip"},
		{"cgnat home ip", `{"home_ip": "100.70.0.1"}`, "home_ip"},
		{"v6 home ip", `{"home_ip": "2001:db8::1"}`, "home_ip"},
		{"bad v6 prefix", `{"home_ipv6_prefix": "10.0.0.0/8"}`, "home_ipv6_prefix"},
		{"public router ip", `{"router_lan_ip": "8.8.8.8"}`, "router_lan_ip"},
		{"bad mac", `{"router_mac": "94-83-c4-01-02-03"}`, "router_mac"},
		// The safety rule: probe targets must be ours.
		{"public NAS", `{"nas": {"host": "203.0.113.5"}}`, "not a tailnet address"},
		{"private NAS", `{"nas": {"host": "192.168.50.20"}}`, "not a tailnet address"},
		{"hostname NAS", `{"nas": {"host": "nas.tail1234.ts.net"}}`, "hostnames are not accepted"},
		{"public exit node", `{"exit_node": {"host": "198.51.100.1"}}`, "not a tailnet address"},
		{"public ACL target", `{"acl": {"blocked": ["198.51.100.1:22"]}}`, "only tailnet addresses"},
		{"hotel LAN ACL target", `{"acl": {"blocked": ["10.20.0.1:80"]}}`, "only tailnet addresses"},
		{"malformed ACL target", `{"acl": {"blocked": ["100.64.0.1"]}}`, "must be ip:port"},
		{"port out of range", `{"nas": {"host": "100.64.0.10", "plex_machine_id": "abc", "blocked_ports": [70000]}}`, "out of range"},
		{"bad cidr", `{"dns": {"resolver_cidrs": ["nope"]}}`, "resolver_cidrs"},
		{"http observer", `{"egress": {"observers_v4": [{"url": "http://x.example", "operator": "x", "format": "text"}]}}`, "https"},
		{"observer without operator", `{"egress": {"observers_v4": [{"url": "https://x.example", "format": "text"}]}}`, "operator"},
		{"inverted speed thresholds", `{"speed": {"min_4k_mbps": 5, "min_1080p_mbps": 12}}`, "speed thresholds"},
		{"misspelled key", `{"expected_egres": "home"}`, "unknown field"},
		{"trailing garbage", `{"expected_egress": "home"`, "parse"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := Load(writeConfig(t, tt.body))
			if err == nil || !strings.Contains(err.Error(), tt.errHas) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.errHas)
			}
		})
	}
}

func TestAllErrorsReportedAtOnce(t *testing.T) {
	_, _, _, err := Load(writeConfig(t, `{"home_ip": "10.0.0.1", "router_mac": "x", "nas": {"host": "1.2.3.4"}}`))
	if err == nil {
		t.Fatal("want errors")
	}
	for _, want := range []string{"home_ip", "router_mac", "nas.host"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error list missing %q: %v", want, err)
		}
	}
}

func TestAcceptsTailnetTargets(t *testing.T) {
	cfg, _, _, err := Load(writeConfig(t, `{
		"router_lan_ip": "192.168.8.1",
		"nas": {"host": "fd7a:115c:a1e0::10", "plex_machine_id": "abc"},
		"acl": {"blocked": ["100.64.0.30:22", "[fd7a:115c:a1e0::30]:445", "192.168.8.1:22"]}
	}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.ACLBlocked) != 3 {
		t.Fatalf("got %v", cfg.ACLBlocked)
	}
}

func TestSubnetRoutedNAS(t *testing.T) {
	const routes = `"tailnet_routes": ["192.168.50.0/24"]`
	tests := []struct {
		name, body, errHas string
	}{
		{"routed NAS with machine id", `{` + routes + `, "nas": {"host": "192.168.50.10", "plex_machine_id": "abc"}}`, ""},
		{"routed NAS without machine id", `{` + routes + `, "nas": {"host": "192.168.50.10"}}`, ""},
		{"NAS outside the route", `{` + routes + `, "nas": {"host": "192.168.60.10", "plex_machine_id": "abc"}}`, "not inside tailnet_routes"},
		{"LAN NAS without any route", `{"nas": {"host": "192.168.50.10"}}`, "not inside tailnet_routes"},
		{"public route", `{"tailnet_routes": ["203.0.113.0/24"]}`, "private"},
		{"unmasked route", `{"tailnet_routes": ["192.168.50.10/24"]}`, "must be a network"},
		{"route overlapping the router LAN", `{"tailnet_routes": ["192.168.8.0/24"]}`, "overlaps the router's LAN"},
		{"routed ACL target in the NAS route", `{` + routes + `, "nas": {"host": "192.168.50.10", "plex_machine_id": "abc"},
			"acl": {"blocked": ["192.168.50.1:443"]}}`, ""},
		{"routed ACL target without a routed NAS", `{` + routes + `, "nas": {"host": "100.64.0.10", "plex_machine_id": "abc"},
			"acl": {"blocked": ["192.168.50.1:443"]}}`, "share a tailnet_route with nas.host"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, _, err := Load(writeConfig(t, tt.body))
			if tt.errHas == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.errHas != "" && (err == nil || !strings.Contains(err.Error(), tt.errHas)) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.errHas)
			}
		})
	}
}

func TestSubnetRouteNeverClaimsTailnetAddresses(t *testing.T) {
	cfg, _, _, err := Load(writeConfig(t, `{"tailnet_routes": ["10.0.0.0/8"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, routed := cfg.SubnetRoute(mustAddr(t, "100.64.0.1")); routed {
		t.Fatal("a tailnet address is never subnet-routed")
	}
	if p, routed := cfg.SubnetRoute(mustAddr(t, "10.1.2.3")); !routed || p.String() != "10.0.0.0/8" {
		t.Fatalf("got %v %v", p, routed)
	}
}

func TestWorldReadableConfigWarns(t *testing.T) {
	path := writeConfig(t, `{}`)
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, warnings, err := Load(path)
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "chmod 600") {
		t.Fatalf("warnings=%v err=%v", warnings, err)
	}
	os.Chmod(path, 0o600)
	if _, _, warnings, _ := Load(path); len(warnings) != 0 {
		t.Fatalf("0600 should not warn: %v", warnings)
	}
}

// A stranger's first run: no settings at all must never be an error.
func TestEmptyConfigsLoad(t *testing.T) {
	for name, body := range map[string]string{
		"empty file":      "",
		"whitespace only": " \n\t\n",
		"empty object":    "{}",
	} {
		cfg, found, _, err := Load(writeConfig(t, body))
		if err != nil || !found {
			t.Errorf("%s: found=%v err=%v", name, found, err)
			continue
		}
		if cfg.Profile != ProfileUnset || cfg.RouterAddr.String() != FallbackRouterLANIP || cfg.NAS.PlexPort != 32400 {
			t.Errorf("%s: defaults not applied: %+v", name, cfg)
		}
	}
}

// nas.host without plex_machine_id loads: the probes that need proof of
// home skip instead of the whole config being refused.
func TestNASWithoutMachineIDLoads(t *testing.T) {
	cfg, _, _, err := Load(writeConfig(t, `{"nas": {"host": "100.64.0.10"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.NAS.Addr.IsValid() || cfg.NAS.PlexMachineID != "" {
		t.Fatalf("got %+v", cfg.NAS)
	}
}

func TestProfiles(t *testing.T) {
	for in, want := range map[string]Profile{"home": ProfileHome, "Direct": ProfileDirect, "none": ProfileNone, "": ProfileUnset, "auto": ProfileUnset} {
		if got, err := ParseProfile(in); err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	cfg, _, _, err := Load(writeConfig(t, `{"expected_egress": "none"}`))
	if err != nil || cfg.Profile != ProfileNone {
		t.Fatalf("none: %v %v", cfg, err)
	}
}

// An empty router_lan_ip is detected on the router; a configured one is
// used as is.
func TestRouterLANAuto(t *testing.T) {
	defer SetRouterDetector(nil)
	detected := netip.MustParseAddr("192.168.50.1")
	SetRouterDetector(func() (netip.Addr, string) { return detected, "br-lan" })

	cfg, _, _, err := Load(writeConfig(t, `{}`))
	if err != nil || cfg.RouterAddr != detected || cfg.RouterFrom != "br-lan" {
		t.Fatalf("auto: %v %q %v", cfg.RouterAddr, cfg.RouterFrom, err)
	}
	if cfg.RouterLANIP != "" {
		t.Fatalf("the detected address must not be written back: %q", cfg.RouterLANIP)
	}

	cfg, _, _, err = Load(writeConfig(t, `{"router_lan_ip": "192.168.8.1"}`))
	if err != nil || cfg.RouterAddr.String() != "192.168.8.1" || cfg.RouterFrom != "config" {
		t.Fatalf("configured: %v %q %v", cfg.RouterAddr, cfg.RouterFrom, err)
	}

	// A detector that finds no private address falls back.
	SetRouterDetector(func() (netip.Addr, string) { return netip.MustParseAddr("203.0.113.1"), "br-lan" })
	if cfg, _, _, _ = Load(writeConfig(t, `{}`)); cfg.RouterAddr.String() != FallbackRouterLANIP || cfg.RouterFrom != FallbackRouterFrom {
		t.Fatalf("public address: %v %q", cfg.RouterAddr, cfg.RouterFrom)
	}
}

// A laptop installs no detector: an empty router_lan_ip is the GL.iNet
// factory address wherever the laptop is, so a file validates the same on
// any network.
func TestRouterLANLaptopIsDeterministic(t *testing.T) {
	SetRouterDetector(nil)
	cfg, _, _, err := Load(writeConfig(t, `{"tailnet_routes": ["192.168.50.0/24"]}`))
	if err != nil || cfg.RouterAddr.String() != FallbackRouterLANIP || cfg.RouterFrom != FallbackRouterFrom {
		t.Fatalf("laptop: %v %q %v", cfg.RouterAddr, cfg.RouterFrom, err)
	}
	if _, _, _, err := Load(writeConfig(t, `{"tailnet_routes": ["192.168.8.0/24"]}`)); err == nil {
		t.Fatal("a route over the factory LAN must fail")
	}
}

func TestErrorsSplitsLines(t *testing.T) {
	_, _, _, err := Load(writeConfig(t, `{"home_ip": "10.0.0.1", "router_mac": "x"}`))
	if got := Errors(err); len(got) != 2 {
		t.Fatalf("got %q", got)
	}
	if Errors(nil) != nil {
		t.Fatal("no error, no lines")
	}
}

func TestIsPublic(t *testing.T) {
	for s, want := range map[string]bool{
		"203.0.113.7": true, "198.51.100.9": true, "2001:db8::1": true, "8.8.8.8": true, "1.1.1.1": true,
		"10.1.2.3": false, "192.168.8.1": false, "172.16.0.1": false,
		"100.64.0.1": false, "127.0.0.1": false, "169.254.1.1": false,
		"0.0.0.0": false, "fd00::1": false, "fe80::1": false, "::1": false,
		// Reserved, never routed: a quorum must not count them.
		"0.1.2.3": false, "192.0.2.5": false, "192.88.99.1": false, "198.18.0.1": false, "198.19.255.254": false,
		"240.0.0.1": false, "255.255.255.254": false, "100::1": false, "::ffff:192.0.2.5": false,
		"192.0.0.9": false, "3fff::1": false, "3fff:0fff::1": false, "3fff:1000::1": true,
		// Mapped addresses are judged as the IPv4 address they carry.
		"::ffff:100.64.0.1": false, "::ffff:10.1.2.3": false, "::ffff:127.0.0.1": false, "::ffff:8.8.8.8": true,
	} {
		if got := IsPublic(mustAddr(t, s)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", s, got, want)
		}
	}
}

// A documentation home_ip loads (the project's own examples use them) but
// carries a note: a real egress never matches it.
func TestHomeIPExampleNote(t *testing.T) {
	_, _, warnings, err := Load(writeConfig(t, `{"home_ip": "203.0.113.7"}`))
	if err != nil || len(warnings) != 1 || !strings.Contains(warnings[0], "home_ip looks like an example address") {
		t.Fatalf("%v %q", err, warnings)
	}
	if _, _, warnings, _ := Load(writeConfig(t, `{"home_ip": "8.8.8.8"}`)); len(warnings) != 0 {
		t.Fatalf("a real address: %q", warnings)
	}
	for s, want := range map[string]bool{"198.51.100.1": true, "203.0.113.255": true, "2001:db8::1": true,
		"::ffff:203.0.113.7": true, "8.8.8.8": false, "": false} {
		a, _ := netip.ParseAddr(s)
		if got := ExampleAddr(a); got != want {
			t.Errorf("ExampleAddr(%q) = %v", s, got)
		}
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}
