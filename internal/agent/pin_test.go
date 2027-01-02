package agent

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
)

// The list of checks is pinned: which checks a run holds, in which order,
// where each one runs (its scope), the impact it declares and which ones a
// profile skips. Only protection checks decide the headline. speed declares
// no impact, so it reads "protection" below, but the verdict leaves it out
// by its id. Work on other platforms must not
// change what the router checks by accident, so a difference here is a
// decision: update the list below and say so in the CHANGELOG.
//
// A line reads: id, section, scope, impact, then "needs internet" for a
// check that waits for the uplink and "skipped" for one the profile skips.
func TestCheckListIsPinned(t *testing.T) {
	nas := netip.MustParseAddr("100.64.0.10")
	server := netip.MustParseAddr("100.64.0.20")
	cfg := config.Default()
	cfg.NAS = config.NAS{Addr: nas, PlexPort: 32400}
	cfg.Services = []config.Service{
		{Name: "hass", Addr: server, Probe: config.ProbeHTTP, Port: 8123},
		{Name: "server-ssh", Addr: server, Probe: config.ProbeBlocked, Port: 22},
	}
	router := checks.Network{OnRouter: true}
	running := platform.TailscaleState{Status: platform.TailscaleStatus{BackendState: "Running"}}
	if !running.Running() {
		t.Fatal("the test's Tailscale state should count as running")
	}
	wg := checks.Tunnel{Kind: checks.TunnelWireGuard, Interface: "wg0"}

	cases := []struct {
		name string
		w    wiring
		want string
	}{
		{"home through Tailscale", wiring{cfg: cfg, net: router, ts: running, expect: checks.ExpectedProfile{Profile: config.ProfileHome}}, pinnedHome},
		{"no tunnel", wiring{cfg: cfg, net: router, ts: platform.TailscaleState{Absent: true}, expect: checks.ExpectedProfile{Profile: config.ProfileNone}}, pinnedNone},
		{"home through WireGuard, no Tailscale", wiring{cfg: cfg, net: router, ts: platform.TailscaleState{Absent: true}, expect: checks.ExpectedProfile{Profile: config.ProfileHome, Tunnel: wg}}, pinnedWireGuard},
	}
	for _, c := range cases {
		list := append(preconditions(checks.ScopeRouter, c.w.expect), c.w.checks()...)
		list = append(list, speedCheck(cfg, nil))
		var lines []string
		for _, check := range list {
			info := check.Info()
			impact := info.Impact
			if impact == "" {
				impact = checks.Protection
			}
			line := fmt.Sprintf("%-16s %-12s %-7s %s", info.ID, info.Category, info.Scope, impact)
			if info.Needs == checks.NeedsInternet {
				line += ", needs internet"
			}
			if _, skipped := check.(checks.Blocked); skipped {
				line += ", skipped"
			}
			lines = append(lines, line)
		}
		got := strings.Join(lines, "\n")
		if want := strings.TrimSpace(c.want); got != want {
			t.Errorf("%s: the list of checks changed.\n%s\ngot:\n%s", c.name, diffLines(want, got), got)
		}
	}
}

// diffLines names the lines that differ, so a failure reads at a glance.
func diffLines(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	var out []string
	for i := 0; i < len(w) || i < len(g); i++ {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			out = append(out, fmt.Sprintf("line %d:\n  pinned: %s\n  now:    %s", i+1, a, b))
		}
	}
	return strings.Join(out, "\n")
}

const pinnedHome = `
captive-portal   connection   router  protection
clock            connection   both    health, needs internet
on-router        network      client  protection
client-tunnel    tunnel       client  protection
egress-ipv4      egress       both    protection, needs internet
egress-udp       egress       both    protection, needs internet
egress-ipv6      egress       both    protection, needs internet
fail-closed      egress       router  protection
lan-leak         egress       router  protection
leak-watch       egress       router  protection
dns-path         dns          client  protection
dns-resolver     dns          both    protection, needs internet
dns-sinkhole     dns          both    health, needs internet
private-relay    dns          both    health, needs internet
dns-reliability  dns          both    health, needs internet
dns-adguard      dns          router  health
plex-direct      dns          both    health, needs internet
nas-ping         tailnet      both    health, needs internet
plex-identity    tailnet      both    health, needs internet
acl-blocked      tailnet      both    protection, needs internet
tailscale-key    tailnet      router  protection
tailnet-routes   tailnet      router  protection
wan-exposure     router       router  protection
wan-identity     router       router  protection
remote-access    router       router  protection
wifi-security    router       router  protection
firmware         router       router  health
svc-hass         tailnet      both    health, needs internet
svc-server-ssh   tailnet      both    protection, needs internet
speed            performance  both    protection, needs internet
`

// Under none the checks that only make sense with a tunnel skip.
const pinnedNone = `
captive-portal   connection   router  protection
clock            connection   both    health, needs internet
on-router        network      client  protection
client-tunnel    tunnel       client  protection
egress-ipv4      egress       both    protection, needs internet
egress-udp       egress       both    protection, needs internet
egress-ipv6      egress       both    protection, needs internet
fail-closed      egress       router  protection, skipped
lan-leak         egress       router  protection, skipped
leak-watch       egress       router  protection, skipped
dns-path         dns          client  protection
dns-resolver     dns          both    protection, needs internet
dns-sinkhole     dns          both    health, needs internet
private-relay    dns          both    health, needs internet
dns-reliability  dns          both    health, needs internet
dns-adguard      dns          router  health
plex-direct      dns          both    health, needs internet, skipped
nas-ping         tailnet      both    health, needs internet, skipped
plex-identity    tailnet      both    health, needs internet, skipped
acl-blocked      tailnet      both    protection, needs internet, skipped
tailscale-key    tailnet      router  protection, skipped
tailnet-routes   tailnet      router  protection, skipped
wan-exposure     router       router  protection
wan-identity     router       router  protection
remote-access    router       router  protection
wifi-security    router       router  protection
firmware         router       router  health
svc-hass         tailnet      both    health, needs internet
svc-server-ssh   tailnet      both    protection, needs internet
speed            performance  both    protection, needs internet
`

// A WireGuard tunnel adds its own row, and Tailscale's checks skip while
// Tailscale is not running.
const pinnedWireGuard = `
captive-portal   connection   router  protection
clock            connection   both    health, needs internet
on-router        network      client  protection
client-tunnel    tunnel       client  protection
egress-ipv4      egress       both    protection, needs internet
egress-udp       egress       both    protection, needs internet
egress-ipv6      egress       both    protection, needs internet
fail-closed      egress       router  protection
lan-leak         egress       router  protection
leak-watch       egress       router  protection
wireguard        egress       router  health
dns-path         dns          client  protection
dns-resolver     dns          both    protection, needs internet
dns-sinkhole     dns          both    health, needs internet
private-relay    dns          both    health, needs internet
dns-reliability  dns          both    health, needs internet
dns-adguard      dns          router  health
plex-direct      dns          both    health, needs internet
nas-ping         tailnet      both    health, needs internet
plex-identity    tailnet      both    health, needs internet
acl-blocked      tailnet      both    protection, needs internet, skipped
tailscale-key    tailnet      router  protection, skipped
tailnet-routes   tailnet      router  protection, skipped
wan-exposure     router       router  protection
wan-identity     router       router  protection
remote-access    router       router  protection
wifi-security    router       router  protection
firmware         router       router  health
svc-hass         tailnet      both    health, needs internet
svc-server-ssh   tailnet      both    protection, needs internet
speed            performance  both    protection, needs internet
`
