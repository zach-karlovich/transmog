package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

var auto = checks.ExpectedProfile{Profile: config.ProfileUnset, Source: "auto"}

func wgClient(on bool) platform.VPNClient {
	return platform.VPNClient{Kind: platform.VPNWireGuard, Interface: "wgclient1", Enabled: on, GL: true, Mark: 0x1000}
}

func TestIntentOf(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	home := platform.ExitNodeIntent{Enabled: true, ExitNode: netip.MustParseAddr("100.64.0.20")}
	off := platform.ExitNodeIntent{Enabled: true}
	cases := []struct {
		name    string
		r       intentReading
		movedAt time.Time
		want    serve.Intent
		ok      bool
	}{
		{"home, switch agrees", intentReading{exit: home, sw: "home"}, time.Time{}, serve.Intent{Profile: "home", Switch: "home"}, true},
		{"direct, no switch", intentReading{exit: off}, time.Time{}, serve.Intent{Profile: "direct"}, true},
		{"tailscale disabled", intentReading{exit: platform.ExitNodeIntent{ExitNode: home.ExitNode}}, time.Time{}, serve.Intent{Profile: "none"}, true},
		// GL's WireGuard client is the tunnel when Tailscale's exit node is not.
		{"tailscale disabled, WireGuard client on", intentReading{exit: platform.ExitNodeIntent{}, vpn: []platform.VPNClient{wgClient(true)}},
			time.Time{}, serve.Intent{Profile: "home"}, true},
		{"tailscale disabled, WireGuard client off", intentReading{exit: platform.ExitNodeIntent{}, vpn: []platform.VPNClient{wgClient(false)}},
			time.Time{}, serve.Intent{Profile: "direct"}, true},
		// Flipped toward the dot a moment ago; GL has not cleared the exit node yet.
		{"switch just moved to direct", intentReading{exit: home, sw: "direct"}, now.Add(-3 * time.Second),
			serve.Intent{Profile: "home", Switch: "direct", Moving: "direct"}, true},
		{"switch just moved home", intentReading{exit: off, sw: "home"}, now.Add(-3 * time.Second),
			serve.Intent{Profile: "direct", Switch: "home", Moving: "home"}, true},
		// Set in the GL UI with the switch toward the dot: the setting wins.
		{"old disagreement", intentReading{exit: home, sw: "direct"}, now.Add(-time.Minute),
			serve.Intent{Profile: "home", Switch: "direct"}, true},
		{"disagreement since start", intentReading{exit: home, sw: "direct"}, time.Time{},
			serve.Intent{Profile: "home", Switch: "direct"}, true},
		{"setting unreadable", intentReading{exitErr: errors.New("no file"), sw: "home"}, time.Time{}, serve.Intent{}, false},
	}
	for _, c := range cases {
		got, ok := intentOf(c.r, auto, false, c.movedAt, now)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %+v %v, want %+v %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

// Tailscale off in GL with a tunnel in config is direct, as the run
// resolves it, so leak-watch pauses as direct, not as "no tunnel". An
// explicit profile in config is followed the same way.
func TestIntentFollowsResolvedProfile(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	disabled := intentReading{exit: platform.ExitNodeIntent{ExitNode: netip.MustParseAddr("100.64.0.20")}}
	cases := []struct {
		name   string
		base   checks.ExpectedProfile
		tunnel bool
		want   string
		pause  string
	}{
		{"auto, nothing configured", auto, false, "none", checks.PauseNoTunnel},
		{"auto, tunnel configured", auto, true, "direct", checks.PauseDirect},
		{"config home", checks.ExpectedProfile{Profile: config.ProfileHome, Source: "config"}, true, "direct", checks.PauseDirect},
		{"config none", checks.ExpectedProfile{Profile: config.ProfileNone, Source: "config"}, true, "none", checks.PauseNoTunnel},
	}
	for _, c := range cases {
		in, ok := intentOf(disabled, c.base, c.tunnel, time.Time{}, now)
		if !ok || in.Profile != c.want {
			t.Errorf("%s: got %+v %v, want %s", c.name, in, ok, c.want)
		}
		in.Since = now.Add(-time.Hour)
		if got := leakPause(&in, now); got != c.pause {
			t.Errorf("%s: leak pause %q, want %q", c.name, got, c.pause)
		}
	}
}
