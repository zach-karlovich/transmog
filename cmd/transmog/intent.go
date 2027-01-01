package main

// The intent watcher reads GL's exit node setting, its VPN clients and the
// side switch every couple of seconds and hands them to the page, so a
// switch flip changes the headline at once instead of when the next run
// lands.

import (
	"context"
	"errors"
	"time"

	"github.com/zach-karlovich/transmog/internal/agent"
	"github.com/zach-karlovich/transmog/internal/checks"
	"github.com/zach-karlovich/transmog/internal/config"
	"github.com/zach-karlovich/transmog/internal/platform"
	"github.com/zach-karlovich/transmog/internal/serve"
)

const intentEvery = 2 * time.Second

// switchGrace is how long a fresh switch position outranks GL's setting.
// The switch script changes the setting within seconds; after this long a
// disagreement is deliberate (the exit node was set in the GL UI) and the
// setting wins.
const switchGrace = 45 * time.Second

// intentReading is one sample of the router's state.
type intentReading struct {
	exit    platform.ExitNodeIntent
	exitErr error
	vpn     []platform.VPNClient // GL's VPN clients, on or off
	sw      string               // "home", "direct", or "" when unknown or not wired to transmog
}

// intentOf turns a reading into the page's intent. The profile is the
// one a run would resolve (agent.Resolve) from base and whether config
// describes a tunnel, so leak-watch pauses and the page agree with the
// run: Tailscale off in GL is "none" only when no tunnel is configured,
// else "direct", and a WireGuard client that is on is "home". movedAt is
// when the switch last changed position (zero if not since the service
// started). ok is false when GL's setting could not be read.
func intentOf(r intentReading, base checks.ExpectedProfile, tunnel bool, movedAt, now time.Time) (serve.Intent, bool) {
	if r.exitErr != nil {
		return serve.Intent{}, false
	}
	p := agent.Resolve(base, agent.Inputs{Router: true, GL: true, Intent: r.exit, SwitchErr: errSwitchUnused, TunnelConfigured: tunnel, VPN: r.vpn})
	in := serve.Intent{Profile: string(p.Profile), Switch: r.sw}
	if in.Switch != "" && in.Switch != in.Profile && !movedAt.IsZero() && now.Sub(movedAt) < switchGrace {
		in.Moving = in.Switch
	}
	return in, true
}

// errSwitchUnused: the switch is reported in Intent.Switch, not the profile source.
var errSwitchUnused = errors.New("not read here")

func readIntent() intentReading {
	var r intentReading
	r.exit, r.exitErr = platform.ReadExitNodeIntent()
	r.vpn, _ = platform.ReadVPNClients()
	if fn, err := platform.SwitchFunc(); err == nil && fn == "transmog" {
		if on, err := platform.SwitchOn(); err == nil {
			r.sw = string(config.ProfileDirect)
			if on {
				r.sw = string(config.ProfileHome)
			}
		}
	}
	return r
}

// watchIntent keeps box current until ctx is done. expect gives the base
// expectation and whether config describes a tunnel, read each sample so
// a Settings save applies at once. pathChange is told when the profile
// changes; toHome, if set, runs when it changes to home from anything else.
func watchIntent(ctx context.Context, box *serve.IntentBox, expect func() (checks.ExpectedProfile, bool), pathChange func(what string), toHome func()) {
	var lastSwitch, lastProfile string
	var movedAt time.Time
	sample := func() {
		r := readIntent()
		if lastSwitch != "" && r.sw != "" && r.sw != lastSwitch {
			movedAt = time.Now()
		}
		if r.sw != "" {
			lastSwitch = r.sw
		}
		base, tunnel := expect()
		if in, ok := intentOf(r, base, tunnel, movedAt, time.Now()); ok {
			if lastProfile != "" && lastProfile != in.Profile {
				pathChange("the switch to " + in.Profile)
			}
			if lastProfile != "" && lastProfile != string(config.ProfileHome) && in.Profile == string(config.ProfileHome) && toHome != nil {
				toHome()
			}
			lastProfile = in.Profile
			box.Set(in)
		}
	}
	sample()
	t := time.NewTicker(intentEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sample()
		}
	}
}
