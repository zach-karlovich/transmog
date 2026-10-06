package main

// The intent watcher reads GL's exit node setting and the side switch every
// couple of seconds and hands them to the page, so a switch flip changes the
// headline at once instead of when the next run lands.

import (
	"context"
	"time"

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
	sw      string // "home", "direct", or "" when unknown or not wired to transmog
}

// intentOf turns a reading into the page's intent. movedAt is when the
// switch last changed position (zero if not since the service started).
// ok is false when GL's setting could not be read.
func intentOf(r intentReading, movedAt, now time.Time) (serve.Intent, bool) {
	if r.exitErr != nil {
		return serve.Intent{}, false
	}
	in := serve.Intent{Profile: string(config.ProfileHome), Switch: r.sw}
	switch {
	case !r.exit.Enabled:
		in.Profile = string(config.ProfileNone) // Tailscale off in GL: no tunnel at all
	case !r.exit.ExitNode.IsValid():
		in.Profile = string(config.ProfileDirect)
	}
	if in.Switch != "" && in.Switch != in.Profile && !movedAt.IsZero() && now.Sub(movedAt) < switchGrace {
		in.Moving = in.Switch
	}
	return in, true
}

func readIntent() intentReading {
	var r intentReading
	r.exit, r.exitErr = platform.ReadExitNodeIntent()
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

// watchIntent keeps box current until ctx is done. pathChange is told
// when the profile changes; toHome, if set, runs when it changes from
// direct to home.
func watchIntent(ctx context.Context, box *serve.IntentBox, pathChange func(what string), toHome func()) {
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
		if in, ok := intentOf(r, movedAt, time.Now()); ok {
			if lastProfile != "" && lastProfile != in.Profile {
				pathChange("the switch to " + in.Profile)
			}
			if lastProfile == string(config.ProfileDirect) && in.Profile == string(config.ProfileHome) && toHome != nil {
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
