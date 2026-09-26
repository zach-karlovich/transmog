package checks

// firmware: is this a router and firmware transmog was verified on?
//
// Several checks and the switch script rely on how GL firmware works
// inside (the switch handler, the Tailscale script, the 0x8000 LAN mark).
// That was verified on specific models and versions. On anything else the
// checks still measure real traffic, but their explanations may not hold,
// so this says "unverified" once instead of silently trusting them.

import (
	"context"
	"strings"
)

// verifiedPlatforms lists model and firmware prefixes checked live.
var verifiedPlatforms = []struct{ model, firmware string }{
	{"GL-MT3000", "4.8."},
}

// Firmware reports the router model and GL firmware version.
type Firmware struct {
	Model   string // platform.RouterModel()
	Version string // platform.GLFirmware()
}

func (Firmware) Info() Info {
	return Info{ID: "firmware", Category: "router", Scope: ScopeRouter, Impact: Health}
}

func (c Firmware) Run(context.Context) Outcome {
	const expected = "a verified model and firmware"
	if c.Version == "" {
		return skipped("not GL.iNet firmware")
	}
	model := c.Model
	if model == "" {
		model = "unknown model"
	}
	value := model + ", fw " + c.Version
	for _, p := range verifiedPlatforms {
		if strings.EqualFold(model, p.model) && strings.HasPrefix(c.Version, p.firmware) {
			return Outcome{Status: Pass, Value: value, Expected: expected,
				Detail: "the switch, Tailscale and routing behavior were verified on this model and firmware"}
		}
	}
	return Outcome{Status: Warn, Value: value + " (unverified)", Expected: expected,
		Detail: "transmog was verified on GL-MT3000 with firmware 4.8; the checks still measure real traffic, but GL's internals may differ here; run transmog failtest with a device browsing, then flip the switch both ways and confirm the page follows"}
}
